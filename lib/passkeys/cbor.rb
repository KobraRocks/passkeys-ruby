# frozen_string_literal: true

module Passkeys
  module CBOR
    module_function

    def decode(bytes)
      buffer = Support::ByteBuffer.new(bytes)
      value = decode_item(buffer)
      raise Passkeys::Errors::InvalidCbor, "trailing data" unless buffer.eof?

      value
    rescue Passkeys::Errors::InvalidCbor
      raise
    rescue StandardError => e
      raise Passkeys::Errors::InvalidCbor, e.message
    end

    def decode_from(buffer)
      decode_item(buffer)
    rescue Passkeys::Errors::InvalidCbor
      raise
    rescue StandardError => e
      raise Passkeys::Errors::InvalidCbor, e.message
    end

    def decode_item(buffer)
      initial = buffer.read_uint8
      major = initial >> 5
      addl = initial & 0x1f

      case major
      when 0 then decode_unsigned(buffer, addl)
      when 1 then -1 - decode_unsigned(buffer, addl)
      when 2 then decode_bytes(buffer, addl)
      when 3 then decode_text(buffer, addl)
      when 4 then decode_array(buffer, addl)
      when 5 then decode_map(buffer, addl)
      when 6 then raise Passkeys::Errors::InvalidCbor, "semantic tags unsupported"
      when 7 then decode_simple(buffer, addl)
      else
        raise Passkeys::Errors::InvalidCbor, "unknown major type #{major}"
      end
    end

    def decode_unsigned(buffer, addl)
      length = additional_value(buffer, addl)
      length
    end

    def decode_bytes(buffer, addl)
      length = additional_value(buffer, addl)
      buffer.read(length).dup.force_encoding(::Encoding::BINARY)
    end

    def decode_text(buffer, addl)
      length = additional_value(buffer, addl)
      buffer.read(length).dup.force_encoding(::Encoding::UTF_8)
    end

    def decode_array(buffer, addl)
      length = additional_value(buffer, addl)
      Array.new(length) { decode_item(buffer) }
    end

    def decode_map(buffer, addl)
      length = additional_value(buffer, addl)
      hash = {}
      length.times do
        key = decode_item(buffer)
        value = decode_item(buffer)
        hash[key] = value
      end
      hash
    end

    def decode_simple(buffer, addl)
      case addl
      when 20 then false
      when 21 then true
      when 22 then nil
      when 23 then nil
      when 24 then buffer.read_uint8
      when 25
        half = buffer.read(2).unpack1("n")
        decode_half_float(half)
      when 26
        buffer.read(4).unpack1("g")
      when 27
        buffer.read(8).unpack1("G")
      when 31
        raise Passkeys::Errors::InvalidCbor, "indefinite length unsupported"
      else
        raise Passkeys::Errors::InvalidCbor, "unsupported simple value #{addl}"
      end
    end

    def additional_value(buffer, addl)
      case addl
      when 0..23 then addl
      when 24 then buffer.read_uint8
      when 25 then buffer.read_uint16
      when 26 then buffer.read_uint32
      when 27 then buffer.read_uint64
      when 31 then raise Passkeys::Errors::InvalidCbor, "indefinite length unsupported"
      else
        raise Passkeys::Errors::InvalidCbor, "invalid additional info #{addl}"
      end
    end

    def decode_half_float(bits)
      sign = (bits & 0x8000) >> 15
      exp = (bits & 0x7c00) >> 10
      frac = bits & 0x03ff

      value =
        if exp.zero?
          (frac.to_f / (1 << 10)) * (2**(-14))
        elsif exp == 0x1f
          frac.zero? ? Float::INFINITY : Float::NAN
        else
          (1 + frac.to_f / (1 << 10)) * (2**(exp - 15))
        end

      sign.zero? ? value : -value
    end

    def encode(value)
      case value
      when Integer
        encode_integer(value)
      when String
        if value.encoding == ::Encoding::BINARY
          encode_bytes(value)
        else
          encode_text(value)
        end
      when Array
        encode_array(value)
      when Hash
        encode_map(value)
      when true then [0b11100001].pack("C")
      when false then [0b11100000].pack("C")
      when nil then [0b11100010].pack("C")
      when Float
        [0b11111011].pack("C") + [value].pack("G")
      else
        raise Passkeys::Errors::InvalidCbor, "cannot encode #{value.class}"
      end
    end

    def encode_integer(value)
      if value >= 0
        encode_major(0, value)
      else
        encode_major(1, -1 - value)
      end
    end

    def encode_bytes(bytes)
      encode_major(2, bytes.bytesize) + bytes.dup.force_encoding(::Encoding::BINARY)
    end

    def encode_text(text)
      encoded = text.encode(::Encoding::UTF_8)
      encode_major(3, encoded.bytesize) + encoded
    end

    def encode_array(array)
      body = array.map { |item| encode(item) }.join
      encode_major(4, array.length) + body
    end

    def encode_map(hash)
      items = hash.map do |k, v|
        encoded_key = encode(k)
        [canonical_key(k), encoded_key, encode(v)]
      end
      items.sort_by!(&:first)
      body = items.map { |_c, encoded_key, encoded_value| encoded_key + encoded_value }.join
      encode_major(5, hash.length) + body
    end

    def canonical_key(key)
      case key
      when Integer
        [0, key]
      when String
        [1, key.encode(::Encoding::BINARY)]
      else
        [2, key.to_s]
      end
    end

    def encode_major(major, value)
      raise ArgumentError, "value must be non-negative" if value.negative?

      if value <= 23
        [(major << 5) | value].pack("C")
      elsif value <= 0xff
        [(major << 5) | 24, value].pack("CC")
      elsif value <= 0xffff
        [(major << 5) | 25].pack("C") + [value].pack("n")
      elsif value <= 0xffffffff
        [(major << 5) | 26].pack("C") + [value].pack("N")
      else
        [(major << 5) | 27].pack("C") + [value >> 32, value & 0xffffffff].pack("NN")
      end
    end
  end
end
