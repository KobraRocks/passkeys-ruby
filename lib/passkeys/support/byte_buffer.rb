# frozen_string_literal: true

module Passkeys
  module Support
    class ByteBuffer
      attr_reader :data, :offset

      def initialize(bytes)
        raise ArgumentError, "bytes required" unless bytes

        @data = bytes.dup.force_encoding(::Encoding::BINARY)
        @offset = 0
      end

      def size
        data.bytesize
      end

      def remaining
        size - offset
      end

      def eof?
        remaining <= 0
      end

      def read(length)
        raise ArgumentError, "length must be positive" unless length.is_a?(Integer) && length >= 0
        raise RangeError, "read beyond buffer" if length > remaining

        chunk = data.byteslice(offset, length)
        @offset += length
        chunk
      end

      def read_uint8
        byte = read(1)
        byte ? byte.getbyte(0) : nil
      end

      def read_uint16
        read(2).unpack1("n")
      end

      def read_uint32
        read(4).unpack1("N")
      end

      def read_uint64
        high, low = read(8).unpack("NN")
        (high << 32) | low
      end

      def peek(length)
        raise ArgumentError, "length must be positive" unless length.is_a?(Integer) && length >= 0
        raise RangeError, "peek beyond buffer" if length > remaining

        data.byteslice(offset, length)
      end

      def skip(length)
        raise ArgumentError, "length must be positive" unless length.is_a?(Integer) && length >= 0
        raise RangeError, "skip beyond buffer" if length > remaining

        @offset += length
        true
      end
    end
  end
end
