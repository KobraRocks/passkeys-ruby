# frozen_string_literal: true

module Passkeys
  class AuthenticatorData
    FLAG_UP = 0x01
    FLAG_UV = 0x04
    FLAG_BE = 0x08
    FLAG_BS = 0x10
    FLAG_AT = 0x40
    FLAG_ED = 0x80

    attr_reader :rp_id_hash,
                :flags,
                :sign_count,
                :aaguid,
                :credential_id,
                :credential_public_key_cbor,
                :extensions,
                :raw_bytes

    def self.parse(bytes)
      buffer = Support::ByteBuffer.new(bytes)
      rp_id_hash = buffer.read(32)
      flags = buffer.read_uint8
      sign_count = buffer.read_uint32

      aaguid = nil
      credential_id = nil
      credential_public_key_cbor = nil

      if (flags & FLAG_AT).positive?
        aaguid = buffer.read(16)
        cred_id_length = buffer.read_uint16
        credential_id = buffer.read(cred_id_length)

        cbor_start = buffer.offset
        _public_key = Passkeys::CBOR.decode_from(buffer)
        cbor_end = buffer.offset
        credential_public_key_cbor = buffer.data.byteslice(cbor_start, cbor_end - cbor_start)
      end

      extensions = nil
      if (flags & FLAG_ED).positive? && buffer.remaining.positive?
        extension_bytes = buffer.read(buffer.remaining)
        extensions = Passkeys::CBOR.decode(extension_bytes)
      end

      new(
        raw_bytes: bytes,
        rp_id_hash: rp_id_hash,
        flags: flags,
        sign_count: sign_count,
        aaguid: aaguid,
        credential_id: credential_id,
        credential_public_key_cbor: credential_public_key_cbor,
        extensions: extensions
      )
    rescue Passkeys::Errors::InvalidCbor => e
      raise e
    rescue StandardError => e
      raise Passkeys::Errors::InvalidAuthenticatorData, e.message
    end

    def initialize(raw_bytes:, rp_id_hash:, flags:, sign_count:, aaguid:, credential_id:, credential_public_key_cbor:, extensions:)
      @raw_bytes = raw_bytes.dup.force_encoding(::Encoding::BINARY)
      @rp_id_hash = rp_id_hash
      @flags = flags
      @sign_count = sign_count
      @aaguid = aaguid
      @credential_id = credential_id
      @credential_public_key_cbor = credential_public_key_cbor
      @extensions = extensions
    end

    def user_present?
      (flags & FLAG_UP).positive?
    end

    def user_verified?
      (flags & FLAG_UV).positive?
    end

    def backup_eligible?
      (flags & FLAG_BE).positive?
    end

    def backup_state?
      (flags & FLAG_BS).positive?
    end

    def attested_credential_data?
      (flags & FLAG_AT).positive?
    end

    def extension_data?
      (flags & FLAG_ED).positive?
    end
  end
end
