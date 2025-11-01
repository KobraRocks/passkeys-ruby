# frozen_string_literal: true

require "openssl"

module Passkeys
  module COSE
    module Algorithms
      ES256 = -7
      RS256 = -257
      EDDSA = -8

      SUPPORTED = [ES256, RS256, EDDSA].freeze
    end

    module KeyTypes
      OKP = 1
      EC2 = 2
      RSA = 3
    end

    module Curves
      P256 = 1
      ED25519 = 6
    end

    class Key
      attr_reader :parameters, :raw_cbor

      def self.parse(cbor_bytes)
        map = Passkeys::CBOR.decode(cbor_bytes)
        unless map.is_a?(Hash)
          raise Passkeys::Errors::InvalidCoseKey, "COSE key must be map"
        end

        new(map, raw_cbor: cbor_bytes)
      end

      def self.from_map(map)
        new(map)
      end

      def initialize(map, raw_cbor: nil)
        @parameters = normalized_parameters(map)
        @raw_cbor = raw_cbor
        validate_supported!
      end

      def alg
        parameters[3]
      end

      def key_type
        parameters[1]
      end

      def curve
        parameters[-1]
      end

      def x
        parameters[-2]
      end

      def y
        parameters[-3]
      end

      def n
        parameters[-1] if key_type == KeyTypes::RSA
      end

      def e
        parameters[-2] if key_type == KeyTypes::RSA
      end

      def to_cbor
        raw_cbor || Passkeys::CBOR.encode(parameters)
      end

      def openssl_key
        @openssl_key ||= build_openssl_key
      end

      def verify(signature:, data:)
        case alg
        when Algorithms::ES256
          digest = OpenSSL::Digest::SHA256.new
          openssl_key.verify(digest, signature, data)
        when Algorithms::RS256
          digest = OpenSSL::Digest::SHA256.new
          openssl_key.verify(digest, signature, data)
        when Algorithms::EDDSA
          openssl_key.verify(signature, data)
        else
          raise Passkeys::Errors::UnsupportedAlgorithm, "unsupported alg #{alg}"
        end
      rescue OpenSSL::PKey::PKeyError => e
        raise Passkeys::Errors::SignatureInvalid, e.message
      end

      private

      def normalized_parameters(map)
        map.transform_keys do |key|
          case key
          when Integer then key
          else
            raise Passkeys::Errors::InvalidCoseKey, "non-integer key #{key.inspect}"
          end
        end.transform_values do |value|
          case value
          when String then value.dup.force_encoding(::Encoding::BINARY)
          else value
          end
        end
      end

      def validate_supported!
        unless Algorithms::SUPPORTED.include?(alg)
          raise Passkeys::Errors::UnsupportedAlgorithm, "unsupported alg #{alg}"
        end

        case key_type
        when KeyTypes::EC2 then validate_ec2!
        when KeyTypes::RSA then validate_rsa!
        when KeyTypes::OKP then validate_okp!
        else
          raise Passkeys::Errors::InvalidCoseKey, "unsupported key type #{key_type}"
        end
      end

      def validate_ec2!
        unless curve == Curves::P256
          raise Passkeys::Errors::InvalidCoseKey, "unsupported EC curve #{curve}"
        end
        unless x.is_a?(String) && x.bytesize == 32 && y.is_a?(String) && y.bytesize == 32
          raise Passkeys::Errors::InvalidCoseKey, "invalid EC coordinates"
        end
      end

      def validate_rsa!
        modulus = parameters[-1]
        exponent = parameters[-2]
        unless modulus.is_a?(String) && exponent.is_a?(String)
          raise Passkeys::Errors::InvalidCoseKey, "invalid RSA parameters"
        end
      end

      def validate_okp!
        unless curve == Curves::ED25519
          raise Passkeys::Errors::InvalidCoseKey, "unsupported OKP curve #{curve}"
        end
        unless x.is_a?(String) && x.bytesize == 32
          raise Passkeys::Errors::InvalidCoseKey, "invalid Ed25519 public key"
        end
      end

      def build_openssl_key
        case key_type
        when KeyTypes::EC2
          build_ec_key
        when KeyTypes::RSA
          build_rsa_key
        when KeyTypes::OKP
          build_ed25519_key
        else
          raise Passkeys::Errors::InvalidCoseKey, "unsupported key type"
        end
      end

      def build_ec_key
        public_point = "\x04".b + x + y
        algorithm = OpenSSL::ASN1::Sequence.new([
          OpenSSL::ASN1::ObjectId.new("1.2.840.10045.2.1"), # id-ecPublicKey
          OpenSSL::ASN1::ObjectId.new("1.2.840.10045.3.1.7") # prime256v1
        ])
        subject_public_key = OpenSSL::ASN1::BitString.new(public_point)
        spki = OpenSSL::ASN1::Sequence.new([algorithm, subject_public_key])
        OpenSSL::PKey.read(spki.to_der)
      rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error => e
        raise Passkeys::Errors::InvalidCoseKey, e.message
      end

      def build_rsa_key
        modulus = OpenSSL::BN.new(parameters[-1], 2)
        exponent = OpenSSL::BN.new(parameters[-2], 2)
        key = OpenSSL::PKey::RSA.new
        key.set_key(modulus, exponent, nil)
        key
      rescue OpenSSL::PKey::PKeyError, OpenSSL::BNError => e
        raise Passkeys::Errors::InvalidCoseKey, e.message
      end

      def build_ed25519_key
        if OpenSSL::PKey.const_defined?(:ED25519)
          OpenSSL::PKey::ED25519.new(x)
        else
          build_ed25519_key_fallback
        end
      rescue OpenSSL::PKey::PKeyError => e
        raise Passkeys::Errors::InvalidCoseKey, e.message
      end

      def build_ed25519_key_fallback
        oid = OpenSSL::ASN1::ObjectId.new("1.3.101.112")
        alg_id = OpenSSL::ASN1::Sequence.new([oid])
        key_bitstring = OpenSSL::ASN1::BitString.new(x)
        spki = OpenSSL::ASN1::Sequence.new([alg_id, key_bitstring])
        OpenSSL::PKey.read(spki.to_der)
      rescue OpenSSL::PKey::PKeyError => e
        raise Passkeys::Errors::InvalidCoseKey, e.message
      end
    end

    module_function

    def parse_key(cbor_bytes)
      Key.parse(cbor_bytes)
    end

    def verify(alg:, public_key:, signature:, data:)
      case alg
      when Algorithms::ES256
        digest = OpenSSL::Digest::SHA256.new
        public_key.verify(digest, signature, data)
      when Algorithms::RS256
        digest = OpenSSL::Digest::SHA256.new
        public_key.verify(digest, signature, data)
      when Algorithms::EDDSA
        public_key.verify(signature, data)
      else
        raise Passkeys::Errors::UnsupportedAlgorithm, "unsupported alg #{alg}"
      end
    rescue OpenSSL::PKey::PKeyError => e
      raise Passkeys::Errors::SignatureInvalid, e.message
    end
  end
end
