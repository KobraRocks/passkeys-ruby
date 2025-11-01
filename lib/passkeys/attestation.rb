# frozen_string_literal: true

require "openssl"

module Passkeys
  module Attestation
    Verification = Struct.new(:fmt, :trust_path, keyword_init: true)

    module_function

    def verify(fmt:, att_stmt:, authenticator_data:, client_data_hash:, credential_key:, configuration:)
      case fmt
      when "none"
        None.verify(att_stmt: att_stmt)
      when "packed"
        Packed.verify(
          att_stmt: att_stmt,
          authenticator_data: authenticator_data,
          client_data_hash: client_data_hash,
          credential_key: credential_key,
          configuration: configuration
        )
      else
        raise Passkeys::Errors::AttestationUnsupported, "unsupported attestation format #{fmt}"
      end
    end

    class None
      def self.verify(att_stmt:)
        unless att_stmt.nil? || att_stmt.empty?
          raise Passkeys::Errors::InvalidAttestationObject, "attStmt must be empty for fmt none"
        end

        Verification.new(fmt: "none", trust_path: nil)
      end
    end

    class Packed
      def self.verify(att_stmt:, authenticator_data:, client_data_hash:, credential_key:, configuration:)
        stmt = att_stmt_with_string_keys(att_stmt)
        signature = stmt.fetch("sig") { raise Passkeys::Errors::InvalidAttestationObject, "missing sig" }
        alg = stmt.fetch("alg", credential_key.alg)

        unless configuration.algorithms.include?(alg)
          raise Passkeys::Errors::UnsupportedAlgorithm, "unsupported attestation alg #{alg}"
        end

        signature_base = authenticator_data.raw_bytes + client_data_hash

        if stmt["x5c"]
          certs = build_certificates(stmt["x5c"], configuration: configuration)
          verify_with_key(alg, certs.first.public_key, signature, signature_base)
          Verification.new(fmt: "packed", trust_path: certs)
        else
          unless alg == credential_key.alg
            raise Passkeys::Errors::InvalidAttestationObject, "self attestation alg mismatch"
          end

          verify_with_key(alg, credential_key.openssl_key, signature, signature_base)
          Verification.new(fmt: "packed", trust_path: nil)
        end
      end

      def self.att_stmt_with_string_keys(att_stmt)
        return {} unless att_stmt

        att_stmt.each_with_object({}) do |(key, value), acc|
          acc[key.to_s] = value
        end
      end

      def self.build_certificates(raw_certs, configuration:)
        unless raw_certs.is_a?(Array) && !raw_certs.empty?
          raise Passkeys::Errors::InvalidAttestationObject, "x5c must be non-empty array"
        end

        raw_certs.map do |der|
          cert = OpenSSL::X509::Certificate.new(der)
          validate_certificate!(cert, configuration: configuration)
          cert
        rescue OpenSSL::X509::CertificateError => e
          raise Passkeys::Errors::InvalidAttestationObject, e.message
        end
      end

      def self.validate_certificate!(cert, configuration:)
        now = Time.now
        skew = configuration.clock_skew_seconds
        if cert.not_before > now + skew || cert.not_after < now - skew
          raise Passkeys::Errors::InvalidAttestationObject, "attestation certificate expired or not yet valid"
        end

        ext = cert.extensions.find { |extension| extension.oid == "basicConstraints" }
        if ext && ext.value.include?("CA:TRUE")
          raise Passkeys::Errors::InvalidAttestationObject, "attestation leaf cannot be CA"
        end

        key_usage = cert.extensions.find { |extension| extension.oid == "keyUsage" }
        if key_usage && !key_usage.value.include?("Digital Signature")
          raise Passkeys::Errors::InvalidAttestationObject, "attestation key missing digitalSignature usage"
        end
      end

      def self.verify_with_key(alg, key, signature, data)
        case alg
        when COSE::Algorithms::ES256, COSE::Algorithms::RS256
          digest = OpenSSL::Digest::SHA256.new
          result = key.verify(digest, signature, data)
        when COSE::Algorithms::EDDSA
          result = key.verify(signature, data)
        else
          raise Passkeys::Errors::UnsupportedAlgorithm, "unsupported alg #{alg}"
        end

        raise Passkeys::Errors::SignatureInvalid, "attestation signature invalid" unless result
        true
      rescue OpenSSL::PKey::PKeyError => e
        raise Passkeys::Errors::InvalidAttestationObject, e.message
      end
    end
  end
end
