# frozen_string_literal: true

require "securerandom"

module Passkeys
  module Registration
    RegistrationResult = Struct.new(
      :credential_id,
      :public_key,
      :aaguid,
      :sign_count,
      :attestation_trust_path,
      :fmt,
      :transports,
      :backup_eligible,
      :backup_state,
      keyword_init: true
    )

    module_function

    def options(user:, exclude_credentials: nil, extensions: nil)
      config = Passkeys.configuration
      validate_user!(user)

      challenge = SecureRandom.random_bytes(config.challenge_bytes)
      config.replay_cache.write(challenge, expires_at: challenge_expiry(config))

      {
        publicKey: {
          rp: rp_descriptor(config),
          user: user_descriptor(user),
          challenge: Passkeys::Base64url.encode(challenge),
          pubKeyCredParams: pub_key_cred_params(config.algorithms),
          timeout: config.timeout,
          authenticatorSelection: authenticator_selection(config),
          attestation: config.attestation_preference,
          extensions: build_extensions(extensions)
        }.tap do |opts|
          creds = normalize_exclude_credentials(exclude_credentials)
          opts[:excludeCredentials] = creds if creds
        end
      }
    end

    def verify(client_data_json:, attestation_object:, transports: nil)
      config = Passkeys.configuration
      client_data = Passkeys::ClientData.parse(client_data_json)

      validate_client_data!(client_data, config)
      config.replay_cache.consume!(client_data.challenge)

      attestation_bytes = decode_binary(attestation_object, name: "attestationObject")
      attestation_map = Passkeys::CBOR.decode(attestation_bytes)

      fmt = attestation_map["fmt"]
      unless fmt.is_a?(String)
        raise Passkeys::Errors::InvalidAttestationObject, "fmt missing"
      end

      auth_data_bytes = attestation_map["authData"]
      unless auth_data_bytes.is_a?(String)
        raise Passkeys::Errors::InvalidAttestationObject, "authData missing"
      end

      att_stmt = attestation_map["attStmt"] || {}
      unless att_stmt.is_a?(Hash)
        raise Passkeys::Errors::InvalidAttestationObject, "attStmt must be map"
      end

      authenticator_data = Passkeys::AuthenticatorData.parse(auth_data_bytes)
      validate_authenticator_data!(authenticator_data, config)

      credential_public_key_cbor = authenticator_data.credential_public_key_cbor
      unless credential_public_key_cbor
        raise Passkeys::Errors::InvalidAttestationObject, "missing credential public key"
      end

      credential_key = Passkeys::COSE::Key.parse(credential_public_key_cbor)
      unless config.algorithms.include?(credential_key.alg)
        raise Passkeys::Errors::UnsupportedAlgorithm, "credential alg #{credential_key.alg} not allowed"
      end

      attestation_verification = Passkeys::Attestation.verify(
        fmt: fmt,
        att_stmt: att_stmt,
        authenticator_data: authenticator_data,
        client_data_hash: client_data.hash,
        credential_key: credential_key,
        configuration: config
      )

      RegistrationResult.new(
        credential_id: authenticator_data.credential_id,
        public_key: credential_key.to_cbor,
        aaguid: authenticator_data.aaguid,
        sign_count: authenticator_data.sign_count,
        attestation_trust_path: attestation_verification.trust_path,
        fmt: attestation_verification.fmt,
        transports: normalize_transports(transports),
        backup_eligible: authenticator_data.backup_eligible?,
        backup_state: authenticator_data.backup_state?
      )
    end

    def challenge_expiry(config)
      Time.now + (config.timeout.to_f / 1000.0) + config.clock_skew_seconds
    end

    def validate_user!(user)
      required = %i[id name display_name]
      missing = required.reject { |key| user.key?(key) && !user[key].to_s.empty? }
      unless missing.empty?
        raise ArgumentError, "user missing keys: #{missing.join(", ")}"
      end

      unless user[:id].is_a?(String)
        raise ArgumentError, "user id must be binary string"
      end
    end

    def rp_descriptor(config)
      descriptor = { id: config.rp_id }
      descriptor[:name] = config.rp_name if config.rp_name
      descriptor
    end

    def user_descriptor(user)
      {
        id: Passkeys::Base64url.encode(user[:id]),
        name: user[:name],
        displayName: user[:display_name]
      }
    end

    def pub_key_cred_params(algorithms)
      algorithms.map do |alg|
        { type: "public-key", alg: alg }
      end
    end

    def authenticator_selection(config)
      {
        residentKey: "required",
        requireResidentKey: true,
        userVerification: config.require_user_verification ? "required" : "preferred"
      }
    end

    def build_extensions(custom)
      default = { credProps: true }
      return default unless custom

      default.merge(custom)
    end

    def normalize_exclude_credentials(exclude_credentials)
      return nil unless exclude_credentials

      exclude_credentials.map do |cred|
        id = cred[:id]
        raise ArgumentError, "exclude credential id missing" unless id

        {
          type: "public-key",
          id: Passkeys::Base64url.encode(id)
        }.tap do |entry|
          entry[:transports] = Array(cred[:transports]).map(&:to_s) if cred[:transports]
        end
      end
    end

    def validate_client_data!(client_data, config)
      unless client_data.type == "webauthn.create"
        raise Passkeys::Errors::TypeMismatch, "expected webauthn.create"
      end

      unless config.expected_origins.include?(client_data.origin)
        raise Passkeys::Errors::InvalidOrigin, "origin not allowed"
      end

      validate_token_binding!(client_data.token_binding)
    end

    def validate_token_binding!(token_binding)
      return if token_binding.nil?
      unless token_binding.is_a?(Hash)
        raise Passkeys::Errors::TokenBindingMismatch, "tokenBinding must be object"
      end

      status = token_binding["status"]
      case status
      when "not-supported", "supported"
        true
      when "present"
        raise Passkeys::Errors::TokenBindingMismatch, "token binding id unsupported"
      else
        raise Passkeys::Errors::TokenBindingMismatch, "unknown token binding status"
      end
    end

    def validate_authenticator_data!(authenticator_data, config)
      expected_rp_id_hash = Support::DigestUtil.sha256(config.rp_id)
      unless authenticator_data.rp_id_hash == expected_rp_id_hash
        raise Passkeys::Errors::RpIdMismatch, "rpIdHash mismatch"
      end

      unless authenticator_data.user_present?
        raise Passkeys::Errors::FlagsMissing, "user not present"
      end

      if config.require_user_verification && !authenticator_data.user_verified?
        raise Passkeys::Errors::UserVerificationRequired, "user verification required"
      end

      unless authenticator_data.attested_credential_data?
        raise Passkeys::Errors::InvalidAttestationObject, "missing attested credential data"
      end
    end

    def decode_binary(value, name:)
      case value
      when String
        Passkeys::Base64url.decode(value)
      else
        raise Passkeys::Errors::InvalidAttestationObject, "#{name} must be string"
      end
    end

    def normalize_transports(transports)
      return nil unless transports

      Array(transports).map(&:to_s)
    end
  end
end
