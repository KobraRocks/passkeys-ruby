# frozen_string_literal: true

require "securerandom"

module Passkeys
  module Authentication
    AuthenticationResult = Struct.new(
      :credential_id,
      :new_sign_count,
      :user_handle,
      :backup_eligible,
      :backup_state,
      keyword_init: true
    )

    module_function

    def options(user_handle: nil, allow_credentials: nil, user_verification: nil, extensions: nil)
      config = Passkeys.configuration
      challenge = SecureRandom.random_bytes(config.challenge_bytes)
      config.replay_cache.write(challenge, expires_at: Registration.challenge_expiry(config))

      public_key_options = {
        challenge: Passkeys::Base64url.encode(challenge),
        timeout: config.timeout,
        rpId: config.rp_id,
        userVerification: resolve_user_verification(config, user_verification),
        allowCredentials: normalize_allow_credentials(allow_credentials, config),
        extensions: build_extensions(extensions)
      }.compact

      if user_handle
        public_key_options[:userHandle] = Passkeys::Base64url.encode(user_handle)
      end

      { publicKey: public_key_options }
    end

    def verify(client_data_json:, authenticator_data:, signature:, raw_id:, stored_credential:, user_handle: nil)
      config = Passkeys.configuration

      client_data = Passkeys::ClientData.parse(client_data_json)
      validate_client_data!(client_data, config)
      config.replay_cache.consume!(client_data.challenge)

      auth_data_bytes = decode_binary(authenticator_data, name: "authenticatorData")
      auth_data = Passkeys::AuthenticatorData.parse(auth_data_bytes)
      validate_authenticator_data!(auth_data, config)

      signature_bytes = decode_binary(signature, name: "signature")
      raw_id_bytes = decode_binary(raw_id, name: "rawId")
      user_handle_bytes = user_handle ? decode_binary(user_handle, name: "userHandle") : nil

      credential = normalize_stored_credential(stored_credential)
      unless credential[:id] == raw_id_bytes
        raise Passkeys::Errors::CredentialNotFound, "credential id mismatch"
      end

      cose_key = Passkeys::COSE::Key.parse(credential[:public_key])
      unless config.algorithms.include?(cose_key.alg)
        raise Passkeys::Errors::UnsupportedAlgorithm, "credential alg #{cose_key.alg} not allowed"
      end

      signature_base = auth_data.raw_bytes + client_data.hash
      unless cose_key.verify(signature: signature_bytes, data: signature_base)
        raise Passkeys::Errors::SignatureInvalid, "assertion signature invalid"
      end

      new_sign_count = enforce_sign_count!(stored: credential[:sign_count], received: auth_data.sign_count)

      AuthenticationResult.new(
        credential_id: raw_id_bytes,
        new_sign_count: new_sign_count,
        user_handle: user_handle_bytes,
        backup_eligible: auth_data.backup_eligible?,
        backup_state: auth_data.backup_state?
      )
    end

    def resolve_user_verification(config, override)
      return override if override

      config.require_user_verification ? "required" : "preferred"
    end

    def normalize_allow_credentials(allow_credentials, _config)
      return nil unless allow_credentials

      Array(allow_credentials).map do |cred|
        id = cred[:id] || cred["id"]
        raise ArgumentError, "allow credential id missing" unless id

        entry = {
          type: "public-key",
          id: Passkeys::Base64url.encode(id)
        }

        transports = Array(cred[:transports] || cred["transports"]).map(&:to_s)
        entry[:transports] = transports unless transports.empty?
        entry
      end
    end

    def build_extensions(custom)
      custom || {}
    end

    def validate_client_data!(client_data, config)
      unless client_data.type == "webauthn.get"
        raise Passkeys::Errors::TypeMismatch, "expected webauthn.get"
      end

      unless config.expected_origins.include?(client_data.origin)
        raise Passkeys::Errors::InvalidOrigin, "origin not allowed"
      end

      Registration.validate_token_binding!(client_data.token_binding)
    end

    def validate_authenticator_data!(auth_data, config)
      expected_rp_id_hash = Support::DigestUtil.sha256(config.rp_id)
      unless auth_data.rp_id_hash == expected_rp_id_hash
        raise Passkeys::Errors::RpIdMismatch, "rpIdHash mismatch"
      end

      unless auth_data.user_present?
        raise Passkeys::Errors::FlagsMissing, "user not present"
      end

      if config.require_user_verification && !auth_data.user_verified?
        raise Passkeys::Errors::UserVerificationRequired, "user verification required"
      end
    end

    def decode_binary(value, name:)
      case value
      when String
        Passkeys::Base64url.decode(value)
      else
        raise Passkeys::Errors::InvalidAuthenticatorData, "#{name} must be string"
      end
    end

    def normalize_stored_credential(stored)
      raise ArgumentError, "stored credential required" unless stored

      stored = stored.respond_to?(:to_h) ? stored.to_h : stored
      unless stored[:id] || stored["id"]
        raise ArgumentError, "stored credential id missing"
      end

      symbolized = {}
      stored.each do |key, value|
        symbolized[key.to_sym] = value
      end

      symbolized[:id] = ensure_binary(symbolized[:id])
      symbolized[:public_key] = ensure_binary(symbolized[:public_key])
      symbolized[:sign_count] = Integer(symbolized[:sign_count] || 0)
      symbolized
    end

    def ensure_binary(value)
      case value
      when String then value.dup.force_encoding(::Encoding::BINARY)
      else
        raise ArgumentError, "expected binary string"
      end
    end

    def enforce_sign_count!(stored:, received:)
      received = Integer(received || 0)
      stored = Integer(stored || 0)

      return stored if received.zero?

      if stored.zero?
        received
      elsif received > stored
        received
      else
        raise Passkeys::Errors::CounterRollback, "sign count rollback"
      end
    end
  end
end
