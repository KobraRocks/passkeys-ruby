# frozen_string_literal: true

module Passkeys
  module Errors
    class Error < StandardError; end

    class ConfigurationError < Error; end
    class InvalidOrigin < Error; end
    class RpIdMismatch < Error; end
    class BadChallenge < Error; end
    class ChallengeReplay < Error; end
    class RequestTimeout < Error; end
    class TokenBindingMismatch < Error; end
    class TypeMismatch < Error; end
    class InvalidCbor < Error; end
    class InvalidCoseKey < Error; end
    class InvalidClientData < Error; end
    class InvalidAuthenticatorData < Error; end
    class InvalidAttestationObject < Error; end
    class FlagsMissing < Error; end
    class UserVerificationRequired < Error; end
    class UnsupportedAlgorithm < Error; end
    class AttestationUnsupported < Error; end
    class SignatureInvalid < Error; end
    class CounterRollback < Error; end
    class CredentialNotFound < Error; end
  end
end
