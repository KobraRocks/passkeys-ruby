# frozen_string_literal: true

require_relative "passkeys/version"
require_relative "passkeys/errors"
require_relative "passkeys/replay_caches"
require_relative "passkeys/stores"
require_relative "passkeys/configuration"
require_relative "passkeys/base64url"
require_relative "passkeys/support/byte_buffer"
require_relative "passkeys/support/hash_util"
require_relative "passkeys/support/json_util"
require_relative "passkeys/support/digest_util"
require_relative "passkeys/cbor"
require_relative "passkeys/cose"
require_relative "passkeys/authenticator_data"
require_relative "passkeys/client_data"
require_relative "passkeys/attestation"
require_relative "passkeys/registration"
require_relative "passkeys/authentication"

module Passkeys
  class << self
    attr_writer :configuration

    def configure
      raise ArgumentError, "block required" unless block_given?

      yield(configuration)
      configuration.validate!
    end

    def configuration
      @configuration ||= Configuration.new
    end

    def reset_configuration!
      @configuration = Configuration.new
    end

    def registration
      Registration
    end

    def authentication
      Authentication
    end
  end
end
