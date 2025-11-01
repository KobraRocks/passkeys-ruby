# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/passkeys"
require_relative "support/fixtures"

module TestHelpers
  def configure_passkeys
    Passkeys.reset_configuration!
    Passkeys.configure do |config|
      config.rp_id = "example.com"
      config.rp_name = "Example"
      config.expected_origins = ["https://example.com"]
      config.replay_cache = Passkeys::ReplayCaches::Memory.new
      config.credential_store = Passkeys::Stores::Null.new
      config.challenge_bytes = 32
      config.algorithms = [-7, -257, -8]
      config.require_user_verification = true
    end
    Passkeys.configuration
  end

  def encode64(bytes)
    Passkeys::Base64url.encode(bytes)
  end
end

class Minitest::Test
  include TestHelpers
end
