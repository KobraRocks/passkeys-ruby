# frozen_string_literal: true

require "test_helper"

class AuthenticationTest < Minitest::Test
  def setup
    super
    @config = configure_passkeys
  end

  def test_authentication_happy_path
    preload_challenge!

    result = Passkeys.authentication.verify(
      client_data_json: Passkeys::TestFixtures::ASSERTION_CLIENT_DATA_B64,
      authenticator_data: encode64(Passkeys::TestFixtures::ASSERTION_AUTH_DATA),
      signature: encode64(Passkeys::TestFixtures::ASSERTION_SIGNATURE),
      raw_id: encode64(Passkeys::TestFixtures::CREDENTIAL_ID),
      stored_credential: stored_credential(sign_count: 1)
    )

    assert_equal Passkeys::TestFixtures::CREDENTIAL_ID, result.credential_id
    assert_equal 5, result.new_sign_count
    refute result.backup_eligible
    refute result.backup_state
  end

  def test_authentication_detects_counter_rollback
    preload_challenge!

    assert_raises(Passkeys::Errors::CounterRollback) do
      Passkeys.authentication.verify(
        client_data_json: Passkeys::TestFixtures::ASSERTION_CLIENT_DATA_B64,
        authenticator_data: encode64(Passkeys::TestFixtures::ASSERTION_AUTH_DATA),
        signature: encode64(Passkeys::TestFixtures::ASSERTION_SIGNATURE),
        raw_id: encode64(Passkeys::TestFixtures::CREDENTIAL_ID),
        stored_credential: stored_credential(sign_count: 10)
      )
    end
  end

  def test_authentication_rejects_invalid_signature
    preload_challenge!
    bad_signature = Passkeys::TestFixtures::ASSERTION_SIGNATURE.dup.tap { |sig| sig.setbyte(0, sig.getbyte(0) ^ 0xFF) }

    assert_raises(Passkeys::Errors::SignatureInvalid) do
      Passkeys.authentication.verify(
        client_data_json: Passkeys::TestFixtures::ASSERTION_CLIENT_DATA_B64,
        authenticator_data: encode64(Passkeys::TestFixtures::ASSERTION_AUTH_DATA),
        signature: encode64(bad_signature),
        raw_id: encode64(Passkeys::TestFixtures::CREDENTIAL_ID),
        stored_credential: stored_credential(sign_count: 1)
      )
    end
  end

  private

  def stored_credential(sign_count:)
    {
      id: Passkeys::TestFixtures::CREDENTIAL_ID,
      public_key: Passkeys::TestFixtures::CREDENTIAL_PUBLIC_KEY_CBOR,
      sign_count: sign_count
    }
  end

  def preload_challenge!
    @config.replay_cache.write(Passkeys::TestFixtures::AUTHENTICATION_CHALLENGE, expires_at: Time.now + 60)
  end
end
