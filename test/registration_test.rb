# frozen_string_literal: true

require "test_helper"

class RegistrationTest < Minitest::Test
  def setup
    super
    @config = configure_passkeys
  end

  def test_registration_happy_path
    @config.replay_cache.write(Passkeys::TestFixtures::REGISTRATION_CHALLENGE, expires_at: Time.now + 60)

    result = Passkeys.registration.verify(
      client_data_json: Passkeys::TestFixtures::REGISTRATION_CLIENT_DATA_B64,
      attestation_object: Passkeys::TestFixtures::ATTESTATION_OBJECT_B64
    )

    assert_equal Passkeys::TestFixtures::CREDENTIAL_ID, result.credential_id
    assert_equal Passkeys::TestFixtures::CREDENTIAL_PUBLIC_KEY_CBOR, result.public_key
    assert_equal 1, result.sign_count
    assert_equal "none", result.fmt
    refute result.attestation_trust_path
    refute result.backup_eligible
    refute result.backup_state
  end

  def test_registration_rejects_unexpected_origin
    bad_client_data = tamper_client_data(origin: "https://evil.example")
    challenge = Passkeys::TestFixtures::REGISTRATION_CHALLENGE
    @config.replay_cache.write(challenge, expires_at: Time.now + 60)

    assert_raises(Passkeys::Errors::InvalidOrigin) do
      Passkeys.registration.verify(
        client_data_json: bad_client_data,
        attestation_object: Passkeys::TestFixtures::ATTESTATION_OBJECT_B64
      )
    end
  end

  def test_registration_rejects_missing_challenge
    assert_raises(Passkeys::Errors::BadChallenge) do
      Passkeys.registration.verify(
        client_data_json: Passkeys::TestFixtures::REGISTRATION_CLIENT_DATA_B64,
        attestation_object: Passkeys::TestFixtures::ATTESTATION_OBJECT_B64
      )
    end
  end

  private

  def tamper_client_data(origin: nil)
    decoded = Passkeys::Base64url.decode(Passkeys::TestFixtures::REGISTRATION_CLIENT_DATA_B64)
    data = JSON.parse(decoded)
    data["origin"] = origin if origin

    Passkeys::Base64url.encode(JSON.generate(data))
  end
end
