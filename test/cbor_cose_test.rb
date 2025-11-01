# frozen_string_literal: true

require "test_helper"

class CborCoseTest < Minitest::Test
  def test_cbor_decodes_cose_key_map
    map = Passkeys::CBOR.decode(Passkeys::TestFixtures::CREDENTIAL_PUBLIC_KEY_CBOR)
    assert_equal 2, map[1]
    assert_equal -7, map[3]
    assert_equal 1, map[-1]
    assert_equal 32, map[-2].bytesize
    assert_equal 32, map[-3].bytesize
  end

  def test_cbor_round_trips_cose_key
    original = Passkeys::TestFixtures::CREDENTIAL_PUBLIC_KEY_CBOR
    decoded = Passkeys::CBOR.decode(original)
    reencoded = Passkeys::CBOR.encode(decoded)
    assert_equal original, reencoded
  end

  def test_cbor_rejects_indefinite_length
    buffer = "\x5f" # indefinite-length map start
    assert_raises(Passkeys::Errors::InvalidCbor) { Passkeys::CBOR.decode(buffer) }
  end

  def test_cose_key_parsing_and_signature_verification
    key = Passkeys::COSE::Key.parse(Passkeys::TestFixtures::CREDENTIAL_PUBLIC_KEY_CBOR)

    assert_equal Passkeys::COSE::Algorithms::ES256, key.alg
    assert_equal Passkeys::COSE::KeyTypes::EC2, key.key_type

    client_data_json = Passkeys::Base64url.decode(Passkeys::TestFixtures::ASSERTION_CLIENT_DATA_B64)
    client_data_hash = Passkeys::Support::DigestUtil.sha256(client_data_json)
    signature_base = Passkeys::TestFixtures::ASSERTION_AUTH_DATA + client_data_hash

    assert key.verify(signature: Passkeys::TestFixtures::ASSERTION_SIGNATURE, data: signature_base)
  end

  def test_cose_rejects_unknown_algorithm
    broken_map = {
      1 => 2,
      3 => -20,
      -1 => 1,
      -2 => "\x00" * 32,
      -3 => "\x00" * 32
    }

    encoded = Passkeys::CBOR.encode(broken_map)
    assert_raises(Passkeys::Errors::UnsupportedAlgorithm) do
      Passkeys::COSE::Key.parse(encoded)
    end
  end
end
