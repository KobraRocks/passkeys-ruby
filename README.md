# Passkeys Gem

A pure-Ruby, stdlib-only implementation of the core WebAuthn flows needed to support platform passkeys. The gem issues registration/authentication options and verifies the responses produced by `navigator.credentials.create()` and `navigator.credentials.get()`.

## Features

- WebAuthn Level 2 registration (`webauthn.create`) and authentication (`webauthn.get`) verification
- Challenge replay protection via configurable caches
- Attestation formats `none` and `packed` (self/basic) with ES256, RS256, and Ed25519 signature validation
- COSE key parsing and OpenSSL bridge covering EC2, RSA, and OKP key types
- Pure Ruby CBOR encoder/decoder (definite lengths) and base64url helpers

## Installation

Add the gem to your project:

```ruby
# Gemfile
source "https://rubygems.org"

gem "passkeys", path: "path/to/passkeys"
```

Then install:

```bash
bundle install
```

## Configuration

Create a file such as `config/initializers/passkeys.rb` and configure the relying party (RP) metadata and persistence hooks:

```ruby
Passkeys.configure do |config|
  config.rp_id = "example.com"
  config.rp_name = "Example Inc"
  config.expected_origins = [
    "https://example.com",
    "https://www.example.com"
  ]

  # Optional tweaks
  config.timeout = 60_000                       # milliseconds sent to the browser
  config.challenge_bytes = 32                   # recommended: 32 or 48
  config.require_user_verification = true       # passkey UX expects UV
  config.attestation_preference = "none"        # "none", "direct", or "indirect"
  config.algorithms = [-7, -257, -8]            # ES256, RS256, EdDSA

  # Provide your own backing implementations
  config.replay_cache = Passkeys::ReplayCaches::Memory.new
  config.credential_store = MyCredentialStore.new
end
```

### Replay Cache Interface

Implement `Passkeys::ReplayCaches` to persist short-lived challenges:

```ruby
class RedisReplayCache
  def write(challenge, expires_at:)
    REDIS.setex(challenge, (expires_at - Time.now).ceil, "1")
  end

  def consume!(challenge, now: Time.now)
    deleted = REDIS.del(challenge)
    raise Passkeys::Errors::BadChallenge, "unknown challenge" if deleted.zero?
  end
end
```

### Credential Store Interface

Allow your application to fetch and persist passkey material:

```ruby
class MyCredentialStore
  include Passkeys::Stores::CredentialStore

  def find_by_id(credential_id_bytes)
    Credential.find_by(credential_id: credential_id_bytes)
  end

  def list_for_user(user_id_bytes)
    Credential.where(user_id: user_id_bytes)
  end

  def create!(record_hash)
    Credential.create!(record_hash)
  end

  def update_sign_count!(credential_id_bytes, new_count)
    Credential.where(credential_id: credential_id_bytes).update_all(sign_count: new_count)
  end
end
```

## Registration Flow

1. Generate options on the server:

```ruby
options = Passkeys.registration.options(
  user: {
    id: user.webauthn_id,           # binary string <= 64 bytes
    name: user.email,
    display_name: user.name
  }
)

session[:registration_challenge] = Passkeys::Base64url.decode(options[:publicKey][:challenge])
render json: options
```

2. Handle the browser response:

```ruby
result = Passkeys.registration.verify(
  client_data_json: params[:clientDataJSON],
  attestation_object: params[:attestationObject],
  transports: params[:transports]
)

Credential.create!(
  user_id: user.id,
  credential_id: result.credential_id,
  public_key_cbor: result.public_key,
  sign_count: result.sign_count,
  aaguid: result.aaguid,
  transports: result.transports
)
```

Errors (subclasses of `Passkeys::Errors::Error`) are raised for invalid origin, replayed challenge, unsupported algorithms, etc. Rescue and respond with a 4xx status.

## Authentication Flow

1. Provide options to the client. Passkeys typically omit an allow list so browsers surface discoverable credentials:

```ruby
options = Passkeys.authentication.options
session[:authentication_challenge] = Passkeys::Base64url.decode(options[:publicKey][:challenge])
render json: options
```

2. Verify the assertion:

```ruby
stored_credential = {
  id: credential.credential_id,
  public_key: credential.public_key_cbor,
  sign_count: credential.sign_count
}

result = Passkeys.authentication.verify(
  client_data_json: params[:clientDataJSON],
  authenticator_data: params[:authenticatorData],
  signature: params[:signature],
  raw_id: params[:rawId],
  stored_credential: stored_credential
)

credential.update!(sign_count: result.new_sign_count, last_used_at: Time.now)
sign_in!(credential.user)
```

If the authenticator reports a non-zero counter, the verifier enforces monotonic increases. A rollback raises `Passkeys::Errors::CounterRollback`.

## Attestation Support

- `fmt = "none"`: Accepts the registration without a trust path.
- `fmt = "packed"`:
  - *Self attestation*: verifies the signature with the credential key.
  - *Basic attestation*: validates the X.509 leaf (validity dates, key usage) and uses the attestation certificate for signature checks.

Additional attestation formats can be added by extending `Passkeys::Attestation.verify`.

## Testing

`passkeys` ships with deterministic fixtures that exercise CBOR, COSE, and WebAuthn flows. Run the suite with:

```bash
ruby -Itest -e 'Dir["test/**/*_test.rb"].sort.each { |file| require File.expand_path(file) }'
```

## Contributing

1. Fork and clone the repository.
2. Run the test suite and ensure it passes.
3. Send a pull request describing your change.

Please keep the gem stdlib-only and cite relevant sections of the WebAuthn specification when altering verification logic.

## License

MIT
