# Passkeys gem spec (Ruby, stdlib-only)

## 0) Goals & scope

* **Primary goal:** Server-side WebAuthn per W3C WebAuthn Level 2 for registration (attestation) and authentication (assertion) of **passkeys**. “Passkeys” here are WebAuthn credentials synced by platforms and discoverable on device. ([W3C][1])
* **Security posture:** Match spec-mandated checks (challenge, RP ID hash, origin, tokenBinding, signCount handling, UV flags, etc.). ([W3C][1])
* **Minimum viable attestation:** `none` and `packed` (basic/self) with ES256, RS256, EdDSA (Ed25519). Add hooks for `fido-u2f`, `tpm`, `android-key`, `android-safetynet`, `apple`. IANA-registered identifiers must be used. ([iana.org][2])
* **Crypto & formats:** COSE keys/alg IDs (ES256 = **-7**, RS256 = **-257**, EdDSA = **-8**), CBOR encoding/decoding, signature verification via Ruby OpenSSL (stdlib). ([iana.org][3])
* **No external gems:** Use only Ruby stdlib (`OpenSSL`, `JSON`, `SecureRandom`, `Base64`).
* **What this gem is not:** A browser client or CTAP implementation. (Browsers talk WebAuthn; authenticators talk CTAP2.) ([FIDO Alliance][4])

---

## 1) Gem metadata

* **Name:** `passkeys`
* **Runtime:** Ruby **≥ 3.1** with OpenSSL **≥ 1.1.1** (for Ed25519).
* **Dependencies:** none (Ruby stdlib only).

---

## 2) Public API (server-side)

### Configuration

```ruby
Passkeys.configure do |c|
  c.rp_id                = "example.com"          # required
  c.rp_name              = "Example Inc."         # for display
  c.expected_origins     = ["https://example.com", "https://www.example.com"] # required
  c.timeout              = 60000                  # ms, sent to client
  c.challenge_bytes      = 32
  c.algorithms           = [-7, -257, -8]         # ES256, RS256, EdDSA
  c.require_user_verification = true              # passkeys: UV required
  c.allow_list_credentials   = false              # passkeys prefer discoverable
  c.attestation_preference   = "none"             # "none" | "direct" | "indirect"
  c.replay_cache          = Passkeys::ReplayCaches::Memory.new
  c.credential_store      = Passkeys::Stores::Null.new # you provide one
  c.clock_skew_seconds    = 10
end
```

> **RP/Origin rules:** The RP ID must be the effective domain or a registrable suffix of the origin. The server must reject mismatches. ([W3C][1])

### Registration (aka “create”)

```ruby
creation = Passkeys.registration.options(
  user: { id: user.id, name: user.email, display_name: user.name }
)
# => PublicKeyCredentialCreationOptions (Hash) to send to navigator.credentials.create()
```

Options emitted (key fields):

* `rp`: `{ id, name }`
* `user`: `{ id (binary), name, displayName }`
* `challenge`: random `challenge_bytes`
* `pubKeyCredParams`: from `algorithms` (COSE alg IDs) ([iana.org][3])
* `authenticatorSelection`: `{ residentKey: "required", requireResidentKey: true, userVerification: "required" }` (passkeys)
* `attestation`: from `attestation_preference`
* `extensions`: may include `credProps` to detect discoverable support.

**Verification**

```ruby
result = Passkeys.registration.verify(
  client_data_json: params[:clientDataJSON],
  attestation_object: params[:attestationObject],
  transports: params[:transports] # optional
)
# => Passkeys::RegistrationResult
```

* Validates `type == "webauthn.create"`, `challenge`, `origin ∈ expected_origins`, and `tokenBinding` (if present).
* Parses `attestationObject` (CBOR) → `fmt`, `authData`, `attStmt`.
* Checks `rpIdHash` matches SHA-256 of `rp_id`.
* Verifies flags: `UP` (user present) and `UV` (if required).
* Extracts COSE public key → OpenSSL key.
* **Attestation**:

  * `none`: accept with no attestation chain.
  * `packed`: support “basic” (x5c present) and “self” (no x5c; self-signed with credential key).
* Computes initial `signCount`.
* Returns:

```ruby
# Passkeys::RegistrationResult
{
  credential_id: <binary>,
  public_key: <COSE_Key (canonical CBOR)>,
  aaguid: <16-byte>,
  sign_count: Integer,
  attestation_trust_path: [OpenSSL::X509::Certificate]? # if basic
}
```

> **Attestation formats & registry** follow WebAuthn and IANA tables; `packed` and `none` are sufficient to go live with passkeys; others can be plugged in. ([W3C][1])

### Authentication (aka “get”)

```ruby
request = Passkeys.authentication.options(
  user_handle: user.id,           # optional (passkeys are discoverable)
  allow_credentials: nil,         # for passkeys, usually nil
  user_verification: "required"
)

assertion = Passkeys.authentication.verify(
  client_data_json: params[:clientDataJSON],
  authenticator_data: params[:authenticatorData],
  signature: params[:signature],
  raw_id: params[:rawId],
  stored_credential: cred_record # {id, public_key (COSE), sign_count}
)
# => Passkeys::AuthenticationResult
```

Verification steps:

* Validate `type == "webauthn.get"`, `challenge`, `origin`, `rpIdHash`, flags (`UP` and `UV` if required).
* Reconstruct “signature base” (authenticatorData || SHA256(clientDataJSON)) and verify with the stored public key per COSE `alg`. ([W3C][1])
* **Sign-count**: If authenticator provides non-zero counters, enforce monotonic increase; if zero-only devices, disable counter checks for that credential per spec guidance. ([W3C][1])
* Return:

```ruby
# Passkeys::AuthenticationResult
{
  credential_id: <binary>,
  user_handle: <binary?>,
  new_sign_count: Integer,
  user_present: true/false,
  user_verified: true/false
}
```

---

## 3) Internal modules & responsibilities

```
Passkeys
 ├─ Configuration
 ├─ Registration
 │   ├─ OptionsBuilder
 │   └─ Verifier
 ├─ Authentication
 │   ├─ OptionsBuilder
 │   └─ Verifier
 ├─ Formats
 │   ├─ Attestation::None
 │   └─ Attestation::Packed
 ├─ Crypto
 │   ├─ CoseKey       (parse/serialize COSE keys; map to OpenSSL)
 │   ├─ Signatures    (ES256, RS256, EdDSA)
 │   ├─ Hashes        (SHA-256)
 │   └─ X509          (chain building, basic constraints checks)
 ├─ Encoding
 │   ├─ Cbor          (CBOR encoder/decoder in pure Ruby)
 │   ├─ B64url        (RFC 4648 §5, no padding)
 │   └─ Uvarint       (for CBOR lengths)
 ├─ Data
 │   ├─ AuthenticatorData (parse flags, RP hash, AAGUID, signCount, attestedCredData)
 │   └─ ClientData       (JSON parse & canonicalization)
 ├─ Stores
 │   ├─ CredentialStore (interface)
 │   └─ ReplayCaches    (challenge tracking)
 └─ Errors (typed exceptions)
```

**CBOR & COSE:** Implement a minimal, well-tested CBOR codec and COSE key handling (kty: 2=EC2, 3=RSA, 1=OKP; crv: P-256, Ed25519). Validate alg IDs per IANA registry to block unknown/weak algorithms. ([iana.org][3])

---

## 4) Data modeling

Persist at least:

```ruby
CredentialRecord {
  user_id:        String (binary),
  credential_id:  String (binary),
  public_key_cose:String (binary CBOR),
  sign_count:     Integer,
  aaguid:         String (16 bytes),
  transports:     Array<String>?,
  created_at:     Time,
  last_used_at:   Time?
}
```

Optional indexes: `(user_id)`, `(credential_id)`, `(aaguid)`.

---

## 5) Security checks (normative highlights)

1. **Challenge freshness**: one-time, stored in replay cache with short TTL.
2. **Origin check**: `clientDataJSON.origin ∈ expected_origins`.
3. **RP ID**: SHA-256(rp_id) == `rpIdHash` in authenticatorData. ([W3C][1])
4. **Token Binding**: if present, enforce per spec. ([W3C][1])
5. **Flags**:

   * Registration: `UP` must be set; `UV` required if configured (passkeys flow: `required`).
   * Authentication: `UP` set; `UV` per policy.
6. **Algorithm allow-list**: only accept configured COSE algs; reject others. ([iana.org][3])
7. **Signature verification**: build signature base and verify with mapped OpenSSL key (ECDSA P-256 w/ SHA-256; RSA-PKCS#1 v1.5 SHA-256; Ed25519).
8. **Counter semantics**: enforce monotonicity unless authenticator uses zero counters (per spec guidance). ([W3C][1])
9. **Attestation**:

   * `none`: accept; record AAGUID; no trust chain.
   * `packed` basic: validate x5c chain minimally (time, KU/EKU, path length if present); verify `alg`; verify signature over `authData || clientDataHash`. `packed` self: verify with credential key. ([iana.org][2])
10. **Unicode normalization:** handle `user.name/displayName` safely; do not use for security decisions.

---

## 6) Passkeys defaults & UX guidance

* **Discoverable credentials** on by default (`residentKey: "required"`, `requireResidentKey: true`) and `userVerification: "required"` for strong phishing-resistant UX. ([W3C][1])
* **Related Origin Requests (optional future):** Support serving `/.well-known/webauthn` JSON to allow sharing one RP ID across sibling sites (spec feature known as ROR). Server helper can generate the file content; enforcement is client-side. ([web.dev][5])

---

## 7) Error taxonomy

* `Passkeys::Errors::InvalidOrigin`
* `Passkeys::Errors::RpIdMismatch`
* `Passkeys::Errors::BadChallenge`
* `Passkeys::Errors::UserVerificationRequired`
* `Passkeys::Errors::UnsupportedAlgorithm`
* `Passkeys::Errors::AttestationUnsupported`
* `Passkeys::Errors::SignatureInvalid`
* `Passkeys::Errors::CounterRollback`

All errors are non-leaky (no credential details in messages).

---

## 8) Testing & conformance

* **Interoperability matrix:** Safari (macOS/iOS), Chrome (Windows Hello, Android), Edge.
* **Vectors:** Build tests from example structures in WebAuthn spec and vendor docs; include CBOR/COSE fixtures and known-good signatures. ([W3C][1])
* **Negative tests:** Corrupt `clientDataJSON`/CBOR, wrong `rpIdHash`, flipped flags, wrong `alg`, malformed x5c, expired cert.
* **Fuzz:** CBOR decoder (lengths, indef form), COSE map keys, base64url padding errors.

---

## 9) Implementation notes (stdlib-only)

* **CBOR:** Implement major types 0–7; definite lengths only in v1; add indefinite as needed. Map to Ruby primitives.
* **COSE → OpenSSL mapping:**

  * **EC2 / P-256 (ES256)**: build `OpenSSL::PKey::EC` from `x`, `y` (uncompressed point).
  * **RSA (RS256)**: `n`, `e` → `OpenSSL::PKey::RSA`.
  * **OKP / Ed25519 (EdDSA)**: `OpenSSL::PKey::PKey.read` or `Ed25519` via OpenSSL.
  * Verify using OpenSSL `#verify` with correct digest / raw modes. (Ed25519 is “pre-hashed: none”.) **Alg IDs from IANA registry**. ([iana.org][3])
* **Attestation ‘packed’:** Parse `attStmt` (`alg`, `sig`, optional `x5c`), validate cert chain minimally; allow self attestation path. Use IANA `fmt` ID `packed`. ([iana.org][2])
* **Binary transport:** Keep raw byte strings internally; only base64url at API edges.

---

## 10) Storage & lifecycle

* **CredentialStore interface** (you implement your DB adapter):

```ruby
module Passkeys::Stores::CredentialStore
  def find_by_id(credential_id_bytes); end
  def list_for_user(user_id_bytes); end
  def create!(record_hash); end
  def update_sign_count!(credential_id_bytes, new_count); end
end
```

* **Replay cache**: store challenges (keyed by random ID) with TTL to prevent replays.

---

## 11) Example server usage

```ruby
# Controller: start registration
options = Passkeys.registration.options(user: { id: uid, name: email, display_name: name })
session[:reg_chal] = options[:challenge]
render json: options

# Controller: finish registration
result = Passkeys.registration.verify(
  client_data_json: params[:clientDataJSON],
  attestation_object: params[:attestationObject]
)
Credential.create!(
  user_id: uid,
  credential_id: result[:credential_id],
  public_key_cose: result[:public_key],
  aaguid: result[:aaguid],
  sign_count: result[:sign_count]
)
head :ok

# Controller: start authentication
options = Passkeys.authentication.options # discoverable (no allowCredentials)
session[:auth_chal] = options[:challenge]
render json: options

# Controller: finish authentication
cred = Credential.find_by!(credential_id: Base64.urlsafe_decode64(params[:rawId]))
result = Passkeys.authentication.verify(
  client_data_json: params[:clientDataJSON],
  authenticator_data: params[:authenticatorData],
  signature: params[:signature],
  raw_id: params[:rawId],
  stored_credential: { id: cred.credential_id, public_key: cred.public_key_cose, sign_count: cred.sign_count }
)
cred.update!(sign_count: result[:new_sign_count], last_used_at: Time.now)
sign_in(user_for(cred.user_id))
```

---

## 12) Extensibility roadmap

* Additional attestation formats (`fido-u2f`, `tpm`, `android-key`, `android-safetynet`, `apple`), keyed by IANA `fmt` IDs. ([iana.org][2])
* WebAuthn L3 features like **Related Origin Requests** helper (generate `.well-known/webauthn`). ([web.dev][5])
* CTAP2 metadata ingestion (FIDO Metadata Service) for AAGUID trust decisions. ([FIDO Alliance][4])

---

## 13) Documentation commitments (with source-of-truth citations)

* **Spec references:** WebAuthn Level 2 (W3C). ([W3C][1])
* **COSE/alg IDs:** IANA COSE registry. ([iana.org][3])
* **Attestation/Extensions registries:** IANA WebAuthn registries. ([iana.org][2])
* **Background/interop:** FIDO/CTAP explainer pages (non-normative). ([FIDO Alliance][4])

---

## 14) Acceptance criteria (for v1.0)

* Register & sign in with **passkeys** on:

  * macOS Safari (Touch ID), iOS Safari (Face/Touch ID), Android Chrome (device passkey), Windows Hello (Edge/Chrome).
* Supports `none` & `packed` (basic/self) with ES256, RS256, Ed25519. (Fail closed for other algs.) ([iana.org][3])
* All normative server checks per spec pass; negative tests block as expected. ([W3C][1])

---

[1]: https://www.w3.org/TR/webauthn-2/?utm_source=chatgpt.com "Web Authentication:"
[2]: https://www.iana.org/assignments/webauthn/webauthn.xhtml?utm_source=chatgpt.com "Web Authentication (WebAuthn)"
[3]: https://www.iana.org/assignments/cose/cose.xhtml?utm_source=chatgpt.com "CBOR Object Signing and Encryption (COSE)"
[4]: https://fidoalliance.org/specifications/?utm_source=chatgpt.com "User Authentication Specifications Overview - FIDO Alliance"
[5]: https://web.dev/articles/webauthn-related-origin-requests?utm_source=chatgpt.com "Allow passkey reuse across your sites with Related Origin Requests"
