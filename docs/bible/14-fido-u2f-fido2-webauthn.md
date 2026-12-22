# FIDO U2F, FIDO2/CTAP2 and WebAuthn

FIDO is the family of protocols that made hardware security keys
mainstream. Unlike PIV or OpenPGP, a FIDO authenticator does not expose
named keys that applications can use for arbitrary signatures: it creates a
fresh key pair **per relying party**, binds it to the relying party
identifier, and signs only challenges wrapped in a structure that includes
that identifier. That design gives FIDO its key property, **phishing
resistance**, and also explains its limits (no general-purpose signing, no
decryption, no shared keys between sites).

This chapter goes from the wire upward: USB HID transport (CTAPHID), the
legacy U2F raw messages (CTAP1), the CBOR-based CTAP2 commands with their
integer-keyed maps, the PIN/UV protocol, extensions (`hmac-secret`,
`credProtect`, `largeBlob`), then the W3C WebAuthn API, attestation and
passkeys, and finally the Linux side: `libfido2`, `fido2-tools`, `hidraw`
permissions and troubleshooting.

## Specification landscape

| Specification | Publisher | Status (consulted 2026-12-21) | Scope |
|---|---|---|---|
| U2F 1.0 / 1.1 / 1.2 (raw message format, HID protocol) | FIDO Alliance | 2014–2017, superseded by CTAP1 naming | Second factor, P-256 only, no PIN |
| CTAP 2.0 | FIDO Alliance | Proposed Standard 2019 | CBOR commands, resident keys, clientPIN v1 |
| CTAP 2.1 | FIDO Alliance | Proposed Standard 2021 | credentialManagement, bioEnrollment, largeBlobs, pinUvAuthToken permissions, PIN protocol 2, config, enterprise attestation |
| CTAP 2.2 | FIDO Alliance | Published 2025 (verify exact status) | Hybrid transport (phone as authenticator), persistent PUAT, additional getInfo fields, `hmac-secret-mc` |
| WebAuthn Level 2 | W3C | Recommendation, April 2021 | JavaScript API, attestation formats, extensions |
| WebAuthn Level 3 | W3C | Candidate Recommendation (verify) | Passkey related additions: backup flags, `prf`, conditional mediation, JSON serialization |

Terminology mapping:

| Term | Meaning |
|---|---|
| FIDO2 | WebAuthn (browser API) + CTAP2 (authenticator protocol) |
| CTAP1 | The U2F raw message format, carried over CTAPHID or NFC/BLE |
| Authenticator | The hardware (or platform) component holding keys |
| Client / platform | Browser, OS or library (libfido2) talking CTAP to the authenticator |
| Relying Party (RP) | The service (website, SSH server, PAM module) |
| RP ID | Domain string identifying the RP (`example.com`), or `ssh:` / `pam://` style strings for non-web uses |
| Credential | A key pair + credential ID scoped to an RP ID |
| Discoverable credential (resident key, passkey) | Credential stored on the authenticator with user info, usable without the RP sending its ID |

## Architecture on Linux

![FIDO stack on Linux, from the relying party to the authenticator](diagrams/14-fido-linux-stack.svg)

Browsers implement CTAP themselves (Chromium has its own `device/fido`
code over `hidraw`; Firefox uses its `authenticator-rs` Rust crate). Native
software (OpenSSH, `pam_u2f`, `systemd-cryptenroll`, `fido2-tools`) uses
Yubico's **libfido2**. All of them open `/dev/hidrawN` directly: there is
no daemon equivalent to `pcscd`, so the only access control is the file
permission on the hidraw node.

## CTAPHID: FIDO over USB HID

### HID descriptor

A FIDO USB interface is a HID class interface (no driver needed on any OS)
with:

| Item | Value |
|---|---|
| Usage Page | `0xF1D0` (FIDO Alliance) |
| Usage | `0x01` (CTAPHID) |
| Input report | 64 bytes, usage `0x20` |
| Output report | 64 bytes, usage `0x21` |
| Endpoints | Interrupt IN and OUT, 64-byte max packet, typically 5 ms polling |

The Linux kernel `hid-generic` driver binds and exposes `/dev/hidrawN`.
`systemd-udevd` identifies FIDO devices by parsing the report descriptor
(the `fido_id` builtin, see the permissions section).

```bash
for d in /sys/class/hidraw/hidraw*; do
  printf '%s ' "$d"; cat "$d/device/uevent" | grep -E 'HID_NAME' ; done
sudo usbhid-dump -d 1050: -e descriptor | head    # dump report descriptor
```

### Packet framing

Every 64-byte report starts with a 4-byte **channel ID (CID)**. A message is
split into one initialization packet and up to 128 continuation packets.

Initialization packet:

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | CID |
| 4 | 1 | CMD (bit 7 set, e.g. `0x90` = CBOR) |
| 5 | 1 | BCNTH: payload length high byte |
| 6 | 1 | BCNTL: payload length low byte |
| 7 | 57 | Data |

Continuation packet:

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | CID |
| 4 | 1 | SEQ, `0x00`–`0x7F` (bit 7 clear) |
| 5 | 59 | Data |

Maximum message size: 57 + 128 × 59 = **7609 bytes**. Authenticators
advertise a smaller `maxMsgSize` (often 1200 or 2048 bytes) in GetInfo.

### CTAPHID commands

| Command | Code (with bit 7) | Direction / meaning |
|---|---|---|
| `CTAPHID_PING` | `0x81` | Echo |
| `CTAPHID_MSG` | `0x83` | Carry a CTAP1/U2F APDU |
| `CTAPHID_LOCK` | `0x84` | Exclusive lock for N seconds (optional) |
| `CTAPHID_INIT` | `0x86` | Allocate a channel / resynchronize |
| `CTAPHID_WINK` | `0x88` | Blink LED (optional) |
| `CTAPHID_CBOR` | `0x90` | Carry a CTAP2 CBOR command |
| `CTAPHID_CANCEL` | `0x91` | Cancel pending CBOR request |
| `CTAPHID_KEEPALIVE` | `0xBB` | Authenticator to host: status 1 PROCESSING, 2 UPNEEDED |
| `CTAPHID_ERROR` | `0xBF` | Error code (1 invalid cmd, 2 invalid par, 3 invalid len, 4 invalid seq, 5 msg timeout, 6 channel busy, 0x0B invalid channel, ...) |

### Channel allocation

The client sends `CTAPHID_INIT` on the **broadcast CID** `FF FF FF FF` with
an 8-byte nonce. The response (on the broadcast CID) contains:

| Bytes | Field |
|---|---|
| 8 | Nonce echoed |
| 4 | New CID allocated for this client |
| 1 | CTAPHID protocol version (2) |
| 1 | Major device version |
| 1 | Minor device version |
| 1 | Build device version |
| 1 | Capabilities: `0x01` WINK, `0x04` CBOR, `0x08` NMSG (no CTAPHID_MSG, i.e. no U2F) |

Example (hex, one 64-byte report each, padding zeros omitted):

```text
host -> dev  FFFFFFFF 86 0008 1122334455667788
dev  -> host FFFFFFFF 86 0011 1122334455667788 0400A1B2 02 05 07 01 05
             new CID = 0400A1B2, protocol 2, firmware 5.7.1, caps = WINK|CBOR
host -> dev  0400A1B2 90 0001 04                 authenticatorGetInfo
dev  -> host 0400A1B2 90 01xx 00 A9 01 83 66 55 32 46 5F 56 32 ...
             status 00 OK, CBOR map with 9 entries, key 1 versions ["U2F_V2", ...]
```

Channels allow several applications (browser + ssh) to talk to the key
concurrently; the authenticator processes one transaction at a time and
answers `CTAPHID_ERROR 0x06 (channel busy)` to the others.

## U2F / CTAP1 raw messages

U2F messages are ISO 7816-4 style APDUs (extended length encoding), carried
in `CTAPHID_MSG` or directly over NFC (AID `A0 00 00 06 47 2F 00 01`).

| INS | Command |
|---|---|
| `0x01` | U2F_REGISTER |
| `0x02` | U2F_AUTHENTICATE |
| `0x03` | U2F_VERSION (returns `U2F_V2`) |

### Registration

Request data (64 bytes): `challenge parameter` (32, SHA-256 of client data)
then `application parameter` (32, SHA-256 of the AppID / origin).

Response:

| Field | Length | Notes |
|---|---|---|
| Reserved | 1 | `0x05` |
| User public key | 65 | Uncompressed P-256 point `04 || X || Y` |
| Key handle length | 1 | L |
| Key handle | L | Opaque; on YubiKey it wraps the private key (encrypted with a device master key) plus a MAC over the app parameter |
| Attestation certificate | variable | X.509 DER (batch certificate) |
| Signature | variable | ECDSA over `00 || appParam || chalParam || keyHandle || pubKey`, with the attestation key |

### Authentication

P1 control byte: `0x07` check-only (does this key handle belong to me?
answers `69 85` if yes), `0x03` enforce user presence and sign, `0x08`
don't enforce user presence and sign.

Request: `chalParam (32) || appParam (32) || L (1) || keyHandle (L)`.

Response: `user presence byte (1) || counter (4, big-endian) || signature`,
signature over `appParam || UP || counter || chalParam`.

| Status word | Meaning |
|---|---|
| `90 00` | Success |
| `69 85` | Conditions not satisfied: user presence required (client retries while blinking) |
| `6A 80` | Wrong data: key handle not valid for this appParam (or this device) |
| `67 00` | Wrong length |
| `6D 00` | INS not supported |

![Legacy U2F registration and authentication](diagrams/14-u2f-register.svg)

### Why key handles make storage unlimited

A U2F key never stores credentials: the private key (or a seed to derive it)
is encrypted into the key handle, which the RP stores and returns. The token
only needs its master secret. That is why a U2F key works on unlimited sites
and why "non-discoverable" CTAP2 credentials work the same way. The flip side:
the RP must send the key handle (credential ID) at login, so the username
has to be typed first.

## CTAP2

### Encoding

A CTAP2 request is `command byte || CBOR map`; the response is `status
byte || CBOR map`. Maps use **small integer keys** (not strings) to keep
messages short, and authenticators require **canonical CTAP2 CBOR**
(definite lengths, map keys sorted, no floats/tags in most fields).

### Command list

| Code | Command | Since |
|---|---|---|
| `0x01` | authenticatorMakeCredential | 2.0 |
| `0x02` | authenticatorGetAssertion | 2.0 |
| `0x04` | authenticatorGetInfo | 2.0 |
| `0x06` | authenticatorClientPIN | 2.0 |
| `0x07` | authenticatorReset | 2.0 |
| `0x08` | authenticatorGetNextAssertion | 2.0 |
| `0x09` | authenticatorBioEnrollment | 2.1 (`0x40` prototype) |
| `0x0A` | authenticatorCredentialManagement | 2.1 (`0x41` prototype) |
| `0x0B` | authenticatorSelection | 2.1 |
| `0x0C` | authenticatorLargeBlobs | 2.1 |
| `0x0D` | authenticatorConfig | 2.1 |

### authenticatorMakeCredential (0x01)

| Key | Name | Type | Required |
|---|---|---|---|
| `0x01` | clientDataHash | bytes (32) | yes |
| `0x02` | rp | map `{id, name}` | yes |
| `0x03` | user | map `{id (bytes ≤ 64), name, displayName}` | yes |
| `0x04` | pubKeyCredParams | array of `{alg, type:"public-key"}` | yes |
| `0x05` | excludeList | array of credential descriptors | no |
| `0x06` | extensions | map | no |
| `0x07` | options | map `{rk: bool, up, uv}` | no |
| `0x08` | pinUvAuthParam | bytes | if PIN set and UV wanted |
| `0x09` | pinUvAuthProtocol | uint (1 or 2) | with 0x08 |
| `0x0A` | enterpriseAttestation | uint (1 or 2) | no (2.1) |

Response keys: `0x01` fmt (string), `0x02` authData (bytes), `0x03` attStmt
(map), `0x04` epAtt, `0x05` largeBlobKey.

A minimal request in CBOR diagnostic notation:

```text
01                                  # authenticatorMakeCredential
{ 1: h'687134968222EC17202E42505F8ED2B16AE22F16BB05B88C25DB9E602645F141',
  2: {"id": "example.com", "name": "Example"},
  3: {"id": h'3082019330820138', "name": "alice", "displayName": "Alice"},
  4: [{"alg": -7, "type": "public-key"}, {"alg": -8, "type": "public-key"}],
  7: {"rk": true} }
```

### Authenticator data (authData)

| Offset | Length | Field |
|---|---|---|
| 0 | 32 | rpIdHash = SHA-256(RP ID) |
| 32 | 1 | flags |
| 33 | 4 | signCount (big-endian) |
| 37 | var | attestedCredentialData (only if AT flag): AAGUID (16) + credentialIdLength (2) + credentialId + credentialPublicKey (COSE_Key, CBOR) |
| … | var | extensions (CBOR map, if ED flag) |

Flags byte:

| Bit | Mask | Name | Meaning |
|---|---|---|---|
| 0 | `0x01` | UP | User present (touch) |
| 2 | `0x04` | UV | User verified (PIN or biometric) |
| 3 | `0x08` | BE | Backup eligible (credential may be synced) |
| 4 | `0x10` | BS | Backed up (currently synced) |
| 6 | `0x40` | AT | Attested credential data included |
| 7 | `0x80` | ED | Extension data included |

A COSE_Key for ES256 (P-256) looks like:

```text
{ 1: 2,      # kty: EC2
  3: -7,     # alg: ES256
 -1: 1,      # crv: P-256
 -2: h'...32 bytes X...',
 -3: h'...32 bytes Y...' }
```

| COSE alg | Value | Notes |
|---|---|---|
| ES256 | -7 | ECDSA P-256 SHA-256; mandatory for interop |
| EdDSA | -8 | Ed25519 (YubiKey 5.2+, verify on others) |
| ES384 | -35 | P-384 |
| RS256 | -257 | RSA PKCS#1 v1.5, used by Windows Hello TPM |
| ESP256 | -9 | Fully specified ES256 (newer drafts, verify) |

### authenticatorGetAssertion (0x02)

| Key | Name | Notes |
|---|---|---|
| `0x01` | rpId | string |
| `0x02` | clientDataHash | 32 bytes |
| `0x03` | allowList | credential descriptors; empty = discoverable lookup |
| `0x04` | extensions | e.g. hmac-secret |
| `0x05` | options | `{up, uv}` |
| `0x06` | pinUvAuthParam | HMAC with the PIN token |
| `0x07` | pinUvAuthProtocol | 1 or 2 |

Response: `0x01` credential descriptor, `0x02` authData (without
attested data), `0x03` signature over `authData || clientDataHash`,
`0x04` user (for discoverable credentials), `0x05` numberOfCredentials
(more available via getNextAssertion `0x08`), `0x06` userSelected,
`0x07` largeBlobKey.

### authenticatorGetInfo (0x04)

| Key | Field | Example (YubiKey 5, firmware 5.7) |
|---|---|---|
| `0x01` | versions | `["U2F_V2", "FIDO_2_0", "FIDO_2_1_PRE", "FIDO_2_1"]` |
| `0x02` | extensions | `["credProtect", "hmac-secret", "largeBlobKey", "credBlob", "minPinLength"]` |
| `0x03` | aaguid | 16 bytes identifying the model |
| `0x04` | options | `{rk, up, plat, clientPin, credMgmt, authnrCfg, largeBlobs, pinUvAuthToken, setMinPINLength, makeCredUvNotRqd, alwaysUv, ep, uv, bioEnroll}` |
| `0x05` | maxMsgSize | 1200 |
| `0x06` | pinUvAuthProtocols | `[2, 1]` |
| `0x07` | maxCredentialCountInList | 8 |
| `0x08` | maxCredentialIdLength | 128 |
| `0x09` | transports | `["nfc", "usb"]` |
| `0x0A` | algorithms | `[{alg:-7}, {alg:-8}]` |
| `0x0B` | maxSerializedLargeBlobArray | 1024 |
| `0x0C` | forcePINChange | bool |
| `0x0D` | minPINLength | 4 |
| `0x0E` | firmwareVersion | integer |
| `0x0F` | maxCredBlobLength | 32 |
| `0x14` | remainingDiscoverableCredentials | e.g. 100 |

The example values are indicative; read your own device with
`fido2-token -I /dev/hidrawN` (verify field presence per firmware).

Option semantics: an option absent means "not supported"; present and
`false` means "supported but not configured" (for example `clientPin:
false` = no PIN set yet).

### authenticatorClientPIN (0x06)

| Sub-command | Code |
|---|---|
| getPINRetries | `0x01` |
| getKeyAgreement | `0x02` |
| setPIN | `0x03` |
| changePIN | `0x04` |
| getPinToken (2.0, no permissions) | `0x05` |
| getPinUvAuthTokenUsingUvWithPermissions | `0x06` |
| getUVRetries | `0x07` |
| getPinUvAuthTokenUsingPinWithPermissions | `0x09` |

Parameters: `0x01` pinUvAuthProtocol, `0x02` subCommand, `0x03`
keyAgreement (platform COSE key), `0x04` pinUvAuthParam, `0x05`
newPinEnc, `0x06` pinHashEnc, `0x09` permissions, `0x0A` rpId.

PIN/UV auth protocols:

| | Protocol 1 | Protocol 2 |
|---|---|---|
| Key agreement | ECDH P-256 | ECDH P-256 |
| Shared secret | SHA-256(Z.x) | HKDF-SHA-256 → separate HMAC key and AES key |
| Encryption | AES-256-CBC, IV = 0 | AES-256-CBC, random IV prepended |
| Authentication | HMAC-SHA-256 truncated to 16 bytes | HMAC-SHA-256 full 32 bytes |

![Obtaining a pinUvAuthToken with PIN protocol 2](diagrams/14-clientpin-token.svg)

The PIN is never sent in clear: the platform sends
`pinHashEnc = Encrypt(shared, LEFT(SHA-256(PIN), 16))`. Rules: minimum 4
Unicode code points (raised by `setMinPINLength` or the device policy;
YubiKey firmware 5.7 defaults to a higher minimum in some configurations,
verify), maximum 63 bytes UTF-8; **8 retries** in total, and after 3
consecutive wrong PINs the authenticator requires a power cycle (re-insert)
before accepting more attempts. At zero retries the PIN is blocked and only
`authenticatorReset` helps, which deletes all credentials.

Permissions in a 2.1 token (bitmask `0x09`): `0x01` mc (makeCredential),
`0x02` ga (getAssertion), `0x04` cm (credentialManagement), `0x08` be
(bioEnrollment), `0x10` lbw (largeBlobWrite), `0x20` acfg
(authenticatorConfig). Tokens for `mc`/`ga` are bound to one rpId.

### authenticatorReset (0x07)

Deletes all credentials, the PIN and the master key (all non-discoverable
credentials become unusable too). The specification lets authenticators
restrict reset to a short window after power-up and require user
presence; YubiKeys accept it only within a few seconds of insertion and with
a touch (verify the exact window: ykman prompts you to re-insert).

### authenticatorCredentialManagement (0x0A)

| Sub-command | Code |
|---|---|
| getCredsMetadata | `0x01` |
| enumerateRPsBegin | `0x02` |
| enumerateRPsGetNextRP | `0x03` |
| enumerateCredentialsBegin | `0x04` |
| enumerateCredentialsGetNextCredential | `0x05` |
| deleteCredential | `0x06` |
| updateUserInformation | `0x07` |

Only discoverable credentials can be listed (the others are not stored).
Requires a PIN token with permission `cm`.

### Status codes (selection)

| Code | Name | Typical cause |
|---|---|---|
| `0x00` | CTAP2_OK | |
| `0x01` | CTAP1_ERR_INVALID_COMMAND | Command not supported |
| `0x02` | CTAP1_ERR_INVALID_PARAMETER | |
| `0x14` | CTAP2_ERR_MISSING_PARAMETER | |
| `0x19` | CTAP2_ERR_CREDENTIAL_EXCLUDED | Key already registered (excludeList hit) |
| `0x27` | CTAP2_ERR_OPERATION_DENIED | User refused / reset outside window |
| `0x28` | CTAP2_ERR_KEY_STORE_FULL | No room for discoverable credential |
| `0x2D` | CTAP2_ERR_KEEPALIVE_CANCEL | Client sent CTAPHID_CANCEL |
| `0x2E` | CTAP2_ERR_NO_CREDENTIALS | No matching credential |
| `0x2F` | CTAP2_ERR_USER_ACTION_TIMEOUT | No touch in time |
| `0x31` | CTAP2_ERR_PIN_INVALID | Wrong PIN |
| `0x32` | CTAP2_ERR_PIN_BLOCKED | Retries exhausted |
| `0x33` | CTAP2_ERR_PIN_AUTH_INVALID | Bad pinUvAuthParam |
| `0x34` | CTAP2_ERR_PIN_AUTH_BLOCKED | 3 consecutive failures, re-insert |
| `0x35` | CTAP2_ERR_PIN_NOT_SET | |
| `0x36` | CTAP2_ERR_PUAT_REQUIRED (PIN_REQUIRED) | UV/PIN needed for this operation |
| `0x37` | CTAP2_ERR_PIN_POLICY_VIOLATION | PIN too short / forbidden |

## Extensions

| Extension | Where | Purpose |
|---|---|---|
| `credProtect` | makeCredential | Protection level: 1 UV optional; 2 UV optional with credential ID list (discoverable lookup without allowList needs UV); 3 UV required always |
| `hmac-secret` | make + getAssertion | Per-credential symmetric secret: returns HMAC-SHA-256(CredRandom, salt). Used by `systemd-cryptenroll`, `pam_u2f` is not; WebAuthn exposes it as `prf` |
| `hmac-secret-mc` | makeCredential (2.2) | Get the HMAC output already at creation (verify support) |
| `credBlob` | makeCredential / getAssertion | Small (≤ 32 bytes typical) opaque blob stored with a discoverable credential |
| `largeBlobKey` + command `0x0C` | | Per-credential 32-byte key to encrypt entries in the shared large-blob array (AES-256-GCM); array ends with LEFT(SHA-256(array),16) |
| `minPinLength` | makeCredential | Lets an authorized RP read the minimum PIN length |
| `credProps` | WebAuthn client side | Tells the RP whether a discoverable credential was created (`rk`) |

`hmac-secret` details: at creation the authenticator stores two random
32-byte values per credential, one for use with UV and one without. At
assertion, the platform sends `{1: keyAgreement, 2: saltEnc, 3: saltAuth,
4: pinUvAuthProtocol}`; the authenticator decrypts one or two 32-byte salts
and returns `Encrypt(HMAC-SHA-256(CredRandom, salt1) [|| HMAC(..., salt2)])`.
The output is stable for a given credential and salt, making it suitable as
a disk-encryption key. WebAuthn `prf` maps an input to the salt as
`SHA-256("WebAuthn PRF" || 0x00 || input)`, so the two worlds produce
different outputs for the same user input.

## WebAuthn

### The API

```javascript
// Registration
const cred = await navigator.credentials.create({ publicKey: {
  challenge: serverChallenge,                    // >= 16 random bytes
  rp: { id: "example.com", name: "Example" },
  user: { id: userHandle, name: "alice", displayName: "Alice" },
  pubKeyCredParams: [{ type: "public-key", alg: -8 }, { type: "public-key", alg: -7 }],
  authenticatorSelection: { residentKey: "required", userVerification: "required" },
  attestation: "direct",
  extensions: { credProps: true }
}});

// Authentication
const assertion = await navigator.credentials.get({ publicKey: {
  challenge: serverChallenge,
  rpId: "example.com",
  allowCredentials: [],            // empty: discoverable credential / passkey
  userVerification: "preferred"
}});
```

### clientDataJSON and origin binding

The browser, not the page, builds:

```json
{"type":"webauthn.get",
 "challenge":"3q2-7w...",
 "origin":"https://login.example.com",
 "crossOrigin":false}
```

`clientDataHash = SHA-256(clientDataJSON)` is what the authenticator signs
together with `authData`, whose first 32 bytes are `SHA-256(rpId)`.

![WebAuthn registration over CTAP2](diagrams/14-webauthn-registration.svg)

![WebAuthn authentication over CTAP2](diagrams/14-webauthn-authentication.svg)

The RP verifies, in order (abridged from WebAuthn section 7):

1. `type` is `webauthn.create` / `webauthn.get`.
2. `challenge` equals the one it issued (single use, short lifetime).
3. `origin` is an expected origin (scheme + host + port).
4. `rpIdHash` equals SHA-256 of its RP ID.
5. UP flag set; UV flag set if required by policy.
6. Signature valid with the stored public key (or attestation key at registration).
7. `signCount` greater than stored value, if either is non-zero (clone detection).

### Why this is phishing-resistant

RP ID rules: the page at `https://login.example.com` may use RP ID
`login.example.com` or `example.com` (a registrable suffix), never
`example.net`. A phishing site `https://examp1e.com` can relay the user's
password but not obtain a valid assertion:

* The browser refuses an RP ID that is not a suffix of the attacker's origin.
* If the attacker uses its own RP ID, the authenticator has no credential for
  `SHA-256("examp1e.com")` (or the key handle does not verify against that
  appParam), so nothing usable is signed.
* Even if a signature were produced, `origin` in clientDataJSON would say
  `https://examp1e.com` and the real RP rejects it.

Real-time adversary-in-the-middle proxies (Evilginx style) defeat TOTP and
push notifications but not WebAuthn. Remaining attack surface: account
recovery flows, weaker fallback factors, session-cookie theft after login,
and malware on the client.

### User presence vs user verification

| | User presence (UP) | User verification (UV) |
|---|---|---|
| Proof | Someone touched the key | The legitimate user: PIN, biometric |
| Factor | Possession | Possession + knowledge/inherence |
| Flag | `0x01` | `0x04` |
| WebAuthn option | always (except silent) | `userVerification: required / preferred / discouraged` |
| Typical use | Second factor after password | Passwordless / passkey login |

### Attestation

| Format (`fmt`) | Used by | Statement |
|---|---|---|
| `packed` | Most FIDO2 keys | `{alg, sig, x5c}` (batch cert) or self attestation (no x5c) |
| `fido-u2f` | U2F-only keys via CTAP1 | `{sig, x5c}` |
| `tpm` | Windows Hello | TPM quote structures (`certInfo`, `pubArea`) |
| `android-key` | Android Keystore | Key attestation chain |
| `android-safetynet` | Old Android | JWS (deprecated) |
| `apple` | Apple platform authenticators (anonymized) | `x5c` |
| `none` | Default when RP asks `attestation: "none"` | Empty map |

Attestation certificates are issued per batch (at least 100,000 devices per
FIDO privacy guidance) so they do not identify an individual. The RP maps the
AAGUID to metadata from the **FIDO Metadata Service (MDS3)** to learn model,
certification level and known vulnerabilities. Enterprise attestation (CTAP
2.1 `ep`) allows a uniquely identifying certificate for pre-provisioned
corporate devices, only for RP IDs configured by the vendor or enterprise.

### Passkeys and discoverable credentials

A **passkey** is a discoverable FIDO credential. Two kinds exist:

| | Device-bound passkey (security key) | Synced passkey (platform) |
|---|---|---|
| Storage | On the key, limited slots | Cloud keychain (Apple, Google, password managers) |
| BE / BS flags | 0 / 0 | 1 / 1 |
| Attestation | Possible (AAGUID, batch cert) | Usually `none` |
| Loss | Credential lost with the key: register a backup key | Restored from account |
| Assurance | High (AAL3 capable) | Lower: depends on sync provider |

Storage capacity: YubiKey 5 with firmware before 5.7 holds 25 discoverable
credentials, firmware 5.7+ holds 100 (Yubico data sheets, consulted
2026-12-21; verify on your model with `ykman fido info` or
`remainingDiscoverableCredentials`). Non-discoverable credentials are
unlimited.

Conditional mediation (`mediation: "conditional"`) lets the browser offer
passkeys in the username field autofill; hybrid transport (CTAP 2.2, also
called caBLE) lets a phone act as a roaming authenticator over BLE proximity
plus a cloud tunnel; Linux support for hybrid exists in Chromium (verify
current Firefox support).

## Linux tooling

### Packages

```bash
# Debian / Ubuntu
sudo apt install libfido2-1 fido2-tools yubikey-manager libpam-u2f
# Fedora / RHEL (EPEL for some)
sudo dnf install libfido2 fido2-tools yubikey-manager pam-u2f
```

### fido2-token

```bash
fido2-token -L                         # list devices: /dev/hidraw4: vendor=0x1050, product=0x0407 (Yubico YubiKey OTP+FIDO+CCID)
fido2-token -I /dev/hidraw4            # getInfo: versions, options, aaguid, pin retries
fido2-token -S /dev/hidraw4            # set PIN
fido2-token -C /dev/hidraw4            # change PIN
fido2-token -I -c /dev/hidraw4         # credential metadata (count, remaining)
fido2-token -L -r /dev/hidraw4         # list RPs with discoverable credentials (PIN)
fido2-token -L -k ssh: /dev/hidraw4    # list credentials for RP "ssh:"
fido2-token -D -i CREDID /dev/hidraw4  # delete a credential (base64 id)
fido2-token -R /dev/hidraw4            # reset (re-insert first; deletes everything)
fido2-token -S -l 8 /dev/hidraw4       # set minimum PIN length (2.1)
fido2-token -S -e /dev/hidraw4         # enable enterprise attestation (if supported)
```

### fido2-cred and fido2-assert: a full round trip

`fido2-cred -M` reads its parameters from a text file, one per line:
client data hash (base64), RP ID, user name, user ID (base64).

```bash
D=/dev/hidraw4
head -c 32 /dev/urandom | base64 > cred_param          # clientDataHash
echo "example.com"           >> cred_param
echo "alice"                 >> cred_param
head -c 32 /dev/urandom | base64 >> cred_param        # user id

fido2-cred -M -i cred_param -o cred $D es256          # touch the key
fido2-cred -V -i cred -o pubkey es256                 # verify attestation, extract pubkey
# cred contains: clientDataHash, rpId, fmt, authData, credential id, sig, x5c

# Assertion: clientDataHash, rpId, credential id
head -c 32 /dev/urandom | base64 > assert_param
echo "example.com" >> assert_param
sed -n 5p cred >> assert_param                         # credential id line (verify line order with your version)
fido2-assert -G -i assert_param -o assert $D
fido2-assert -V -i assert pubkey es256 && echo "assertion valid"
```

Options: `-r` create a discoverable credential, `-v` require UV (PIN),
`-h` request `hmac-secret`, `-c` set credProtect level, `-b` largeBlobKey.

### ykman fido

```bash
ykman fido info
ykman fido access change-pin
ykman fido access verify-pin
ykman fido credentials list          # discoverable credentials (PIN)
ykman fido credentials delete ID
ykman fido config toggle-always-uv   # 2.1 alwaysUv
ykman fido config enable-ep-attestation
ykman fido reset
ykman config usb --disable U2F       # disable the FIDO interface entirely (careful)
```

### Minimal libfido2 C example

```c
#include <fido.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    fido_init(0);
    fido_dev_info_t *list = fido_dev_info_new(16);
    size_t n = 0;
    fido_dev_info_manifest(list, 16, &n);
    if (n == 0) { fprintf(stderr, "no FIDO device\n"); return 1; }
    const char *path = fido_dev_info_path(fido_dev_info_ptr(list, 0));

    fido_dev_t *dev = fido_dev_new();
    if (fido_dev_open(dev, path) != FIDO_OK) return 1;

    fido_cred_t *cred = fido_cred_new();
    unsigned char cdh[32] = {0}, uid[16] = {1};
    fido_cred_set_type(cred, COSE_ES256);
    fido_cred_set_clientdata_hash(cred, cdh, sizeof cdh);
    fido_cred_set_rp(cred, "example.com", "Example");
    fido_cred_set_user(cred, uid, sizeof uid, "alice", "Alice", NULL);

    int r = fido_dev_make_cred(dev, cred, NULL /* PIN */);
    printf("make_cred: %s, cred id len %zu\n", fido_strerr(r), fido_cred_id_len(cred));

    fido_cred_free(&cred);
    fido_dev_close(dev);
    fido_dev_free(&dev);
    fido_dev_info_free(&list, 16);
    return r != FIDO_OK;
}
```

```bash
cc -o mkcred mkcred.c $(pkg-config --cflags --libs libfido2)
FIDO_DEBUG=1 ./mkcred       # FIDO_DEBUG prints every CTAPHID frame
```

### Python (python-fido2)

```python
from fido2.hid import CtapHidDevice
from fido2.ctap2 import Ctap2

dev = next(CtapHidDevice.list_devices())
ctap = Ctap2(dev)
info = ctap.get_info()
print(info.versions, info.aaguid, info.options)
```

## hidraw permissions and udev

Because FIDO clients open `/dev/hidrawN` directly, the logged-in user needs
read/write access. Two mechanisms coexist:

1. **systemd generic rule** (systemd 244+): `60-fido-id.rules` runs the
   `fido_id` builtin on every hidraw device; if the report descriptor
   contains usage page `0xF1D0`, it sets `ID_SECURITY_TOKEN=1`.
   `70-uaccess.rules` then tags such devices with `uaccess`, and
   `systemd-logind` grants an ACL to the user of the active local seat.
2. **Vendor list** `70-u2f.rules`, historically from `libu2f-host`, now
   shipped by libfido2 (`udev/70-u2f.rules`), matching vendor/product IDs:

```text
# /etc/udev/rules.d/70-u2f.rules (excerpt)
ACTION!="add|change", GOTO="u2f_end"
KERNEL=="hidraw*", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1050", ATTRS{idProduct}=="0113|0114|0115|0116|0120|0121|0200|0402|0403|0406|0407|0410", TAG+="uaccess", GROUP="plugdev", MODE="0660"
LABEL="u2f_end"
```

Check:

```bash
udevadm info -q property -n /dev/hidraw4 | grep -E 'ID_SECURITY_TOKEN|ID_VENDOR|TAGS'
getfacl /dev/hidraw4          # user:alice:rw- expected on the active seat
sudo udevadm control --reload && sudo udevadm trigger -s hidraw
```

> **Note.** `uaccess` only applies to sessions registered by logind on a
> local seat. Over SSH, in containers or for system services (a PAM module
> running for `sshd`, a daemon), no ACL is granted: use a group (`plugdev`)
> or pass the device explicitly (`--device /dev/hidraw4` for containers).

Yubico USB product IDs (YubiKey 4/5 series; verify against Yubico's USB ID
list):

| PID | Interfaces enabled |
|---|---|
| `0x0401` | OTP |
| `0x0402` | FIDO |
| `0x0403` | OTP + FIDO |
| `0x0404` | CCID |
| `0x0405` | OTP + CCID |
| `0x0406` | FIDO + CCID |
| `0x0407` | OTP + FIDO + CCID |
| `0x0120` | Security Key by Yubico (FIDO only) |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `fido2-token -L` lists nothing | No hidraw access or FIDO interface disabled | `ls -l /dev/hidraw*`, `getfacl`, udev rules; `ykman info` to see enabled interfaces |
| Works as root only | uaccess not applied (remote session, old systemd) | Install `70-u2f.rules` with `GROUP`/`MODE`, add user to group |
| `FIDO_ERR_PIN_REQUIRED` | Operation needs UV and PIN is set | Supply PIN (`-v` / prompt) |
| `FIDO_ERR_PIN_AUTH_BLOCKED` | 3 wrong PINs in a row | Unplug and re-insert |
| `FIDO_ERR_PIN_BLOCKED` | 8 wrong PINs total | `ykman fido reset` (destroys all FIDO credentials) |
| `FIDO_ERR_KEY_STORE_FULL` | Discoverable slots full | Delete with `ykman fido credentials delete` |
| `FIDO_ERR_RX` / timeouts in VMs | USB passthrough of HID interface flaky | Pass the whole USB device, not only HID; disable autosuspend |
| Browser in Flatpak/Snap cannot see key | Sandbox lacks hidraw | Flatpak: `--device=all`; Snap: `u2f-devices` interface (`snap connect firefox:u2f-devices`) |
| Reset refused (`OPERATION_DENIED`) | Not within window after insertion | Re-insert and run reset immediately |
| Signature counter regression warnings at RP | Same credential used on cloned/synced authenticator, or counter 0 | Expected for synced passkeys (counter 0) |

Debugging:

```bash
FIDO_DEBUG=1 fido2-token -I /dev/hidraw4 2>&1 | head -50
sudo modprobe usbmon; sudo tshark -i usbmon1 -Y usbhid   # raw 64-byte reports
```

## Security notes

* FIDO keys are only as strong as **account recovery**: if the RP lets users
  fall back to SMS, phishing moves there. Register at least two keys.
* `UP` without `UV` proves presence, not identity: a stolen key plus a
  password guess suffices for 2FA flows. Set a PIN for passwordless flows.
* Non-discoverable credentials on a YubiKey depend on the device master
  secret: `reset` invalidates all of them silently at every RP.
* Attestation validation is optional for most consumer RPs; enterprises that
  require specific models must check AAGUID against MDS3 and the
  attestation chain.
* Firmware is not updatable on YubiKeys: a vulnerability (for example the
  2024 EUCLEAK ECDSA side channel, firmware below 5.7) requires replacing
  the device if it is in your threat model.

## Sources

1. FIDO Alliance, Client to Authenticator Protocol (CTAP) 2.1 Proposed Standard, https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html, consulted 2026-12-21.
2. FIDO Alliance, Client to Authenticator Protocol (CTAP) 2.2, https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html (verify URL), consulted 2026-12-21.
3. FIDO Alliance, FIDO U2F Raw Message Formats v1.2, https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html, consulted 2026-12-21.
4. FIDO Alliance, FIDO U2F HID Protocol v1.2, https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-hid-protocol-v1.2-ps-20170411.html, consulted 2026-12-21.
5. W3C, Web Authentication: An API for accessing Public Key Credentials Level 2, https://www.w3.org/TR/webauthn-2/, consulted 2026-12-21.
6. W3C, Web Authentication Level 3, https://www.w3.org/TR/webauthn-3/, consulted 2026-12-21.
7. RFC 8152 / RFC 9053 CBOR Object Signing and Encryption (COSE), IETF, https://www.rfc-editor.org/rfc/rfc9053, consulted 2026-12-21.
8. RFC 8949 Concise Binary Object Representation (CBOR), IETF, https://www.rfc-editor.org/rfc/rfc8949, consulted 2026-12-21.
9. Yubico, libfido2 and fido2-tools manual pages, https://developers.yubico.com/libfido2/, consulted 2026-12-21.
10. libfido2 source, `udev/70-u2f.rules`, https://github.com/Yubico/libfido2/blob/main/udev/70-u2f.rules, consulted 2026-12-21.
11. systemd, `60-fido-id.rules` and `fido_id` builtin, https://github.com/systemd/systemd/blob/main/rules.d/60-fido-id.rules, consulted 2026-12-21.
12. Yubico, YubiKey 5 Series technical manual (FIDO2 capacities, PIDs), https://docs.yubico.com/hardware/yubikey/yk-tech-manual/, consulted 2026-12-21.
13. FIDO Alliance, Metadata Service (MDS3), https://fidoalliance.org/metadata/, consulted 2026-12-21.
14. Yubico, python-fido2, https://github.com/Yubico/python-fido2, consulted 2026-12-21.
15. Yubico Security Advisory YSA-2024-03, https://www.yubico.com/support/security-advisories/ysa-2024-03/, consulted 2026-12-21.
