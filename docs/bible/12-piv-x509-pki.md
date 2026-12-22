# PIV, X.509 and building a PKI on tokens

The Personal Identity Verification (PIV) card interface is the most widely
supported smart-card application on Linux. It was designed for US federal
employee badges, but its simple slot model — a handful of fixed key slots,
each paired with an X.509 certificate — made it the default "smart card"
personality of YubiKeys, Nitrokeys and many Java Card applets. This chapter
covers the PIV interface at APDU level, the YubiKey extensions to it, X.509 and
PKI fundamentals as they apply to token-resident keys, the day-to-day
workflows with `ykman` and `yubico-piv-tool`, TLS client authentication,
building a small CA whose keys live on tokens, and smart-card login on Linux.

## Standards landscape

| Document | Publisher | Scope |
|---|---|---|
| FIPS 201-3 (2022) | NIST | PIV program: identity proofing, credential lifecycle |
| SP 800-73-4 (2015, upd. 2016) | NIST | PIV card interface: data model (part 1), card command interface (part 2), middleware API (part 3) |
| SP 800-73-5 (2024; verify final status and changes) | NIST | Successor revision; removes some legacy elements, updates algorithms |
| SP 800-78-4/-5 | NIST | Cryptographic algorithms and key sizes for PIV |
| SP 800-76-2 | NIST | Biometric data specification |
| SP 800-157 (and -157r1) | NIST | Derived PIV credentials (mobile/hardware tokens) |
| RFC 5280 | IETF | X.509 certificate and CRL profile |
| RFC 6960 | IETF | OCSP |
| RFC 2986 | IETF | PKCS #10 certificate requests |

## The PIV data model

![PIV applet: key slots, data objects and authenticators](diagrams/12-piv-model.svg)

### Key references (slots)

| Slot | Name | PIN policy (standard) | Typical use |
|---|---|---|---|
| `9A` | PIV Authentication | PIN once per session | SSH, TLS client auth, VPN, system login |
| `9B` | Card Management (management key) | — (symmetric, authenticates the administrator) | Authorizes key generation and data writes |
| `9C` | Digital Signature | PIN **always** (verify immediately before each use) | Document and e-mail signing, code signing |
| `9D` | Key Management | PIN once | Decryption (S/MIME, file encryption), key agreement |
| `9E` | Card Authentication | No PIN | Physical access, "card present" checks |
| `82`–`95` | Retired Key Management 1–20 | PIN once | Old decryption keys kept for archives; on YubiKey usable as 20 extra general slots |
| `F9` | Attestation (Yubico extension) | — | Signs attestation certificates for keys generated in other slots |
| `80` | PIV Card Application PIN | — | User PIN (6–8 characters) |
| `81` | PIN Unblocking Key (PUK) | — | Resets a blocked PIN |
| `96`–`99` | Secure messaging / pairing code (SP 800-73-4 options) | — | VCI over contactless; rarely used on Linux |

### Data objects

| Object | Tag (BER-TLV in `5C`) | Contents |
|---|---|---|
| Card Capability Container (CCC) | `5F C1 07` | Legacy capability info; Windows minidriver expects it |
| Card Holder Unique Identifier (CHUID) | `5F C1 02` | FASC-N, GUID, expiration, issuer signature |
| X.509 cert for PIV Authentication | `5F C1 05` | Certificate for slot 9A |
| X.509 cert for Digital Signature | `5F C1 0A` | Slot 9C |
| X.509 cert for Key Management | `5F C1 0B` | Slot 9D |
| X.509 cert for Card Authentication | `5F C1 01` | Slot 9E |
| Retired certificates 1–20 | `5F C1 0D` – `5F C1 20` | Slots 82–95 |
| Printed Information | `5F C1 09` | Name, employee affiliation; YubiKey stores the PIN-protected management key here |
| Facial image, fingerprints | `5F C1 08`, `5F C1 03` | Biometrics (federal badges) |
| Security Object | `5F C1 06` | Signed hashes of other objects |
| Discovery Object | `7E` | PIN usage policy, global PIN |
| Key History Object | `5F C1 0C` | Count of retired keys and certificates |

Certificates are stored inside a TLV: `70` (certificate DER), `71` (CertInfo:
`00` uncompressed, `01` gzip-compressed), `FE` (error detection code). Large
RSA-4096 certificates with long chains may need compression to fit the
object size limit (about 3 kB on older YubiKeys; verify for your firmware).

### Card commands

| Command | APDU header | Notes |
|---|---|---|
| SELECT | `00 A4 04 00` + AID `A0 00 00 03 08 00 00 10 00 01 00` | Returns Application Property Template `61` |
| GET DATA | `00 CB 3F FF` + `5C 03 5F C1 xx` | Read a data object |
| PUT DATA | `00 DB 3F FF` + `5C ... 53 ...` | Write; needs management key auth |
| VERIFY | `00 20 00 80` + PIN padded with `FF` to 8 bytes | `00 20 00 80` with no data returns `63 CX` (retry count) |
| CHANGE REFERENCE DATA | `00 24 00 80` (PIN) / `00 24 00 81` (PUK) | Old + new, each padded to 8 |
| RESET RETRY COUNTER | `00 2C 00 80` | PUK + new PIN |
| GENERAL AUTHENTICATE | `00 87 <alg> <key ref>` + dynamic auth template `7C` | Sign, decrypt, ECDH, and management-key challenge-response |
| GENERATE ASYMMETRIC KEY PAIR | `00 47 00 <key ref>` + `AC 03 80 01 <alg>` | Returns public key template `7F 49` |

Algorithm identifiers (SP 800-78 plus Yubico extensions):

| ID | Algorithm |
|---|---|
| `03` | 3-key Triple DES (management key, legacy default) |
| `08` / `0A` / `0C` | AES-128 / AES-192 / AES-256 (management key) |
| `06` | RSA 1024 |
| `07` | RSA 2048 |
| `05` | RSA 3072 (YubiKey 5.7+; verify) |
| `16` | RSA 4096 (YubiKey 5.7+; verify) |
| `11` | ECC P-256 |
| `14` | ECC P-384 |
| `E0` / `E1` | Ed25519 / X25519 (YubiKey 5.7+ extension; verify) |

A digital-signature exchange for an ECDSA P-256 key in slot 9C:

```text
-> 00 20 00 80 08 31 32 33 34 35 36 FF FF       VERIFY PIN "123456"
<- 90 00
-> 00 87 11 9C 26 7C 24 82 00 81 20 <32-byte SHA-256 digest>
         |  |     |     |     '-- 81: challenge (hash to sign)
         |  |     |     '-------- 82 00: request a response
         |  |     '-------------- 7C: dynamic authentication template
         |  '-------------------- key reference 9C
         '----------------------- algorithm 11 = P-256
<- 7C 4A 82 48 30 46 02 21 ... 02 21 ... 90 00   DER ECDSA signature
```

For RSA the host builds the padded block (PKCS#1 v1.5 DigestInfo or PSS
encoding) and the card performs a raw RSA private-key operation on it; this
is why the middleware, not the card, decides between PKCS#1 v1.5 and PSS.

### Management key mutual authentication

Writing objects or generating keys requires authenticating with the
management key (`9B`) via GENERAL AUTHENTICATE: the host requests a witness,
decrypts it, returns it with its own challenge, and verifies the card's
response. The factory default on YubiKeys is the well-known 24-byte value
`010203040506070801020304050607080102030405060708`, 3DES before firmware
5.7, AES-192 from 5.7 (verify on your device with `ykman piv info`).

> **Security.** A token left with the default management key lets anyone who
> holds it (or any process that can reach it via PC/SC) overwrite
> certificates and generate keys — no PIN required. Change it immediately.
> `ykman piv access change-management-key --generate --protect` stores a random
> AES key in the PIN-protected Printed Information object, so the PIN alone
> unlocks administration.

### PIN, PUK and retries

| Credential | Default (YubiKey) | Length | Retries (default) | Blocked → |
|---|---|---|---|---|
| PIN | `123456` | 6–8 characters | 3 | Unblock with PUK |
| PUK | `12345678` | 6–8 bytes | 3 | Only full PIV reset (destroys keys) |
| Management key | `0102...0708` | 24 bytes (3DES/AES-192) or 16/32 (AES) | — | — |

`ykman piv access set-retries 5 5` changes both counters (requires the
management key and PIN; resets PIN and PUK to defaults on some firmware —
verify before running on a provisioned device). When both PIN and PUK are
blocked, `ykman piv reset` wipes the PIV application.

### Yubico extensions: PIN policy, touch policy, attestation

YubiKey PIV adds per-key policies set at generation or import time:

| Policy | Values | Meaning |
|---|---|---|
| PIN policy | `DEFAULT`, `NEVER`, `ONCE`, `ALWAYS`, `MATCH-ONCE`, `MATCH-ALWAYS` (Bio) | When the PIN must be verified for this key |
| Touch policy | `DEFAULT`, `NEVER`, `ALWAYS`, `CACHED` | Require a touch on every use, or once per 15 s |

`ykman piv info` and `ykman piv keys info 9a` (firmware 5.3+ metadata command)
show the policies, algorithm and whether the key was generated or imported.

**Attestation** proves that a key was generated on a genuine YubiKey. Slot F9
holds an attestation key and certificate issued by Yubico's PIV CA. The
`ATTEST` command (`00 F9 <slot> 00`) returns a certificate for the key in the
given slot, signed by the F9 key, with extensions:

| OID | Content |
|---|---|
| `1.3.6.1.4.1.41482.3.3` | Firmware version |
| `1.3.6.1.4.1.41482.3.7` | Serial number |
| `1.3.6.1.4.1.41482.3.8` | PIN policy and touch policy (2 bytes) |
| `1.3.6.1.4.1.41482.3.9` | Form factor |
| `1.3.6.1.4.1.41482.3.10` | FIPS-certified device (where applicable; verify) |

Verification chain: attestation cert → F9 cert → Yubico PIV intermediate →
Yubico PIV Root CA (published by Yubico). Imported keys cannot be attested.

![PIV key attestation and CA enrollment](diagrams/12-piv-attestation.svg)

## X.509 refresher for token users

A certificate binds a public key to a name, signed by an issuer:

```text
Certificate ::= SEQUENCE {
    tbsCertificate       TBSCertificate,      -- what gets signed
    signatureAlgorithm   AlgorithmIdentifier,
    signatureValue       BIT STRING }

TBSCertificate ::= SEQUENCE {
    version         [0] EXPLICIT Version DEFAULT v1,   -- v3 = 2
    serialNumber        CertificateSerialNumber,      -- positive, <= 20 octets, unpredictable
    signature           AlgorithmIdentifier,
    issuer              Name,
    validity            Validity,                     -- notBefore, notAfter
    subject             Name,
    subjectPublicKeyInfo SubjectPublicKeyInfo,
    extensions      [3] EXPLICIT Extensions OPTIONAL }
```

### Extensions that matter for token certificates

| Extension | Critical? | Typical values |
|---|---|---|
| Basic Constraints | yes for CAs | `CA:TRUE, pathlen:0` for an issuing CA; `CA:FALSE` for end entities |
| Key Usage | yes | `digitalSignature` (auth/sign), `keyEncipherment`/`keyAgreement` (9D), `keyCertSign, cRLSign` (CA) |
| Extended Key Usage | usually no | `clientAuth` 1.3.6.1.5.5.7.3.2, `serverAuth` .3.1, `codeSigning` .3.3, `emailProtection` .3.4, `OCSPSigning` .3.9, Microsoft smart-card logon 1.3.6.1.4.1.311.20.2.2, `id-kp-eapOverLAN` 1.3.6.1.5.5.7.3.14 |
| Subject Alternative Name | no (yes if subject empty) | `email:`, `DNS:`, `URI:`, Microsoft UPN `otherName` 1.3.6.1.4.1.311.20.2.3 |
| Subject / Authority Key Identifier | no | SHA-1 of the public key; chain building |
| CRL Distribution Points | no | `URI:http://pki.example.org/crl/issuing.crl` |
| Authority Information Access | no | `OCSP;URI:http://ocsp.example.org`, `caIssuers;URI:http://pki.example.org/issuing.crt` |
| Certificate Policies | no | Policy OIDs, CPS URI |
| Name Constraints | yes | Restrict an intermediate to `.example.org` |

### Revocation

| Mechanism | How it works | Pros | Cons |
|---|---|---|---|
| CRL (RFC 5280) | CA publishes a signed list of revoked serials; clients download it | Offline-friendly, simple | Size, latency until next update |
| OCSP (RFC 6960) | Client asks a responder about one serial; signed `good/revoked/unknown` | Fresh, small | Privacy leak, availability dependency, soft-fail in browsers |
| OCSP stapling | Server attaches a recent OCSP response in TLS | No client lookup | Server-side only |
| Short-lived certificates | Validity of hours/days, no revocation | No infrastructure | Requires automated renewal — fine for step-ca, awkward for tokens |

For token-based client certificates, a lost token is the main revocation
event. Plan for it: certificate serial and token serial recorded at
enrollment, and a CRL or OCSP checked by every relying party (VPN, RADIUS,
web server, SSSD).

### Useful OpenSSL inspection commands

```bash
openssl x509 -in cert.pem -noout -text
openssl x509 -in cert.pem -noout -ext subjectAltName,keyUsage,extendedKeyUsage
openssl req -in req.csr -noout -text -verify
openssl verify -CAfile root.pem -untrusted issuing.pem cert.pem
openssl crl -in issuing.crl -inform DER -noout -text
openssl ocsp -issuer issuing.pem -cert cert.pem -url http://ocsp.example.org -resp_text
openssl asn1parse -in cert.pem -i                 # raw DER structure
```

## Day-to-day workflows

### ykman piv

```bash
ykman piv info                                    # version, PIN tries, slots, policies
ykman piv reset                                   # wipe PIV (keys, certs, PIN/PUK)

# 1. secure the applet
ykman piv access change-pin  --pin 123456   --new-pin '<new PIN>'
ykman piv access change-puk  --puk 12345678 --new-puk '<new PUK>'
ykman piv access change-management-key --generate --protect --algorithm AES256
# (--protect stores the new key in the PIN-protected object; you will only need the PIN)

# 2. generate a key on the device with explicit policies
ykman piv keys generate --algorithm ECCP256 \
      --pin-policy ONCE --touch-policy CACHED 9a pub-9a.pem

# 3a. self-signed certificate (lab use)
ykman piv certificates generate --subject "CN=alice" --valid-days 365 9a pub-9a.pem
# 3b. or a CSR for your CA
ykman piv certificates request --subject "CN=alice,O=Example,C=FR" 9a pub-9a.pem alice.csr
# ... CA signs alice.csr into alice.crt ...
ykman piv certificates import --verify 9a alice.crt

# 4. attestation
ykman piv keys attest 9a attest-9a.pem
ykman piv certificates export f9 f9.pem

# 5. housekeeping
ykman piv certificates export 9a out.pem
ykman piv keys info 9a
ykman piv objects generate chuid                  # needed by some middleware (Windows, macOS)
ykman piv objects generate ccc
```

`--verify` on import asks the card to sign a test value and checks it against
the certificate's public key, catching certificate/slot mismatches.

### yubico-piv-tool

The older C tool exposes the same operations through `-a` actions that can be
chained in one invocation:

```bash
yubico-piv-tool -a status
yubico-piv-tool -a generate -s 9c -A ECCP384 --pin-policy=always --touch-policy=always -o pub-9c.pem
yubico-piv-tool -a verify-pin -a request-certificate -s 9c -S '/CN=Alice Signing/O=Example/' \
                -i pub-9c.pem -o sign.csr
yubico-piv-tool -a import-certificate -s 9c -i sign.crt
yubico-piv-tool -a set-chuid -a set-ccc
yubico-piv-tool -a attest -s 9c > attest-9c.pem
yubico-piv-tool -a unblock-pin          # PUK + new PIN
yubico-piv-tool -a set-mgm-key -n <48 hex chars> -k   # -k prompts for current key
```

### OpenSC and other PIV tokens

OpenSC's `piv` driver handles standard PIV cards (federal badges, Nitrokey
3 PIV, PivApplet). Key generation and writes go through `piv-tool` and
`pkcs15-init` are limited for PIV; the portable approach is PKCS#11 with an
SO login using the management key (chapter 11), or the vendor tool.

```bash
piv-tool -A A:9B:03 -G 9A:07 -o pub.der   # authenticate admin, generate RSA2048 in 9A (OpenSC)
pkcs15-tool --list-certificates
pkcs11-tool --read-object --type cert --id 01 -o cert.der
```

## TLS client authentication (mTLS) with a PIV key

![TLS 1.3 client authentication with a token key](diagrams/12-mtls-handshake.svg)

In TLS 1.3 the server sends `CertificateRequest`; the client answers with
`Certificate` (its chain from the token) and `CertificateVerify`, a signature
over the handshake transcript hash made with the token's private key. The key
never leaves the token; only one signature per handshake is needed. With PIN
policy `ONCE` and touch policy `CACHED`, a burst of connections costs one touch.

### Server side (nginx example)

```text
server {
    listen 443 ssl;
    server_name app.example.org;
    ssl_certificate     /etc/nginx/tls/app.crt;
    ssl_certificate_key /etc/nginx/tls/app.key;

    ssl_client_certificate /etc/nginx/tls/clients-ca.pem;  # issuing CA(s) for client certs
    ssl_verify_client      on;                             # or optional
    ssl_verify_depth       2;
    ssl_crl                /etc/nginx/tls/issuing.crl;     # refresh by cron/systemd timer

    location / {
        proxy_set_header X-Client-DN     $ssl_client_s_dn;
        proxy_set_header X-Client-Verify $ssl_client_verify;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

### openssl s_client

```bash
export OPENSSL_CONF=/etc/ssl/openssl-pkcs11.cnf     # pkcs11-provider config, chapter 11
openssl s_client -connect app.example.org:443 \
  -cert 'pkcs11:token=YubiKey%20PIV%20%2312345678;id=%01;type=cert' \
  -key  'pkcs11:token=YubiKey%20PIV%20%2312345678;id=%01;type=private' \
  -CAfile root.pem
```

If the provider cannot load a certificate from the token, export it once
(`ykman piv certificates export 9a alice.crt`) and pass `-cert alice.crt`.

### curl

curl's support depends on its TLS backend and version:

```bash
# OpenSSL backend with the libp11 engine (works on most current distributions)
curl --engine pkcs11 --key-type ENG --cert-type ENG \
     --cert 'pkcs11:id=%01;type=cert' --key 'pkcs11:id=%01;type=private' \
     https://app.example.org/
# GnuTLS backend: PKCS#11 URIs are native
curl --cert 'pkcs11:id=%01;type=cert' --key 'pkcs11:id=%01;type=private' https://app.example.org/
```

Recent curl releases add OpenSSL 3 provider support (`--key-type PROV`,
curl 8.x; verify against `curl --version` and the curl changelog).

### Firefox, Thunderbird and Chromium (NSS)

* Firefox/Thunderbird: Settings → Privacy & Security → Certificates →
  Security Devices → Load, module path
  `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so` (or `libykcs11.so`). On Fedora
  and recent Debian/Ubuntu, NSS loads `p11-kit-proxy` automatically, so
  registered modules appear without manual steps (verify on your build;
  Snap/Flatpak builds need the PC/SC socket permission).
* Chromium uses the per-user NSS database:

```bash
modutil -dbdir sql:"$HOME/.pki/nssdb" -add "OpenSC" \
        -libfile /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
modutil -dbdir sql:"$HOME/.pki/nssdb" -list
```

The browser prompts for the PIN on first use and for a certificate choice
when several match the server's `certificate_authorities` list.

## Building a small CA with token-resident keys

![Two-tier PKI with tokens](diagrams/12-pki-hierarchy.svg)

A sound minimal design for a lab or small organization:

| Tier | Key location | Online? | Validity | Issues |
|---|---|---|---|---|
| Root CA | Token A (YubiKey slot 9C or a YubiHSM), plus a backup token or paper-split backup | Offline, used a few times a year | 10–20 years | Issuing CA certs and CRLs |
| Issuing CA | Token B (or HSM) attached to the CA host | Online | 3–5 years | End-entity certs, CRL, OCSP signer |
| End entities | User PIV tokens (slot 9A/9C/9D) | — | 1–2 years | — |

> **Warning.** A key generated on a YubiKey cannot be backed up. For a root CA,
> either accept that loss of the token means re-keying the PKI (possible for a
> lab), generate the key off-token on an air-gapped machine and import it into
> two tokens (then destroy the file), or use an HSM with secure backup
> (YubiHSM 2 wrap keys, network HSM backup). Decide before generating.

### OpenSSL CA with the key on a token

```bash
export OPENSSL_CONF=/etc/ssl/openssl-pkcs11.cnf
ROOT_KEY='pkcs11:token=RootCA;id=%02;type=private'

# Root CA self-signed certificate (key in slot 9C of a dedicated token)
cat > root.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_root
[dn]
CN = Example Root CA 2026
O  = Example
C  = FR
[v3_root]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
openssl req -new -x509 -config root.cnf -key "$ROOT_KEY" -sha384 -days 7300 -out root.pem

# Sign an issuing CA CSR (generated on token B) with the root
cat > issuing-ext.cnf <<'EOF'
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:http://pki.example.org/root.crl
EOF
openssl x509 -req -in issuing.csr -CA root.pem -CAkey "$ROOT_KEY" \
  -CAcreateserial -days 1825 -sha384 -extfile issuing-ext.cnf -out issuing.pem
```

For end entities, `openssl ca` with an `[ ca ]` section gives you a database
(`index.txt`), serial tracking and `openssl ca -gencrl`. A client-auth profile:

```ini
[usr_client]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = email:copy
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:http://pki.example.org/issuing.crl
authorityInfoAccess = OCSP;URI:http://ocsp.example.org
```

```bash
openssl ca -config ca.cnf -keyfile "pkcs11:token=IssuingCA;id=%02;type=private" \
  -cert issuing.pem -extensions usr_client -in alice.csr -out alice.crt
openssl ca -config ca.cnf -keyfile "pkcs11:token=IssuingCA;id=%02;type=private" \
  -cert issuing.pem -revoke alice.crt
openssl ca -config ca.cnf -keyfile "pkcs11:token=IssuingCA;id=%02;type=private" \
  -cert issuing.pem -gencrl -out issuing.crl
```

With PIN policy `ALWAYS` on slot 9C, every signature prompts for the PIN — the
desired behavior for a root, tedious for a busy issuing CA (use 9A/9D or a
retired slot with policy `ONCE` there).

### step-ca (Smallstep)

`step-ca` is an online ACME-capable CA written in Go. Its KMS abstraction can
keep the CA keys on a YubiKey PIV applet, a PKCS#11 device, a TPM or cloud
KMS. With a YubiKey (requires a `step-ca` build with PC/SC support — verify
for your package):

```bash
# create keys on the token
step kms create --kms 'yubikey:?pin-value=123456' 'yubikey:slot-id=82'   # root
step kms create --kms 'yubikey:?pin-value=123456' 'yubikey:slot-id=83'   # intermediate
# or let step-ca init generate and store them
step ca init --kms 'yubikey:' --name "Example CA" --dns ca.example.org --address :443
```

Relevant `ca.json` fragment:

```json
{
  "root": "/etc/step-ca/certs/root_ca.crt",
  "crt": "/etc/step-ca/certs/intermediate_ca.crt",
  "key": "yubikey:slot-id=83",
  "kms": { "type": "yubikey", "uri": "yubikey:pin-file=/etc/step-ca/secrets/pin" }
}
```

The step tooling also enrolls user tokens: `step ca certificate` with a
`--kms` key creates a CSR from a PIV slot and imports the result.

### EJBCA

EJBCA (Keyfactor) supports PKCS#11 **crypto tokens**: register the module path
in `web.properties`/the container environment, then create a crypto token of
type PKCS#11 pointing at a slot (by label or index) and its CA keys. EJBCA is
typically paired with a network HSM or YubiHSM 2 rather than a PIV token;
the Community Edition supports PKCS#11 crypto tokens, while some advanced
features (PKCS#11 NG, certain HSM integrations) are Enterprise-only (verify in
the current EJBCA documentation).

## Smart-card login on Linux

Two mainstream PAM paths exist: `pam_pkcs11` (standalone, older) and SSSD's
certificate authentication with `p11_child`. RHEL, Fedora and their
derivatives invest in SSSD; Debian and Ubuntu package both.

### SSSD with p11_child

Flow: `pam_sss` asks `sssd_pam`, which forks `p11_child`; `p11_child` loads
the PKCS#11 module (via p11-kit), reads certificates, validates them against
`sssd_auth_ca_db.pem` (plus OCSP unless disabled), maps the certificate to a
user, and performs a signature challenge with the private key after PIN entry.

```ini
# /etc/sssd/sssd.conf  (chmod 600)
[sssd]
services = nss, pam
domains = local
certificate_verification = ocsp_dgst=sha256    # or no_ocsp, soft_ocsp

[pam]
pam_cert_auth = True
p11_child_timeout = 30
# pam_p11_allowed_services = +sudo, -sshd

[domain/local]
id_provider = proxy
proxy_lib_name = files
local_auth_policy = only   # SSSD 2.9+: enable smart card for local users (verify option)

[certmap/local/alice]
matchrule = <SUBJECT>.*CN=alice.*<ISSUER>^CN=Example Issuing CA,O=Example,C=FR$
maprule = (|(userCertificate;binary={cert!bin})(name=alice))
```

```bash
sudo install -m 0644 issuing-chain.pem /etc/sssd/pki/sssd_auth_ca_db.pem
sudo authselect select sssd with-smartcard with-mkhomedir --force   # Fedora/RHEL
# options: with-smartcard-required, with-smartcard-lock-on-removal
sudo systemctl restart sssd
sssctl user-checks alice -s sudo -a auth          # test without logging out
```

The `files` provider was deprecated in SSSD 2.9 in favor of `proxy` with
`proxy_lib_name = files` (verify the recommended local-user configuration for
your SSSD version). In an enterprise, the domain is FreeIPA or Active Directory
and certificates are mapped through LDAP.

### pam_pkcs11

```text
# /etc/pam_pkcs11/pam_pkcs11.conf (excerpt)
pam_pkcs11 {
  use_first_pass = false;
  use_pkcs11_module = opensc;
  pkcs11_module opensc {
    module = /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so;
    slot_num = 0;
    ca_dir = /etc/pam_pkcs11/cacerts;
    crl_dir = /etc/pam_pkcs11/crls;
    cert_policy = ca, signature, crl_auto;
  }
  use_mappers = cn, null;
  mapper cn { module = internal; mapfile = file:///etc/pam_pkcs11/cn_map; }
}
```

```bash
sudo cp issuing.pem root.pem /etc/pam_pkcs11/cacerts/
cd /etc/pam_pkcs11/cacerts && sudo pkcs11_make_hash_link
echo "alice -> alice" | sudo tee /etc/pam_pkcs11/cn_map
pkcs11_inspect          # what the mappers see on the card
pklogin_finder debug    # which user the card maps to
```

```text
# /etc/pam.d/common-auth (Debian), first line
auth [success=2 default=ignore] pam_pkcs11.so
```

PAM stacking rules, lockout prevention and testing are covered in chapter 16.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ykman piv` "Failed connecting to the YubiKey" | `scdaemon` holds the card | `pcsc-shared`/`disable-ccid` (chapter 10) |
| Certificate import fails, object too large | Certificate + chain too big | Import leaf only; enable compression (`--compress`) |
| `69 82` on GENERAL AUTHENTICATE | PIN not verified, or touch timeout | Verify PIN in the same session; touch within about 15 s |
| `6A 80` on generate | Algorithm unsupported on this firmware | Check `ykman info` firmware; use ECCP256/RSA2048 |
| Browser does not offer the certificate | Server's CA list excludes your issuer; EKU lacks clientAuth | Fix `ssl_client_certificate`; reissue with EKU |
| SSSD: "No certificate found" | `p11_child` cannot read cert, CA db missing, OCSP unreachable | Check `/var/log/sssd/p11_child.log`; set `certificate_verification = no_ocsp` while testing |
| Windows/macOS ignores the card | Missing CHUID/CCC | `ykman piv objects generate chuid` and `ccc` |
| PIN locked after OpenSC + ykcs11 coexist | Two modules each tried a cached PIN | One module per application |

## Security considerations

* **Change all three defaults** (PIN, PUK, management key) before enrolling
  any key; set retries consciously.
* **Prefer on-device generation + attestation** for user keys; import only
  when you need an escrowed backup (decryption keys in 9D are the classic
  case: losing the token must not lose the data).
* **9E has no PIN** by design. Do not put a login or VPN credential there.
* **Touch policies defend against a compromised host** using the token
  silently; PIN caching does not.
* **Revocation must be checked** by every relying party, or a lost token
  remains valid until expiry.
* **CA keys on a USB token are only as safe as the CA host.** A compromised
  issuing-CA host can ask the token to sign anything while it is plugged in
  and unlocked; keep the root offline and audit issuance.

## Sources

1. NIST SP 800-73-4 Interfaces for Personal Identity Verification (Parts 1–3), NIST, https://csrc.nist.gov/pubs/sp/800/73/4/upd1/final (consulted 2026-12-21)
2. NIST SP 800-73-5 (draft/final status), NIST, https://csrc.nist.gov/pubs/sp/800/73/5/ (consulted 2026-12-21)
3. FIPS 201-3 Personal Identity Verification of Federal Employees and Contractors, NIST, https://csrc.nist.gov/pubs/fips/201-3/final (consulted 2026-12-21)
4. NIST SP 800-78-4 Cryptographic Algorithms and Key Sizes for PIV, NIST, https://csrc.nist.gov/pubs/sp/800/78/4/final (consulted 2026-12-21)
5. RFC 5280 Internet X.509 PKI Certificate and CRL Profile, IETF, https://www.rfc-editor.org/rfc/rfc5280 (consulted 2026-12-21)
6. RFC 6960 X.509 Internet PKI Online Certificate Status Protocol, IETF, https://www.rfc-editor.org/rfc/rfc6960 (consulted 2026-12-21)
7. RFC 8446 The Transport Layer Security (TLS) Protocol Version 1.3, IETF, https://www.rfc-editor.org/rfc/rfc8446 (consulted 2026-12-21)
8. YubiKey PIV technical manual and PIV attestation, Yubico, https://developers.yubico.com/PIV/ (consulted 2026-12-21)
9. ykman PIV commands reference, Yubico, https://docs.yubico.com/software/yubikey/tools/ykman/PIV_Commands.html (consulted 2026-12-21)
10. yubico-piv-tool, Yubico, https://developers.yubico.com/yubico-piv-tool/ (consulted 2026-12-21)
11. Smallstep step-ca KMS and YubiKey documentation, Smallstep, https://smallstep.com/docs/step-ca/cryptographic-protection/ (consulted 2026-12-21)
12. EJBCA documentation — Crypto tokens / PKCS#11, Keyfactor, https://docs.keyfactor.com/ejbca/ (consulted 2026-12-21)
13. SSSD smart card authentication (sssd.conf(5), sss-certmap(5)), SSSD project, https://sssd.io/ (consulted 2026-12-21)
14. RHEL 9 Managing smart card authentication, Red Hat, https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/managing_smart_card_authentication/ (consulted 2026-12-21)
15. pam_pkcs11, OpenSC project, https://github.com/OpenSC/pam_pkcs11 (consulted 2026-12-21)
16. NSS modutil documentation, Mozilla, https://firefox-source-docs.mozilla.org/security/nss/ (consulted 2026-12-21)
17. nginx ngx_http_ssl_module, nginx, https://nginx.org/en/docs/http/ngx_http_ssl_module.html (consulted 2026-12-21)
