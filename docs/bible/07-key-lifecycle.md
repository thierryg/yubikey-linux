# Key Management Lifecycle

Cryptography converts the problem of protecting data into the problem of
protecting keys. Hardware devices make individual operations safe, but most
real failures happen in the **lifecycle**: a key generated on a laptop and
"imported" into an HSM, a backup copied to a USB stick, a revoked token still
trusted by a server, a decommissioned HSM sold with its partitions intact. This
chapter follows a key from birth to destruction, using the NIST framework
(SP 800-57, SP 800-130, SP 800-152) and showing how each stage maps onto
YubiKeys, smart cards, TPMs, YubiHSM 2, SmartCard-HSM and network HSMs.

## The NIST framework

| Document | Scope |
|---|---|
| SP 800-57 Part 1 Rev. 5 (2020) | General guidance: key types, states, crypto-periods, protection requirements, security strengths |
| SP 800-57 Part 2 Rev. 1 (2019) | Best practices for key management organizations: policies, roles, Key Management Practices Statement |
| SP 800-57 Part 3 Rev. 1 (2015) | Application-specific guidance (PKI, IPsec, TLS, S/MIME, Kerberos, DNSSEC, encrypted file systems) |
| SP 800-130 (2013) | **Framework** for designing a Cryptographic Key Management System (CKMS): 270+ requirements the design document must address |
| SP 800-152 (2015) | **Profile** of SP 800-130 for US federal CKMS: which framework options are mandatory |
| SP 800-133 Rev. 2 (2020) | Recommendation for cryptographic key generation |
| SP 800-88 | Media sanitization (destruction of storage media, including cryptographic erase) |

### Key states (SP 800-57 Part 1, section 7)

| State | Meaning | Allowed use |
|---|---|---|
| Pre-activation | Key exists but is not yet authorized for use (for example generated during a ceremony, certificate not yet issued) | Proof of possession, certificate request only |
| Active | Key may be used to apply protection (sign, encrypt) and to process (verify, decrypt) | All authorized operations |
| Suspended | Temporarily not usable (for example certificate on hold, user on leave) | Processing only, possibly none |
| Deactivated | Crypto-period over; no new protection applied | Processing already-protected data (verify old signatures, decrypt archives) |
| Compromised | Integrity or secrecy lost or suspected lost | Processing only under very controlled conditions (for example decrypting data to re-encrypt it) |
| Destroyed | Key material erased; metadata may remain for audit | None |
| Destroyed Compromised | Destroyed after (or with later discovery of) compromise | None; record kept |

![Key lifecycle state diagram (after NIST SP 800-57 Part 1)](diagrams/07-key-lifecycle-states.svg)

### Crypto-periods

A **crypto-period** is the time span during which a key is authorized for use.
For symmetric keys SP 800-57 distinguishes the *originator-usage period*
(OUP, applying protection) and *recipient-usage period* (RUP, processing).
Values from SP 800-57 Part 1 Rev. 5, Table 1 (summary):

| Key type | Recommended crypto-period |
|---|---|
| Private signature key | 1–3 years |
| Public signature-verification key | Several years (depends on key size); as long as signatures must be verified |
| Private authentication key | 1–2 years |
| Public authentication key | 1–2 years |
| Symmetric authentication key | OUP ≤ 2 years; RUP ≤ OUP + 3 years |
| Symmetric data-encryption key | OUP ≤ 2 years; RUP ≤ OUP + 3 years |
| Symmetric key-wrapping key | OUP ≤ 2 years; RUP ≤ OUP + 3 years |
| Symmetric RBG key | See SP 800-90A (reseed intervals) |
| Symmetric master / key-derivation key | About 1 year |
| Private key-transport key | ≤ 2 years |
| Public key-transport key | 1–2 years |
| Symmetric key-agreement key | 1–2 years |
| Private / public static key-agreement key | 1–2 years |
| Ephemeral key-agreement keys | One transaction |
| Symmetric / private authorization key | ≤ 2 years |

Industry practice for CA keys is longer than the table suggests because CA
keys sign rarely and live in HSMs: root CA certificates are typically valid
15–25 years and issuing CA certificates 5–10 years, with key usage (signing)
stopped well before expiry. Browser root programs increasingly limit root
lifetimes (verify the current Chrome and Mozilla root program policies).
Device-related periods are bounded by hardware: a YubiKey PIV key's practical
lifetime ends with the device's firmware security (chapter 4).

## Generation

### On-device versus imported keys

| Aspect | Generated on device | Generated outside and imported |
|---|---|---|
| Key ever exposed | Never (if the device is sound) | Yes, during generation and transport |
| Backup possible | Only if the device supports wrapped export | Yes (keep the original, encrypted) |
| Depends on device RNG | Yes (ROCA, YSA-2019-02 show the risk) | No; uses the host RNG |
| Attestation possible | Yes: the device can prove the key was born inside | No (device can only attest that the key is stored inside, with `CKA_LOCAL = false`) |
| Typical use | FIDO credentials, PIV authentication keys, CA keys in HSM | OpenPGP subkeys with offline primary key, PIV key-management (encryption) keys requiring escrow |

PKCS#11 records the origin of a key in attributes that cannot be forged by
the application: `CKA_LOCAL = CK_TRUE` means the key was generated on the
token (or created by `C_CopyObject` from such a key);
`CKA_ALWAYS_SENSITIVE` and `CKA_NEVER_EXTRACTABLE` record that the key has
never left the token in clear.

### Key attestation

**Attestation** is a statement signed by a device-resident, vendor-certified
key that a given public key corresponds to a private key generated and held
inside the device, with given policies.

| Device | Mechanism | Command (Linux) |
|---|---|---|
| YubiKey PIV | Slot `f9` attestation key, certificate chained to Yubico PIV root; extensions encode firmware version, serial, PIN and touch policy (OIDs under `1.3.6.1.4.1.41482.3`) | `ykman piv keys attest 9a attest.pem` |
| YubiKey OpenPGP (≥ 5.2) | Attestation key in slot ATT; attests SIG/DEC/AUT keys | `ykman openpgp keys attest sig att.pem` |
| FIDO2 authenticators | Attestation statement (packed, fido-u2f, tpm, apple) in `makeCredential`; AAGUID; metadata in FIDO MDS | Verified by the relying party |
| TPM 2.0 | `TPM2_Certify` with an Attestation Key (AK) whose EK certificate chains to the TPM vendor; creation tickets (`TPM2_CertifyCreation`) | `tpm2_certify`, `tpm2_certifycreation` |
| YubiHSM 2 | Device attestation key (id 0) signs an X.509 attestation certificate for any asymmetric key; chains to Yubico's YubiHSM root | `yubihsm-shell -a sign-attestation-certificate -i 0x0100 --attestation-id 0` |
| Network HSMs | Thales Luna key attestation, Entrust nShield "key generation certificates", Marvell LiquidSecurity attestation in AWS CloudHSM / Azure Managed HSM | Vendor tools |

Attestation is now a **compliance requirement**: the CA/Browser Forum Code
Signing Baseline Requirements require, since 1 June 2023, that subscriber
code-signing private keys be generated and protected in hardware meeting
FIPS 140-2 Level 2 / Common Criteria EAL4+, and CAs accept vendor attestation
certificates (YubiKey PIV attestation is commonly used) as evidence.

```bash
# Verify a YubiKey PIV attestation chain
ykman piv keys attest 9c attest-9c.pem
ykman piv certificates export f9 intermediate.pem
# Yubico PIV root CA from https://developers.yubico.com/PIV/Introduction/PIV_attestation.html
openssl verify -CAfile yubico-piv-ca.pem -untrusted intermediate.pem attest-9c.pem
openssl x509 -in attest-9c.pem -noout -text | grep -A1 1.3.6.1.4.1.41482.3
```

### Generation quality

* Use a validated DRBG seeded from a validated entropy source (chapter 5).
* For RSA, test generated public keys (ROCA fingerprint, shared primes
  against a corpus such as the one used by `badkeys`).
* For ECC, generated keys are uniformly random scalars; the risk is in
  signing nonces, not key generation.
* Prefer **deterministic primary key derivation** only where designed for it
  (TPM primary keys from seeds); never invent your own KDF-based generation.

## Storage and usage policies

### Where the key lives

| Pattern | Description | Examples |
|---|---|---|
| Inside the module | Key object stored in device NVM | YubiKey slots, YubiHSM 2 objects, Luna partitions |
| Wrapped outside | Key encrypted under a module-resident key, stored on host | TPM child keys (`TPM2_Create` blobs), nShield key blobs in `kmdata`, PKCS#11 "token keys" on external DB HSMs, FIDO non-resident credential IDs (key handle = wrapped key) |
| Derived on demand | Key recomputed from a device secret and context | FIDO non-resident keys on YubiKey (derived from a device secret and RP ID hash), TPM primary keys, DUKPT |

### Policy attributes

**PKCS#11 attributes** that encode policy:

| Attribute | Effect | Rule |
|---|---|---|
| `CKA_SENSITIVE` | Value cannot be read in clear | Once true, cannot be set to false |
| `CKA_EXTRACTABLE` | Key may be wrapped out | Once false, cannot be set to true |
| `CKA_WRAP_WITH_TRUSTED` | Key can only be wrapped by keys with `CKA_TRUSTED = true` | Set by SO-controlled policy |
| `CKA_TRUSTED` | Wrapping key is trusted | Only the SO can set it |
| `CKA_WRAP_TEMPLATE` / `CKA_UNWRAP_TEMPLATE` | Attributes that wrapped/unwrapped keys must have | Enforces attribute binding |
| `CKA_ALLOWED_MECHANISMS` | Whitelist of mechanisms usable with the key | Prevents algorithm confusion |
| `CKA_ALWAYS_AUTHENTICATE` | Re-login (context-specific) before each use | Equivalent of PIN policy "always" |
| `CKA_SIGN`, `CKA_DECRYPT`, `CKA_WRAP`, `CKA_UNWRAP`, `CKA_DERIVE` | Usage flags | Should be mutually exclusive by role (key separation) |
| `CKA_MODIFIABLE`, `CKA_COPYABLE`, `CKA_DESTROYABLE` | Object management | Lock attributes after creation |

**The wrap/decrypt conflict** (Clulow, 2003): if a key `K` has both
`CKA_WRAP` and `CKA_DECRYPT`, an attacker with a user session wraps any
sensitive key under `K` and then decrypts the wrapped blob with `K`,
obtaining the sensitive key in clear. Many other attribute-combination
attacks were found by model checking (Delaune, Kremer, Steel, 2008; Bortolozzo
et al., "Tookan", CCS 2010). Countermeasures: never combine wrap/unwrap with
encrypt/decrypt, use `CKA_WRAP_WITH_TRUSTED`, vendor "FIPS mode" policies,
and a minimal mechanism list.

**Device-specific policies**:

| Device | Policy knobs |
|---|---|
| YubiKey PIV | PIN policy `default` / `never` / `once` / `always`; touch policy `never` / `always` / `cached` (15 s); management key (AES-192 default on 5.7) protected or not by PIN |
| YubiKey OpenPGP | User Interaction Flag (UIF) per key: `off`, `on`, `fixed` (cannot be disabled without reset), `cached`, `cached-fixed`; PIN retry counters (user, reset code, admin) |
| FIDO2 | `uv` (user verification) required or preferred per credential protection policy (`credProtect` levels 1–3), `alwaysUv`, minimum PIN length extension |
| TPM 2.0 | Object attributes: `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `userWithAuth`, `adminWithPolicy`, `noDA`, `restricted`, `decrypt`, `sign`; `authPolicy` (PCR, signed, NV, command code) |
| YubiHSM 2 | Per-object **capabilities** (for example `sign-ecdsa`, `exportable-under-wrap`), per-auth-key **delegated capabilities**, **domains** (1–16) |
| Network HSMs | Partition policies (Luna: "allow key export", "allow private key cloning"), nShield ACL per key, quorum for specific operations |

## Rotation, rekeying and renewal

| Term | Meaning |
|---|---|
| Renewal | New certificate for the *same* key (extends validity; does not reduce exposure) |
| Rekey | New key pair, new certificate; old key deactivated |
| Rotation | Scheduled rekey with overlap period (both keys valid for verification) |
| Key update | Derive a new key from the old one (for example TLS 1.3 KeyUpdate, DUKPT) |

Practical rotation patterns:

* **OpenPGP**: offline primary (certification) key, rotating subkeys on the
  token every 1–2 years; publish the new subkeys, keep the old encryption
  subkey available for decrypting archives.
* **PIV**: reissue authentication (9a) and signature (9c) keys with the card;
  move old key-management (9d) keys to the **retired key slots** 82–95
  (20 slots) so that old encrypted email remains decryptable.
* **FIDO**: register the new authenticator *before* removing the old one;
  relying parties should allow multiple credentials per account.
* **SSH CA**: short-lived user certificates signed by a CA key in an HSM
  remove the need to rotate user keys at all.
* **HSM master keys**: vendors support master-key rotation (for example
  re-encrypting the key database under a new master key) under quorum.

## Backup and recovery

### Principles

1. **Backups are copies of the key**: protect them at the same assurance
   level as the module (a key backed up in clear on a USB stick reduces an
   FIPS Level 3 HSM to the security of a drawer).
2. **Wrap under a KEK** that itself never exists in clear outside a module,
   or exists only as **shares**.
3. **Split knowledge and dual control**: no single person can reconstruct the
   KEK (M-of-N).
4. **Test restores** regularly, on spare hardware, in a ceremony.
5. **Never back up**: FIDO credentials (enroll several authenticators instead),
   keys whose value is non-repudiation of a specific device.

### Secret sharing

Shamir's scheme splits a secret `S` into N shares with threshold M by
choosing a random polynomial of degree M−1 over a finite field with
`f(0) = S` and distributing `(i, f(i))`. Any M shares reconstruct `S` by
Lagrange interpolation; M−1 shares reveal nothing. HSM vendors implement
Shamir or XOR-based n-of-n splitting on smart cards (nShield ACS/OCS K-of-N,
Luna PED M-of-N, Utimaco MBK cards).

### YubiHSM 2 wrap keys

```bash
# 1. Create a wrap key (AES-256-CCM) allowed to export objects with the
#    exportable-under-wrap capability
yubihsm-shell -a put-wrap-key -i 0x0200 -l backup-wrap -d 1,2 \
    -c export-wrapped,import-wrapped \
    --delegated sign-ecdsa,sign-pkcs,sign-pss,exportable-under-wrap \
    --in wrapkey.bin
# 2. Export a key under the wrap key (output is AES-CCM wrapped)
yubihsm-shell -a get-wrapped --wrap-id 0x0200 -i 0x0100 -t asymmetric-key --out rootca.yhw
# 3. Restore on another YubiHSM 2 holding the same wrap key
yubihsm-shell -a put-wrapped --wrap-id 0x0200 --in rootca.yhw
```

`yubihsm-setup` (part of the YubiHSM SDK) can generate the wrap key inside a
ceremony and split it with Shamir into M-of-N shares printed or displayed
for custodians, then import it into several devices (verify the current
`yubihsm-setup` options in the SDK version you use).

> **Warning.** The wrap key file `wrapkey.bin` in the example above exists in
> clear on the host. In a real ceremony, generate it on an air-gapped host,
> split it immediately, and destroy the file.

### SmartCard-HSM / Nitrokey HSM 2: DKEK

The SmartCard-HSM uses a **Device Key Encryption Key (DKEK)** assembled
inside the card from n shares (XOR combination of AES-256 shares):

```bash
# Create two password-protected DKEK shares (each holder keeps one)
sc-hsm-tool --create-dkek-share dkek-share-1.pbe
sc-hsm-tool --create-dkek-share dkek-share-2.pbe
# Initialize the card expecting 2 DKEK shares, then import them
sc-hsm-tool --initialize --so-pin 3537363231383830 --pin 648219 --dkek-shares 2
sc-hsm-tool --import-dkek-share dkek-share-1.pbe
sc-hsm-tool --import-dkek-share dkek-share-2.pbe
# Wrap (export) key with ID 1 and unwrap it on another card with the same DKEK
sc-hsm-tool --wrap-key wrap-key.bin --key-reference 1 --pin 648219
sc-hsm-tool --unwrap-key wrap-key.bin --key-reference 1 --pin 648219
```

A threshold variant protects the share password with an M-of-N scheme
(`--pwd-shares-threshold`, `--pwd-shares-total`). Keys generated on the card
after DKEK initialization can be exported only under the DKEK, preserving
their non-extractability outside SmartCard-HSM devices.

### Network HSMs

| Vendor | Backup mechanism |
|---|---|
| Thales Luna | Backup to a Luna Backup HSM or another partition in the same cloning domain; red domain PED key needed |
| Entrust nShield | Key blobs in `kmdata` (encrypted under the Security World key) backed up with ordinary file backups; Security World restore needs the ACS quorum |
| Utimaco u.trust | Encrypted backup files under the MBK, MBK restored from smart card shares |
| AWS CloudHSM | Automatic encrypted cluster backups in S3, decryptable only by HSMs of the same manufacturer root (verify) |

### YubiKey and other non-exportable tokens

There is no backup function. Strategies:

* **Enroll several tokens** (FIDO, SSH `sk` keys, PIV authentication).
* **Generate offline and import** for keys that must survive token loss
  (OpenPGP encryption subkeys): generate on an air-gapped machine, import the
  same subkeys into two YubiKeys, store the primary key and a `paperkey`
  printout in a safe.
* **Escrow-capable PIV key management**: generate the 9d key off-card under
  the organization's escrow process.

## Escrow and recovery agents

**Key escrow** deposits a copy of a key (or the ability to recover it) with a
trusted party. It is appropriate for **encryption** keys (to recover data when
an employee leaves) and **inappropriate for signature and authentication**
keys (it would destroy non-repudiation and enable impersonation). Examples:
Microsoft AD CS Key Recovery Agents, PIV key-management key escrow, BitLocker
recovery keys stored in AD/Entra, LUKS recovery passphrases. Store escrowed
keys in an HSM-backed system with quorum access and audit.

## Revocation

| Context | Mechanism |
|---|---|
| X.509 | CRL (RFC 5280) with reason codes: `keyCompromise` (1), `cACompromise` (2), `affiliationChanged` (3), `superseded` (4), `cessationOfOperation` (5), `certificateHold` (6), `privilegeWithdrawn` (9); OCSP (RFC 6960); short-lived certificates |
| OpenPGP | Revocation signature (GnuPG creates one at key generation in `openpgp-revocs.d/`); publish to keyservers / WKD |
| SSH | Key Revocation List (`ssh-keygen -k -f revoked.krl`), `RevokedKeys` in sshd; for certificates, short validity |
| FIDO | Relying party deletes the credential; no global revocation; FIDO MDS marks compromised authenticator models (status reports) |
| TPM | EK certificate revocation by vendor CRL; owner can `TPM2_Clear` |
| HSM | Destroy or disable the key; revoke associated certificates; remove client certificates from HSM access lists |

Revoke on: compromise or suspicion, loss of a token, end of employment, change
of affiliation, **firmware vulnerability affecting the key** (for example
ROCA keys had to be revoked and regenerated).

## Archival

Keep **verification keys** (public signature keys, certificates, CRLs and
timestamps) as long as signed documents must be verifiable, and **decryption
keys** as long as encrypted data must be readable. Long-term signature
validity uses time-stamping (RFC 3161) and archive formats (PAdES-LTA,
XAdES-A, CAdES-A in eIDAS contexts) so that signatures remain verifiable after
key expiration or algorithm weakening.

## Destruction and zeroization

**Zeroization** (FIPS 140-3 term: "a method of destruction of stored data
and unprotected SSPs to prevent retrieval and reuse") must cover every copy:
working memory, NVM, backups, wrapped copies and shares.

| Device | Destruction command | Notes |
|---|---|---|
| PKCS#11 token | `pkcs11-tool --delete-object --type privkey --id 01` (`C_DestroyObject`) | Check `CKA_DESTROYABLE` |
| YubiKey PIV | `ykman piv reset` (all PIV data); `ykman piv keys delete 9a` (firmware ≥ 5.7) | Requires PIN and PUK blocked, or confirmation |
| YubiKey OpenPGP | `ykman openpgp reset` | Erases all OpenPGP keys |
| YubiKey FIDO | `ykman fido reset` (within seconds of insertion); `ykman fido credentials delete` | Reset invalidates all non-resident credentials too |
| YubiHSM 2 | `yubihsm-shell -a delete-object`; `yubihsm-shell -a reset` (factory reset) | Physical reset by holding touch sensor during insertion |
| TPM 2.0 | `tpm2_evictcontrol` (persistent), `tpm2_nvundefine`, `tpm2_clear` (new storage seed: all owner-hierarchy keys become unusable) | Endorsement seed is not changed |
| Network HSM | Partition delete, HSM zeroize (`hsm factoryReset` / `nfkm` re-initialization) | Follow vendor decommissioning; verify zeroization in audit log |

**Decommissioning** an HSM requires zeroization, removal from HA groups,
revocation of client certificates and administrator cards, destruction of
backup tokens that are no longer needed, and documentation. Media sanitization
per NIST SP 800-88 (cryptographic erase, purge, destroy) applies to backup
media.

## Key ceremonies

A **key ceremony** is a scripted, witnessed and recorded procedure for
high-value key operations: generating a root CA key, generating or restoring
an HSM domain, rotating a DNSSEC KSK. The best-known public example is the
**IANA DNSSEC root KSK ceremony**: held several times per year in two
facilities (Culpeper, Virginia and El Segundo, California), with Crypto
Officers holding smart cards for HSM activation (a quorum of them must be
present), a Ceremony Administrator, internal and external witnesses, and
scripts and video published online.

### Roles

| Role | Responsibility |
|---|---|
| Ceremony Administrator (CA) | Runs the script, operates the air-gapped system |
| Key Custodians / Shareholders | Hold M-of-N shares or HSM cards; each present in person |
| Internal Witness / Scribe | Records each step, times, serial numbers, deviations |
| Auditor (internal or external) | Attests to conformance with the script and the Certificate Policy / CPS |
| Security Officer | Controls physical access, safes, tamper-evident bags |
| Video operator | Records the ceremony (no audio of PINs) |

### Preparation checklist

* Approved script versioned and reviewed; deviations procedure.
* Air-gapped workstation: no network hardware (or removed), live OS image
  with published checksum, clock set, printer attached if needed.
* HSM in **tamper-evident bags** with recorded serial numbers; verify bag
  numbers and seal integrity against the last ceremony record.
* Software (OpenSSL, vendor tools) on read-only media with checksums.
* Certificate profiles (`openssl.cnf`) reviewed for extensions: basicConstraints
  `CA:TRUE` critical, keyUsage `keyCertSign, cRLSign` critical, no
  extendedKeyUsage on the root.

### Scripted root CA ceremony example (YubiHSM 2 + OpenSSL 3)

The following abridged script generates an ECDSA P-384 root key inside a
YubiHSM 2, attests it, and self-signs the root certificate using the OpenSSL
`pkcs11-provider` with the YubiHSM PKCS#11 module. Token labels, IDs and
paths are examples; verify the PKCS#11 URI with `p11tool --list-tokens`.

```bash
#!/usr/bin/env bash
# Root CA key ceremony - script version 1.0 - every step is read aloud,
# executed by the Ceremony Administrator and recorded by the Witness.
set -euo pipefail
LOG=/media/ceremony/log-$(date -u +%Y%m%dT%H%M%SZ).txt
exec > >(tee -a "$LOG") 2>&1

echo "STEP 1  Record date, participants, HSM serial and bag numbers"
date -u
yubihsm-shell -a get-device-info            # firmware, serial, algorithms

echo "STEP 2  Authenticate with the ceremony authentication key (custodian 1 enters password)"
# Interactive: yubihsm-shell prompts for the auth key password

echo "STEP 3  Generate the root key inside the HSM (non-exportable except under wrap)"
yubihsm-shell -a generate-asymmetric -i 0x0100 -l "Example Root CA 2026" \
    -d 1 -c sign-ecdsa,exportable-under-wrap -A ecp384

echo "STEP 4  Attest the key and record the attestation certificate hash"
yubihsm-shell -a sign-attestation-certificate -i 0x0100 --attestation-id 0 \
    --out /media/ceremony/rootca-attestation.pem
sha256sum /media/ceremony/rootca-attestation.pem

echo "STEP 5  Back up the key under the backup wrap key (shares held by custodians 2-4)"
yubihsm-shell -a get-wrapped --wrap-id 0x0200 -i 0x0100 -t asymmetric-key \
    --out /media/backup1/rootca-2026.yhw
sha256sum /media/backup1/rootca-2026.yhw

echo "STEP 6  Self-sign the root certificate through PKCS#11"
export PKCS11_PROVIDER_MODULE=/usr/lib/x86_64-linux-gnu/pkcs11/yubihsm_pkcs11.so
openssl req -new -x509 -provider pkcs11 -provider default \
    -key "pkcs11:object=Example%20Root%20CA%202026;type=private" \
    -sha384 -days 7305 -config /media/ceremony/root.cnf -extensions v3_root \
    -subj "/C=FR/O=Example/CN=Example Root CA 2026" \
    -out /media/ceremony/root-2026.crt

echo "STEP 7  Verify and print the fingerprint for the witnesses"
openssl x509 -in /media/ceremony/root-2026.crt -noout -text
openssl x509 -in /media/ceremony/root-2026.crt -noout -fingerprint -sha256

echo "STEP 8  Log out, seal the HSM and backup media in new tamper-evident bags"
```

The corresponding sequence of interactions:

![Root CA key ceremony sequence](diagrams/07-root-ca-ceremony.svg)

### After the ceremony

* Signed ceremony report (participants, timeline, bag numbers in/out,
  hashes of all artifacts, deviations).
* Publication of the root certificate fingerprint through independent
  channels.
* Storage: HSM and backups in separate safes / sites; shares with different
  custodians; access logs.
* Next ceremony scheduled for issuing-CA certificate signing and CRL
  generation (the root is offline; CRLs must be signed before expiry of the
  previous one).

## Lifecycle checklist by device class

| Stage | FIDO key | YubiKey PIV / OpenPGP | TPM 2.0 | YubiHSM 2 | Network HSM |
|---|---|---|---|---|---|
| Generate | On device (always) | On device or import | On device (seed-derived primaries or random) | On device or import | On device or import |
| Attest | FIDO attestation | PIV f9 / OpenPGP ATT | EK + AK, `TPM2_Certify` | Attestation key id 0 | Vendor attestation |
| Policy | UV, credProtect | PIN / touch / UIF | Object attributes, authPolicy | Capabilities, domains | ACL, partition policy, quorum |
| Backup | No — enroll 2+ keys | No (import copies of offline keys) | Duplication (`TPM2_Duplicate`) if policy allows | Wrap keys, M-of-N | Vendor backup, cloning |
| Rotate | Register new, remove old | New keys + retired slots | New key under same SRK | New object id | New key, cert rollover |
| Revoke | RP-side deletion | CRL/OCSP, OpenPGP revocation | Remove from AD/MDM, clear | Delete object, revoke cert | Destroy key, revoke cert |
| Destroy | `ykman fido reset` | `ykman piv reset`, `ykman openpgp reset` | `tpm2_clear` | `reset` | Zeroize, decommission |

## Sources

1. NIST SP 800-57 Part 1 Rev. 5, "Recommendation for Key Management: Part 1 – General", 2020, <https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final>, consulted 2026-12-21.
2. NIST SP 800-57 Part 2 Rev. 1 and Part 3 Rev. 1, <https://csrc.nist.gov/publications/sp800>, consulted 2026-12-21.
3. NIST SP 800-130, "A Framework for Designing Cryptographic Key Management Systems", 2013, <https://csrc.nist.gov/pubs/sp/800/130/final>, consulted 2026-12-21.
4. NIST SP 800-152, "A Profile for U.S. Federal Cryptographic Key Management Systems", 2015, <https://csrc.nist.gov/pubs/sp/800/152/final>, consulted 2026-12-21.
5. NIST SP 800-133 Rev. 2, "Recommendation for Cryptographic Key Generation", 2020, <https://csrc.nist.gov/pubs/sp/800/133/r2/final>, consulted 2026-12-21.
6. NIST SP 800-88, "Guidelines for Media Sanitization", <https://csrc.nist.gov/pubs/sp/800/88/r1/final>, consulted 2026-12-21.
7. OASIS, "PKCS #11 Specification Version 3.1", section 4 (objects and attributes), <https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/pkcs11-spec-v3.1.html>, consulted 2026-12-21.
8. Clulow, "On the Security of PKCS #11", CHES 2003, <https://doi.org/10.1007/978-3-540-45238-6_32>, consulted 2026-12-21.
9. Bortolozzo, Centenaro, Focardi, Steel, "Attacking and Fixing PKCS#11 Security Tokens" (Tookan), ACM CCS 2010, <https://doi.org/10.1145/1866307.1866337>, consulted 2026-12-21.
10. Yubico, "PIV attestation", <https://developers.yubico.com/PIV/Introduction/PIV_attestation.html>, consulted 2026-12-21.
11. Yubico, "YubiHSM 2 — Backup and restore" and `yubihsm-shell` command reference, <https://docs.yubico.com/hardware/yubihsm-2/hsm-2-user-guide/>, consulted 2026-12-21.
12. CardContact, "SmartCard-HSM — DKEK and key backup", and OpenSC `sc-hsm-tool` manual, <https://github.com/OpenSC/OpenSC/wiki/SmartCardHSM>, consulted 2026-12-21.
13. CA/Browser Forum, "Baseline Requirements for the Issuance and Management of Publicly-Trusted Code Signing Certificates", <https://cabforum.org/working-groups/code-signing/documents/>, consulted 2026-12-21.
14. IANA, "Root KSK Ceremonies", <https://www.iana.org/dnssec/ceremonies>, consulted 2026-12-21.
15. RFC 5280 (X.509 CRL), RFC 6960 (OCSP), RFC 3161 (time-stamping), <https://www.rfc-editor.org/>, consulted 2026-12-21.
16. Shamir, "How to share a secret", Communications of the ACM 22(11), 1979, <https://doi.org/10.1145/359168.359176>, consulted 2026-12-21.
17. pkcs11-provider for OpenSSL 3, <https://github.com/latchset/pkcs11-provider>, consulted 2026-12-21.
