# OpenPGP Card and GnuPG

The OpenPGP card is the oldest and most widely deployed smart-card application
for personal public-key cryptography on Linux. It started as a physical
smart card distributed to members of the Free Software Foundation Europe and
is today implemented by the YubiKey 4/5 series, Nitrokey Pro/Start/3, Token2,
the Gnuk/FST-01 firmware, SmartPGP (a JavaCard implementation) and several
commercial cards. All of them speak the same ISO/IEC 7816-4 APDU interface,
defined in the "Functional Specification of the OpenPGP application on ISO
Smart Card Operating Systems" by Achim Pietig, and GnuPG drives all of them
through the same `scdaemon` component.

This chapter covers the specification at the byte level (data objects,
passwords, key attributes, KDF-DO, User Interaction Flag), the GnuPG
architecture (`gpg`, `gpg-agent`, `scdaemon`, keygrips and shadowed keys),
and a complete production workflow: card hardening, offline primary key,
subkey transfer, SSH through `gpg-agent`, mail signing in Thunderbird and
troubleshooting. It builds on the smart-card transport described in the
chapter on smart cards, CCID and PC/SC.

## Specification overview

### Versions

| Version | Year (approx.) | Main additions |
|---|---|---|
| 1.1 | 2004 | RSA 1024, three keys, PW1/PW3 |
| 2.0 / 2.1 | 2009–2011 | RSA up to 3072/4096, reset code (RC), extended Lc/Le, private DOs |
| 2.2 | 2014 | Fixes, optional secure messaging clarifications |
| 3.0 / 3.1 / 3.2 | 2015–2016 | ECC (ECDSA, ECDH, EdDSA via OID in algorithm attributes), KDF-DO introduced in 3.3 |
| 3.3 | 2017 | KDF-DO, attestation hooks, algorithm information DO (FA) |
| 3.4 / 3.4.1 | 2019–2020 | User Interaction Flag DOs (D6–D9) standardized, key derivation and Curve25519 clarifications |

The year column is indicative; verify exact publication dates against the
specification history on gnupg.org. A card reports its implemented version in
bytes 7–8 of the Application Identifier (for example `03 04` for 3.4).

### Application Identifier (AID)

The OpenPGP application is registered under the German RID `D2 76 00 01 24`
(FSFE). The full 16-byte AID returned in DO `4F` has this layout:

| Bytes | Value | Meaning |
|---|---|---|
| 1–5 | `D2 76 00 01 24` | RID (registered application provider) |
| 6 | `01` | PIX application: OpenPGP |
| 7–8 | `03 04` | Specification version (BCD major, minor) |
| 9–10 | `00 06` | Manufacturer ID (`0006` = Yubico, `000F` = Nitrokey, `0005` = ZeitControl, `FFFE`/`FFFF` = test/random; verify against the GnuPG `app-openpgp.c` table) |
| 11–14 | `xx xx xx xx` | Card serial number |
| 15–16 | `00 00` | RFU |

GnuPG prints this as the "Application ID" line of `gpg --card-status`, and
derives its card serial number from it. Selection only needs the first six
bytes:

```text
00 A4 04 00 06 D2 76 00 01 24 01 00    SELECT by AID (partial), Le=00
-> 90 00
```

### Command set

All commands use CLA `00` (or `0C` with secure messaging, `10` for command
chaining). The table lists the commands GnuPG actually uses.

| Command | CLA INS P1 P2 | Purpose |
|---|---|---|
| SELECT | `00 A4 04 00` | Select the application by AID |
| GET DATA | `00 CA tagH tagL` | Read a data object (DO) |
| PUT DATA | `00 DA tagH tagL` | Write a simple DO (needs PW3 or PW1 depending on DO) |
| PUT DATA (odd) | `00 DB 3F FF` | Import a private key (Extended Header List, tag `4D`) |
| VERIFY | `00 20 00 81` | PW1 for PSO:CDS (signing) |
| VERIFY | `00 20 00 82` | PW1 for other operations (decipher, internal authenticate, private DOs) |
| VERIFY | `00 20 00 83` | PW3 (admin) |
| CHANGE REFERENCE DATA | `00 24 00 81` / `00 24 00 83` | Change PW1 / PW3 (old+new in data field) |
| RESET RETRY COUNTER | `00 2C 00 81` | Unblock PW1 with the reset code (data = RC + new PW1) |
| RESET RETRY COUNTER | `00 2C 02 81` | Unblock PW1 after VERIFY PW3 (data = new PW1) |
| PSO: COMPUTE DIGITAL SIGNATURE | `00 2A 9E 9A` | Sign with SIG key |
| PSO: DECIPHER | `00 2A 80 86` | RSA decrypt or ECDH with DEC key |
| INTERNAL AUTHENTICATE | `00 88 00 00` | Sign a challenge with AUT key (used for SSH) |
| GENERATE ASYMMETRIC KEY PAIR | `00 47 80 00` | Generate a key (CRT `B6`, `B8` or `A4` in data) |
| GENERATE ASYMMETRIC KEY PAIR | `00 47 81 00` | Read an existing public key |
| GET CHALLENGE | `00 84 00 00` | Card random number |
| TERMINATE DF / ACTIVATE FILE | `00 E6 00 00` / `00 44 00 00` | Factory reset sequence |
| MANAGE SECURITY ENVIRONMENT | `00 22 41 A4/B8` | Use DEC key for authentication or vice versa (3.3+) |

The Control Reference Templates (CRT) identify the key slot in GENERATE and
key import:

| CRT tag | Slot | GnuPG name | Typical subkey usage |
|---|---|---|---|
| `B6` | Signature key | `OPENPGP.1` | `[S]` and the card "signature counter" |
| `B8` | Decryption (confidentiality) key | `OPENPGP.2` | `[E]` |
| `A4` | Authentication key | `OPENPGP.3` | `[A]`, SSH |

### Data objects (DOs)

The card is a flat set of BER-TLV data objects. Constructed DOs group the
most important values so that one GET DATA returns everything GnuPG needs.

| Tag | Name | Access (read / write) | Content |
|---|---|---|---|
| `4F` | Application Identifier | always / never | 16-byte AID |
| `5E` | Login data | always / PW3 | Free text, used as login name by some tools |
| `5F50` | URL | always / PW3 | Where to fetch the public key (`fetch` command) |
| `5F52` | Historical bytes | always / never | Card capabilities |
| `65` | Cardholder related data | always / — | Contains `5B` name, `5F2D` language, `5F35` sex |
| `6E` | Application related data | always / — | Contains `4F`, `5F52`, `73` discretionary DOs |
| `73` | Discretionary data objects | inside `6E` | `C0`–`CD`, `DE`, `7F66` |
| `C0` | Extended capabilities | always / never | Secure messaging, GET CHALLENGE, key import, PW status changeable, private DOs, algorithm attributes changeable, KDF support, max lengths |
| `C1` / `C2` / `C3` | Algorithm attributes SIG / DEC / AUT | always / PW3 | Key type and size or curve OID |
| `C4` | PW status bytes | always / PW3 (first byte only) | PW1 validity mode, max lengths, retry counters |
| `C5` | Fingerprints | always / PW3 | 3 × 20-byte SHA-1 OpenPGP v4 fingerprints |
| `C6` | CA fingerprints | always / PW3 | Trusted certifier fingerprints |
| `CD` | Key generation timestamps | always / PW3 | 3 × 4-byte UNIX timestamps |
| `7A` | Security support template | always / — | `93` digital signature counter (3 bytes) |
| `7F21` | Cardholder certificate | always / PW3 | X.509 certificate (one per key since 3.0, selected with SELECT DATA) |
| `F9` | KDF-DO | always / PW3 | Key derivation parameters for PINs |
| `FA` | Algorithm information | always / never | List of supported algorithms (3.4) |
| `D6` / `D7` / `D8` | UIF SIG / DEC / AUT | always / PW3 | User Interaction Flag (touch policy) |
| `D9` | UIF attestation key | always / PW3 | Vendor extension (YubiKey attestation key, verify) |
| `0101`–`0104` | Private use DOs | PW1/PW3 dependent | 254+ bytes each, free usage |

Reading the application related data with `opensc-tool` or `gpg-connect-agent`
shows the raw TLV:

```bash
gpg-connect-agent --hex "scd apdu 00 CA 00 6E 00" /bye
# or, without GnuPG (pcscd must own the reader):
opensc-tool -s 00:A4:04:00:06:D2:76:00:01:24:01 -s 00:CA:00:6E:00
```

### Passwords: PW1, PW3 and the reset code

| Password | Default | Minimum length | Unlocks | Counter |
|---|---|---|---|---|
| PW1 ("PIN", "user PIN") | `123456` | 6 | Signing (mode `81`), decipher and authenticate (mode `82`) | 3 tries |
| PW3 ("Admin PIN") | `12345678` | 8 | PUT DATA, key generation/import, unblocking PW1 | 3 tries |
| RC ("reset code") | not set | 8 | Unblocking PW1 only (RESET RETRY COUNTER P1=`00`) | 3 tries |

The four bytes of DO `C4` (PW status) encode:

| Byte | Meaning |
|---|---|
| 1 | `00`: PW1 valid for one PSO:CDS only (re-entry for each signature, "forcesig"); `01`: valid for several |
| 2 | Maximum length of PW1 (or format bit for PIN block 2) |
| 3 | Maximum length of RC |
| 4 | Maximum length of PW3 |
| 5 | Remaining tries PW1 |
| 6 | Remaining tries RC |
| 7 | Remaining tries PW3 |

(The DO is 7 bytes long; byte 1 is the only writable one.) `gpg
--card-status` prints this as `Signature PIN ....: forced` / `not forced`,
`Max. PIN lengths .: 127 127 127` and `PIN retry counter : 3 0 3`.

When PW3 reaches zero tries, the card cannot be administered any more; the
only way out is a factory reset (TERMINATE DF + ACTIVATE FILE) which erases
all keys. This is by design: an attacker who steals the card cannot brute
force the PINs beyond 3 + 3 attempts.

> **Security.** The PIN of a card with a 3-try counter does not need high
> entropy: 6 random digits give 1 chance in 333,333 for an attacker with 3
> tries. The Admin PIN protects key replacement; make it different from PW1
> and store it with your offline backup.

### KDF-DO

Without the KDF-DO, the host sends PINs in clear text inside the VERIFY APDU
and the card stores them in a reversible or plain form (implementation
dependent). Specification 3.3 introduced DO `F9`: the card publishes a
key-derivation recipe and the host sends `KDF(PIN)` instead of the PIN.

| Tag inside `F9` | Meaning |
|---|---|
| `81` | KDF algorithm: `00` none, `03` KDF_ITERSALTED_S2K (OpenPGP S2K mode 3) |
| `82` | Hash algorithm: `08` SHA-256, `0A` SHA-512 |
| `83` | Iteration count (4 bytes) |
| `84` | Salt for PW1 (8 bytes) |
| `85` | Salt for RC |
| `86` | Salt for PW3 |
| `87` | Initial PW1 hash (so the default PIN still verifies) |
| `88` | Initial PW3 hash |

Benefits: the clear PIN never travels on the USB bus or through `pcscd`
(useful against bus sniffers and on shared PC/SC readers), and a card whose
storage is dumped does not reveal the PIN directly. Limits: the hashed value
is still a replayable secret for that card, so KDF-DO is defense in depth,
not secure messaging.

Operational rule: enable KDF **on a freshly reset card, before changing the
PINs**. `kdf-setup` in GnuPG writes DO `F9` and resets PW1/PW3 to their
defaults in hashed form (verify against the GnuPG version in use: some
versions refuse when the PINs are not default). Every client that talks to
the card must support KDF-DO; GnuPG 2.2.6+ and OpenPGP-aware tools such as
`openpgp-card-tools` do, but older third-party software will fail with
"wrong PIN" even when the PIN is correct.

### Algorithm attributes (C1, C2, C3)

The first byte is the algorithm ID from RFC 4880 / RFC 9580:

| Algorithm | Byte 1 | Following bytes |
|---|---|---|
| RSA | `01` | modulus length in bits (2 bytes), public exponent length in bits (2 bytes), import format (`00` standard e,p,q; `01` with modulus; `02` CRT; `03` CRT with modulus) |
| ECDH | `12` | curve OID (DER content, without tag and length), optional `FF` = import with public key |
| ECDSA | `13` | curve OID |
| EdDSA | `16` | curve OID (`2B 06 01 04 01 DA 47 0F 01` = Ed25519) |

Example: `C1 = 01 10 00 00 20 00` is RSA-4096 (`0x1000` = 4096 bits),
32-bit exponent field, standard import format. `C2 = 12 2B 06 01 04 01 97 55
01 05 01` is ECDH on Curve25519 (OID 1.3.6.1.4.1.3029.1.5.1).

Changing the attributes requires PW3 and must be done **before** generating
or importing a key into that slot.

| Card | RSA | ECC (sign / auth) | ECC (decrypt) |
|---|---|---|---|
| YubiKey 5 (firmware 5.2.3+) | 2048, 3072, 4096 | Ed25519, NIST P-256/384/521, brainpool P256/384/512, secp256k1 | X25519 (cv25519), same NIST/brainpool curves |
| YubiKey 4 | 2048–4096 | none | none |
| Nitrokey 3 (firmware 1.x) | 2048–4096 (slow generation) | Ed25519, P-256 | X25519, P-256 |
| Gnuk 1.2 | 2048 (4096 on some boards) | Ed25519, secp256k1, P-256 | X25519 |

Capabilities depend on firmware; verify against the vendor's current
documentation (consulted 2026-12-21). On YubiKey firmware older than 5.2.3,
`key-attr` cannot select ECC.

### User Interaction Flag (UIF, touch policy)

DOs `D6`, `D7`, `D8` (and the vendor-specific `D9`) are two bytes: the first
is the policy, the second describes the button ("generic button" `20`).

| Value | ykman name | Behavior |
|---|---|---|
| `00` | `off` | No touch needed |
| `01` | `on` | Touch for each operation; can be turned off again with PW3 |
| `02` | `fixed` | Touch required, cannot be disabled without resetting the application (YubiKey extension) |
| `03` | `cached` | Touch valid for 15 seconds (YubiKey extension) |
| `04` | `cached-fixed` | Cached and permanent (YubiKey extension) |

Touch turns a stolen-session attack (malware that knows the PIN and abuses
an unlocked `gpg-agent`) into an attack that needs physical presence for
every operation. Recommended: `on` or `cached` for SIG and AUT; DEC with
`cached` if you read a lot of encrypted mail.

```bash
ykman openpgp keys set-touch sig on
ykman openpgp keys set-touch aut cached
ykman openpgp keys set-touch enc cached
# GnuPG 2.3+ equivalent, inside gpg --card-edit / admin:
#   uif 1 on     (1 = SIG, 2 = DEC, 3 = AUT)
```

### Attestation

YubiKey 5 (5.2+) adds an attestation key in the OpenPGP application,
signed by a Yubico certificate. `ykman openpgp keys attest sig att.pem`
produces an X.509 certificate proving that the SIG key was generated on the
device (not imported). Imported keys cannot be attested. Nitrokey and
others do not implement this extension.

## GnuPG architecture

![GnuPG components and the paths to an OpenPGP card](diagrams/13-gnupg-architecture.svg)

| Component | Role |
|---|---|
| `gpg` | OpenPGP front end: keyring (`pubring.kbx`), trust DB, packet formats. Never touches private key material itself since GnuPG 2.1 |
| `gpgsm` | X.509/CMS front end (S/MIME). Can use the AUT/SIG keys if a certificate exists |
| `gpg-agent` | Owns private keys in `~/.gnupg/private-keys-v1.d/`, asks for passphrases via `pinentry`, caches them, implements the ssh-agent protocol |
| `scdaemon` | Smart card daemon started on demand by `gpg-agent`; contains card applications (`openpgp`, `piv`, `p15`, `nks`, `geldkarte`...) and two transports: an internal CCID driver over libusb and a PC/SC client |
| `pinentry` | Separate program (curses, gtk2, gnome3, qt, tty) that collects secrets |
| `dirmngr` | Key servers, WKD, CRLs |

All communication uses Unix sockets in `/run/user/UID/gnupg/` (from
`gpgconf --list-dirs`), speaking the Assuan protocol (line-based text
commands).

### Keygrips and shadowed keys

`gpg-agent` does not know OpenPGP fingerprints; it indexes keys by
**keygrip**, a 20-byte SHA-1 over the public-key parameters in libgcrypt's
canonical S-expression (independent of the OpenPGP creation time). The
private key file is `private-keys-v1.d/KEYGRIP.key`.

```bash
gpg --list-secret-keys --with-keygrip --with-subkey-fingerprints
```

```text
sec#  ed25519 2026-12-21 [C]
      3F2A...C0DE
      Keygrip = 1D4B...A9
uid           [ultimate] Alice Example <alice@example.org>
ssb>  ed25519 2026-12-21 [S] [expires: 2028-12-20]
      Keygrip = 7E8C...12
      Card serial no. = 0006 12345678
ssb>  cv25519 2026-12-21 [E] [expires: 2028-12-20]
ssb>  ed25519 2026-12-21 [A] [expires: 2028-12-20]
```

| Marker | Meaning |
|---|---|
| `sec` / `ssb` | Secret primary / subkey present locally |
| `sec#` / `ssb#` | Secret part missing (offline primary key) |
| `sec>` / `ssb>` | Secret part is a stub pointing to a card (serial shown) |

For a card key, the `.key` file contains a **shadowed-private-key**
S-expression: the public parameters plus `(shadowed t1-v1 (SERIAL OPENPGP.n))`.
When `gpg` asks the agent to sign with that keygrip, the agent forwards the
operation to `scdaemon`, which checks that the inserted card has the right
serial and fingerprint.

Deleting and recreating stubs is the cure for "the card was replaced" or
"wrong card serial":

```bash
gpg-connect-agent "scd serialno" "learn --force" /bye
```

### Sequence of a signature

![Signing with a card key: agent, scdaemon and APDUs](diagrams/13-openpgp-sign.svg)

Notes on the APDU level:

* For RSA, PSO:CDS receives a PKCS#1 v1.5 `DigestInfo` (hash algorithm OID
  + hash) and the card applies the padding. For EdDSA it receives the
  message hash input as required by the OpenPGP EdDSA profile; for ECDSA,
  the hash.
* If DO `C4` byte 1 is `00` ("forcesig"), the PIN is reset after each
  signature and `pinentry` asks again every time.
* `63 Cx` means wrong PIN with x tries left; `69 83` means blocked;
  `69 82` security status not satisfied; `6A 88` referenced data not found
  (no key in the slot).

## Choosing a key layout

| Layout | Pros | Cons |
|---|---|---|
| Generate everything on the card | Keys provably never left the device (with attestation on YubiKey) | No backup: losing the card means new keys, and encrypted data becomes unreadable |
| Offline primary key + subkeys moved to the card (`keytocard`) | Encryption subkey backed up; card can be replaced; primary key stays usable to certify | Keys existed in RAM of the offline machine; needs discipline |
| Offline primary + two cards with the same subkeys | Spare card ready | Same key on two cards; tracking stubs needs `learn --force` when swapping |
| Primary on a second card | Primary never on disk after creation | More hardware, complex |

The usual recommendation for a single person: **offline primary key with
certify capability only, three subkeys moved to the card, encrypted backup on
two offline media, revocation certificate printed.**

![Offline primary key and subkeys distributed to the card](diagrams/13-offline-master-layout.svg)

## Full workflow

### 1. Prepare the system

```bash
# Debian / Ubuntu
sudo apt install gnupg2 scdaemon pcscd pcsc-tools yubikey-manager pinentry-curses
# Fedora / RHEL
sudo dnf install gnupg2 pcsc-lite pcsc-lite-ccid pcsc-tools yubikey-manager pinentry
sudo systemctl enable --now pcscd.socket

gpg --version | head -1
gpg --card-status
```

If `gpg --card-status` answers `selecting card failed: No such device` or
`Card error`, see the troubleshooting section before going further.

### 2. Reset and harden the card

Start from a known state (this destroys existing OpenPGP keys on the card):

```bash
ykman openpgp reset
ykman openpgp info
# Optional: raise retry counters (PIN, reset code, admin PIN); requires admin PIN
ykman openpgp access set-retries 5 5 5
```

Then, in GnuPG:

```text
gpg --card-edit
gpg/card> admin
Admin commands are allowed
gpg/card> kdf-setup              # first, while PINs are still default
gpg/card> passwd
1 - change PIN
2 - unblock PIN
3 - change Admin PIN
4 - set the Reset Code
Q - quit
Your selection? 3               # Admin PIN: default 12345678
Your selection? 1               # PIN: default 123456
Your selection? 4               # optional reset code
Your selection? q
gpg/card> name                   # cardholder name (DO 5B)
gpg/card> lang                   # 5F2D
gpg/card> login                  # 5E
gpg/card> url                    # 5F50, e.g. https://example.org/alice.asc
gpg/card> forcesig               # toggle C4 byte 1 if desired
gpg/card> quit
```

### 3. Select key attributes

```text
gpg --card-edit
gpg/card> admin
gpg/card> key-attr
Changing card key attribute for: Signature key
Please select what kind of key you want:
   (1) RSA
   (2) ECC
Your selection? 2
Please select which elliptic curve you want:
   (1) Curve 25519
   (4) NIST P-384
Your selection? 1
...repeat for Encryption key (Curve 25519 = cv25519) and Authentication key
```

Choosing between RSA-4096 and Ed25519/Cv25519:

| Criterion | RSA-4096 | Ed25519 / Cv25519 |
|---|---|---|
| Card support | Universal (YubiKey 4+, all cards) | YubiKey 5.2.3+, Nitrokey 3, Gnuk, recent cards |
| On-card generation time | 1–4 minutes on YubiKey (verify) | Under a second |
| Signature time | ~1 s | ~50 ms |
| Peer compatibility | Every OpenPGP implementation | GnuPG 2.1+, Sequoia, OpenPGP.js; some legacy enterprise tools lack it |
| SSH | `ssh-rsa` / `rsa-sha2-512` | `ssh-ed25519` |
| Post-quantum | Neither is PQ-safe | Neither is PQ-safe |

### 4a. Generate keys on the card

```text
gpg --card-edit
gpg/card> admin
gpg/card> generate
Make off-card backup of encryption key? (Y/n) n
...
Key is valid for? (0) 2y
Real name: Alice Example
Email address: alice@example.org
```

With RSA, answering "yes" to the off-card backup makes GnuPG generate the
encryption key on the host and import it (keeping a backup file
`sk_....gpg`). This option is not available for ECC in recent versions
(verify). For a reproducible layout with a certify-only primary, prefer 4b.

### 4b. Offline primary key and keytocard

On an offline machine (live system booted from read-only media, no network),
with an ephemeral `GNUPGHOME`:

```bash
export GNUPGHOME=$(mktemp -d /tmp/gnupg.XXXX)   # tmpfs
cat > "$GNUPGHOME/gpg.conf" <<'EOF'
personal-digest-preferences SHA512 SHA384 SHA256
cert-digest-algo SHA512
default-preference-list SHA512 SHA384 SHA256 AES256 AES192 AES ZLIB BZIP2 ZIP Uncompressed
keyid-format 0xlong
with-fingerprint
EOF

# Primary key: certify only, no expiry (or long expiry)
gpg --quick-generate-key 'Alice Example <alice@example.org>' ed25519 cert never
FPR=$(gpg --list-keys --with-colons alice@example.org | awk -F: '/^fpr/{print $10; exit}')

# Three subkeys, 2-year validity
gpg --quick-add-key "$FPR" ed25519 sign 2y
gpg --quick-add-key "$FPR" cv25519 encr 2y
gpg --quick-add-key "$FPR" ed25519 auth 2y

# Backups BEFORE keytocard (keytocard deletes the local secret on save)
gpg --armor --export-secret-keys "$FPR" > primary-and-subkeys.sec.asc
gpg --armor --export-secret-subkeys "$FPR" > subkeys.sec.asc
gpg --armor --export "$FPR" > public.asc
cp "$GNUPGHOME/openpgp-revocs.d/$FPR.rev" revocation.rev
```

Store `primary-and-subkeys.sec.asc` encrypted (it is already protected by
the key passphrase; add a LUKS or `gpg --symmetric` layer) on two media,
plus a paper copy via `paperkey` if desired.

Move the subkeys:

```text
gpg --edit-key "$FPR"
gpg> key 1            # select first subkey [S]
gpg> keytocard
Please select where to store the key:
   (1) Signature key
   (3) Authentication key
Your selection? 1
gpg> key 1            # deselect
gpg> key 2            # [E]
gpg> keytocard        # -> (2) Encryption key
gpg> key 2
gpg> key 3            # [A]
gpg> keytocard        # -> (3) Authentication key
gpg> save
```

`keytocard` asks for the key passphrase, then the Admin PIN, and uses PUT
DATA (odd INS `DB`) with an Extended Header List (`4D`) containing the
private key components. After `save`, the local secret subkeys are replaced
by stubs.

> **Warning.** Run `save` only after verifying the backups: `quit` without
> saving keeps the local secret, `save` removes it. To put the same subkeys on
> a second card, restore the backup into a fresh `GNUPGHOME` and repeat.

On the daily workstation, import only the public key and let GnuPG create the
stubs:

```bash
gpg --import public.asc
gpg --card-status          # creates ssb> stubs (implicit "learn")
gpg --edit-key alice@example.org trust   # 5 = ultimate, it is your own key
```

### 5. Publish the public key

```bash
gpg --armor --export alice@example.org > alice.asc
gpg --keyserver hkps://keys.openpgp.org --send-keys "$FPR"
# Web Key Directory: place the binary key at
#   https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/<zbase32-hash>
gpg --with-wkd-hash --list-keys alice@example.org
```

Set the card URL (DO `5F50`) to the location of the key; on a new machine,
`gpg --card-edit` then `fetch` retrieves it.

### 6. Renewal and subkey rotation

Expiry is a property of the self-signatures, made with the primary key.
Extending it requires the offline machine, not the card:

```bash
gpg --quick-set-expire "$FPR" 2y '*'   # all subkeys
gpg --armor --export "$FPR" > public.asc  # redistribute
```

### 7. Changing PINs later and unblocking

```bash
gpg --change-pin               # menu: change PIN, unblock PIN, change Admin PIN, reset code
ykman openpgp access change-pin
ykman openpgp access change-admin-pin
ykman openpgp access unblock-pin   # uses reset code or admin PIN
```

## gpg-agent as SSH agent

The AUT subkey can serve as an SSH key through `gpg-agent`'s built-in
ssh-agent emulation; INTERNAL AUTHENTICATE (`00 88 00 00`) signs the SSH
session hash.

`~/.gnupg/gpg-agent.conf`:

```ini
enable-ssh-support
default-cache-ttl 600
max-cache-ttl 7200
pinentry-program /usr/bin/pinentry-gnome3
```

Shell setup (`~/.bashrc` or `~/.zshrc`):

```bash
unset SSH_AGENT_PID
if [ "${gnupg_SSH_AUTH_SOCK_by:-0}" -ne $$ ]; then
  export SSH_AUTH_SOCK="$(gpgconf --list-dirs agent-ssh-socket)"
fi
export GPG_TTY=$(tty)
gpg-connect-agent updatestartuptty /bye >/dev/null
```

`updatestartuptty` tells the agent which terminal to use for curses
pinentry; without it, an SSH login from a new terminal may display the PIN
prompt on an old one.

On systemd desktops (GNOME), `gnome-keyring` or `ssh-agent.service`
compete for `SSH_AUTH_SOCK`. Disable them or rely on the systemd user units
shipped by GnuPG:

```bash
systemctl --user enable --now gpg-agent.socket gpg-agent-ssh.socket
systemctl --user mask --now ssh-agent.service 2>/dev/null || true
```

Card keys are offered automatically. Software keys added with `ssh-add`
are listed by keygrip in `~/.gnupg/sshcontrol`; a card AUT keygrip can be
added there too to control ordering or set a confirmation flag:

```text
# ~/.gnupg/sshcontrol
7E8C0D...12 0 confirm
```

Export the SSH public key and deploy it:

```bash
ssh-add -L                       # cardno:0006 12345678 comment
gpg --export-ssh-key alice@example.org > ~/.ssh/id_openpgp.pub
ssh-copy-id -f -i ~/.ssh/id_openpgp.pub user@server
```

For the SSH side (server options, forwarding, alternatives such as FIDO
`sk` keys), see the SSH chapter. Agent forwarding of `S.gpg-agent.extra`
for remote signing is possible (`RemoteForward` of the extra socket) but
exposes the card to the remote host while the cache is unlocked.

## Mail signing and encryption

### Thunderbird

Since Thunderbird 78, OpenPGP is built in and implemented with the RNP
library, which manages its own keyring and **cannot use smart cards**. To
use a card, Thunderbird delegates private-key operations to the system GnuPG:

1. Open the Config Editor and set `mail.openpgp.allow_external_gnupg` to
   `true`.
2. In Account Settings → End-To-End Encryption, add a key, choose "Use your
   external key through GnuPG (e.g. from a smartcard)" and enter the key ID
   of the primary key (long form).
3. Import your own public key into Thunderbird's key manager so that it can
   attach it and verify its own signatures.

Thunderbird then calls `gpg` with `--use-agent`; pinentry pops up as for any
other GnuPG operation. Decryption also goes through GnuPG when the key is
external (verify behavior on the Thunderbird version in use, consulted
2026-12-21).

### Command-line and other clients

Mutt/NeoMutt (`crypt_use_gpgme=yes`), Evolution and KMail use GPGME and
therefore work with cards natively. `git` signing is covered in the Git
signing chapter.

```bash
echo test | gpg --clearsign                 # touch + PIN
gpg --encrypt -r alice@example.org file     # public-key operation, no card
gpg --decrypt file.gpg                      # PSO:DECIPHER on card
```

## Other tools for OpenPGP cards

| Tool | Package | Use |
|---|---|---|
| `ykman openpgp` | yubikey-manager | YubiKey-specific: reset, touch policies, retries, attestation, info |
| `openpgp-tool` | opensc | Read DOs, generate keys, verify PINs without GnuPG |
| `oct` | openpgp-card-tools (Rust, Sequoia project) | Full card admin, `oct status`, `oct admin generate`, works with KDF-DO |
| `gpg-card` | GnuPG 2.3+ | Non-interactive card tool, supports PIV and OpenPGP apps (`gpg-card list`, `gpg-card generate`) |
| `nitropy` | pynitrokey | Nitrokey-specific management |

`gpg-card` is the scriptable replacement for `--card-edit`:

```bash
gpg-card list
gpg-card name --clear
gpg-card 'uif 1 on' 2>/dev/null || true   # syntax varies by version, verify with: gpg-card help
```

## Troubleshooting

### scdaemon and pcscd conflicts

`scdaemon` first tries its **internal CCID driver** (libusb, exclusive claim
of the USB interface). If `pcscd` is running and already owns the CCID
interface, the internal driver fails with `LIBUSB_ERROR_BUSY` and scdaemon
falls back to PC/SC. Conversely, if scdaemon grabs the device first,
`pcscd` (and therefore `ykman`, Yubico Authenticator, OpenSC, Firefox
PKCS#11) loses access.

Recommended configuration when other PC/SC applications are used:

```ini
# ~/.gnupg/scdaemon.conf
disable-ccid            # always go through pcscd
pcsc-shared             # do not open the reader exclusively (GnuPG 2.2.28+/2.3, verify)
# reader-port "Yubico YubiKey OTP+FIDO+CCID 00 00"   # if several readers
card-timeout 5          # release the card after idle seconds (deprecated in newer versions, verify)
```

Then reload:

```bash
gpgconf --kill scdaemon
gpg --card-status
```

| Symptom | Likely cause | Fix |
|---|---|---|
| `gpg: selecting card failed: No such device` | No reader visible to scdaemon | Check `pcsc_scan`; add `disable-ccid`; check udev permissions for direct CCID |
| `ykman` says "Failed to connect" while gpg works | scdaemon holds the reader exclusively | `pcsc-shared`, or `gpgconf --kill scdaemon` before using ykman |
| gpg fails after using ykman / browser | Another PC/SC client holds an exclusive transaction | Close the other app; `pcsc-shared` |
| `Card error` after replacing card | Stubs point to old serial | `gpg-connect-agent "scd serialno" "learn --force" /bye` |
| `sign_and_send_pubkey: signing failed ... agent refused operation` (SSH) | pinentry cannot reach a terminal | `gpg-connect-agent updatestartuptty /bye`; set `GPG_TTY` |
| `Bad PIN` with correct PIN | KDF-DO enabled but client ignores it, or wrong PIN slot | Use a KDF-aware client; check `gpg --card-status` "KDF setting" |
| `PIN blocked` (`69 83`) | 3 wrong PINs | `gpg --change-pin` → unblock with Admin PIN or reset code |
| Admin PIN blocked | 3 wrong admin PINs | Factory reset: `ykman openpgp reset` or `gpg-card factory-reset` |
| Signing hangs without prompt | Touch required (UIF) | Touch the key; on YubiKey the LED blinks |
| `gpg: signing failed: Inappropriate ioctl for device` | No TTY for pinentry | `export GPG_TTY=$(tty)` |
| `No secret key` though card present | Public key not imported or not linked | `gpg --import public.asc` then `gpg --card-status` |

### Diagnostic commands

```bash
gpgconf --list-dirs                 # sockets in use
gpgconf --kill all                  # restart agent and scdaemon
gpg-connect-agent 'scd getinfo version' 'scd getinfo reader_list' /bye
gpg-connect-agent 'scd getattr KEY-FPR' /bye
echo 'debug-level guru' >> ~/.gnupg/scdaemon.conf
echo 'log-file /tmp/scd.log'  >> ~/.gnupg/scdaemon.conf
gpgconf --kill scdaemon; gpg --card-status; less /tmp/scd.log   # shows every APDU
```

> **Security.** `debug-level guru` logs APDUs, including VERIFY data. Do not
> leave it on and delete the log after troubleshooting.

### IntelliJ / JetBrains and a modified ~/.gnupg

JetBrains IDEs (IntelliJ IDEA 2022.3 and later, verify) offer to "configure
GPG agent" for commit signing from the IDE. When accepted, the IDE writes
into `~/.gnupg/gpg-agent.conf` a `pinentry-program` line pointing to its own
helper script (`pinentry-ide.sh` or similar) and may add
`allow-loopback-pinentry`, keeping a backup of the previous file. Effects:

* When the IDE is not running, the helper cannot reach the IDE and signing,
  decryption and SSH authentication fail with `No pinentry` or
  `Operation cancelled`.
* Terminals and Thunderbird suddenly see a different PIN dialog, or none.

Fix: inspect the file, restore the original `pinentry-program` and reload:

```bash
grep -n pinentry ~/.gnupg/gpg-agent.conf
ls ~/.gnupg/gpg-agent.conf*            # look for the backup the IDE created
sed -i '/pinentry-ide/d' ~/.gnupg/gpg-agent.conf
echo 'pinentry-program /usr/bin/pinentry-gnome3' >> ~/.gnupg/gpg-agent.conf
gpgconf --kill gpg-agent
```

Then disable the IDE option (Settings → Version Control → Git → "Configure
GPG Key" / agent option), or keep the system pinentry and let Git invoke
`gpg` normally.

### Permissions for the internal CCID driver

If you do not run `pcscd`, scdaemon needs write access to the USB device
node. Distribution udev rules (`69-yubikey.rules`, `60-scdaemon.rules` from
the `scdaemon` package on Debian) tag known readers with `uaccess`:

```text
SUBSYSTEM=="usb", ATTR{idVendor}=="1050", ATTR{idProduct}=="0407", TAG+="uaccess"
```

Verify with `getfacl /dev/bus/usb/BBB/DDD` that your user holds an ACL.

## Security considerations

| Threat | Mitigation |
|---|---|
| Malware on host uses an unlocked card | UIF touch `on`/`cached`; short `default-cache-ttl`; forcesig |
| Card theft | 3-try PIN; Admin PIN distinct; revoke subkeys with the offline primary |
| Loss of card | Encrypted backup of subkeys (4b layout); revocation certificate |
| PIN sniffing on USB / shared pcscd | KDF-DO; pinentry on a trusted display |
| Imported key not hardware-born | Generate on card and use attestation (YubiKey) when provenance matters |
| Side-channel on card | Rely on certified secure elements; note that early YubiKey 4 RSA (ROCA, CVE-2017-15361) affected Infineon-based PIV/OpenPGP generation on some firmware ranges (4.2.6–4.3.4 for YubiKey 4); replace affected devices |
| ECDSA nonce leak (EUCLEAK, 2024) | Infineon ECDSA timing issue in YubiKey 5 firmware before 5.7; requires physical access and invasive setup; upgrade hardware if in threat model |

## Sources

1. Functional Specification of the OpenPGP application on ISO Smart Card Operating Systems, version 3.4.1, Achim Pietig / GnuPG, https://gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.1.pdf, consulted 2026-12-21.
2. The GNU Privacy Guard manual, sections on gpg-agent, scdaemon and gpg-card, GnuPG project, https://www.gnupg.org/documentation/manuals/gnupg/, consulted 2026-12-21.
3. GnuPG source, `scd/app-openpgp.c` (manufacturer table, KDF handling), https://dev.gnupg.org/source/gnupg/, consulted 2026-12-21.
4. RFC 4880 OpenPGP Message Format and RFC 9580 OpenPGP, IETF, https://www.rfc-editor.org/rfc/rfc9580, consulted 2026-12-21.
5. Yubico, "Using Your YubiKey with OpenPGP" and "ykman openpgp" CLI reference, https://docs.yubico.com/software/yubikey/tools/ykman/OpenPGP_Commands.html, consulted 2026-12-21.
6. Yubico, OpenPGP attestation, https://developers.yubico.com/PGP/Attestation.html, consulted 2026-12-21.
7. drduh, "YubiKey Guide", https://github.com/drduh/YubiKey-Guide, consulted 2026-12-21.
8. Thunderbird, "Thunderbird:OpenPGP:Smartcards", Mozilla wiki, https://wiki.mozilla.org/Thunderbird:OpenPGP:Smartcards, consulted 2026-12-21.
9. Sequoia PGP, openpgp-card-tools, https://codeberg.org/openpgp-card/openpgp-card-tools, consulted 2026-12-21.
10. Yubico Security Advisory YSA-2017-01 (ROCA / Infineon RSA key generation), https://www.yubico.com/support/security-advisories/ysa-2017-01/, consulted 2026-12-21.
11. Yubico Security Advisory YSA-2024-03 (EUCLEAK, Infineon ECDSA), https://www.yubico.com/support/security-advisories/ysa-2024-03/, consulted 2026-12-21.
12. NinjaLab, "EUCLEAK", https://ninjalab.io/eucleak/, consulted 2026-12-21.
