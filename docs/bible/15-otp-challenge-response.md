# One-Time Passwords and Challenge-Response

One-time passwords (OTP) predate public-key security keys and remain
everywhere: VPN concentrators, legacy web applications, banking, Linux PAM.
A YubiKey contains two separate OTP-related applications:

* the **OTP application** ("slots", exposed as a USB keyboard and through
  HID feature reports), which can hold two configurations among Yubico OTP,
  OATH-HOTP (typed), static password and HMAC-SHA1 challenge-response;
* the **OATH application** (CCID, smart-card APDUs), which stores up to
  dozens of TOTP/HOTP credentials and is read by Yubico Authenticator.

This chapter describes each mechanism down to its byte layout and math,
shows how to provision and verify them on Linux, and covers migration from
phone authenticators. PAM integration is in the Linux PAM chapter; LUKS
challenge-response in the disk encryption chapter.

## Overview

| Mechanism | Standard | Shared secret | Moving factor | Phishing-resistant | Interface on YubiKey |
|---|---|---|---|---|---|
| Yubico OTP | Yubico proprietary | AES-128 key (server KSM) | Counters + timestamp | No | Keyboard (OTP app, slot 1 or 2) |
| OATH-HOTP | RFC 4226 | HMAC key | Event counter | No | Keyboard slot, or OATH applet |
| OATH-TOTP | RFC 6238 | HMAC key | Time step (30 s) | No | OATH applet (needs host clock) |
| HMAC-SHA1 challenge-response | RFC 2104 primitive | 20-byte HMAC key | Host-provided challenge | Depends on protocol | OTP app via HID |
| Static password | none | the password | none | No | Keyboard |
| FIDO U2F/FIDO2 (for comparison) | FIDO | per-site key pair | challenge | **Yes** | FIDO HID |

> **Security.** Every OTP in this chapter can be relayed by a real-time
> phishing proxy: the user types the code into the fake site, which replays
> it within its validity window. Prefer FIDO2 wherever the service supports
> it; keep OTP for systems that cannot do better.

## The YubiKey OTP application

### Slots and touch

| Gesture | Slot | Default content (new YubiKey) |
|---|---|---|
| Short touch (≈ 0.3–1.5 s) | Slot 1 ("short press") | Yubico OTP registered with YubiCloud, public ID starting with `cccc` |
| Long touch (≈ 2.5–5 s) | Slot 2 ("long press") | Empty |

Timing ranges are approximate (Yubico documentation, consulted
2026-12-21). Each slot can be protected by a 6-byte **access code**
required to reconfigure it. Configuration is written with HID feature
reports (`ykman otp`, `ykpersonalize`), independent of the CCID and FIDO
interfaces.

```bash
ykman otp info
# Slot 1: programmed
# Slot 2: empty
ykman otp swap                        # exchange slots 1 and 2
ykman otp delete 2
ykman otp settings 2 --no-enter       # do not append Enter after typing
ykman otp settings 1 --pacing 20      # slow typing for picky consoles
```

`ykpersonalize` (package `yubikey-personalization`) is the legacy tool;
Yubico has deprecated it in favor of `ykman` (verify package availability on
your distribution).

### Keyboard emulation and modhex

The OTP application is a USB HID **keyboard**. It sends scan codes, not
characters, so the typed text depends on the active keyboard layout. To
make Yubico OTP layout-independent, Yubico encodes bytes in **modhex**, a
hex alphabet restricted to keys that sit at the same position on most
Latin layouts (QWERTY, AZERTY, QWERTZ, Dvorak excluded):

| Hex | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | a | b | c | d | e | f |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Modhex | c | b | d | e | f | g | h | i | j | k | l | n | r | t | u | v |

```bash
# hex to modhex with tr
echo 0123456789abcdef | tr 0123456789abcdef cbdefghijklnrtuv
# modhex to hex
echo vvccccbdefgh | tr cbdefghijklnrtuv 0123456789abcdef
```

Static passwords and typed HOTP codes are **not** modhex-encoded (digits
on AZERTY require Shift: a typed HOTP on a French layout can come out as
`à&é"'(`). Use `ykman otp settings --no-enter` and check the layout, or
prefer the OATH applet read by software.

## Yubico OTP

### Output format

A Yubico OTP is 32 to 64 modhex characters, typically **44**: a 12-character
public ID followed by a 32-character encrypted token.

```text
cccjgjgkhcbb irdrfdnlnghhfgrtnnlgedjlftrbdeut
|-- public ID --||------- AES-128 block ------|
```

![Yubico OTP structure: public ID and decrypted 16-byte token](diagrams/15-yubico-otp-format.svg)

Decrypted 16-byte token (little-endian multi-byte fields):

| Offset | Size | Field | Behavior |
|---|---|---|---|
| 0 | 6 | Private ID (uid) | Secret identity, checked by the server |
| 6 | 2 | Usage counter (useCtr) | Non-volatile; incremented at first OTP after power-up, and when session counter wraps; 15-bit, max 0x7FFF |
| 8 | 3 | Timestamp | 24-bit, 8 Hz, random start at power-up; wraps after ≈ 24 days |
| 11 | 1 | Session counter (sessionCtr) | Volatile; 0 at power-up, incremented per OTP, wraps at 0xFF |
| 12 | 2 | Random | Pseudo-random |
| 14 | 2 | CRC-16 | ISO 13239 CRC over bytes 0–13; computing the CRC over all 16 bytes yields residual `0xF0B8` |

The token is encrypted with **AES-128 in single-block ECB** using the
per-key secret. Uniqueness and monotonicity come from the counters: for
two OTPs from the same key, `(useCtr, sessionCtr)` strictly increases.
The validation server stores the last pair seen per public ID and rejects
any OTP that is not greater: that is the **replay protection**. The
timestamp lets a server estimate elapsed time within a session (optional
phishing heuristic).

Decrypting an OTP when you know the AES key (for example a key you
programmed yourself):

```python
from Crypto.Cipher import AES   # pycryptodome

MODHEX = "cbdefghijklnrtuv"
def modhex_to_bytes(s):
    return bytes.fromhex("".join("0123456789abcdef"[MODHEX.index(c)] for c in s))

def crc16(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc

otp = "cccjgjgkhcbbirdrfdnlnghhfgrtnnlgedjlftrbdeut"
key = bytes.fromhex("00112233445566778899aabbccddeeff")   # example only
pub, tok = otp[:-32], modhex_to_bytes(otp[-32:])
pt = AES.new(key, AES.MODE_ECB).decrypt(tok)
assert crc16(pt) == 0xF0B8, "bad key or corrupted OTP"
uid = pt[0:6].hex()
use_ctr = int.from_bytes(pt[6:8], "little")
ts = int.from_bytes(pt[8:11], "little")
session = pt[11]
print(pub, uid, use_ctr, session, ts)
```

### Validation: YubiCloud and self-hosted

![Yubico OTP validation round trip](diagrams/15-otp-validation.svg)

**YubiCloud** (`api.yubico.com`, protocol 2.0) validates OTPs for factory
programmed slot-1 credentials. An application needs a client ID and an
API key (HMAC-SHA1 secret) obtained from Yubico (`upgrade.yubico.com/getapikey`,
verify current URL).

```text
GET https://api.yubico.com/wsapi/2.0/verify?id=12345&otp=cccjgjgkhcbb...&nonce=8d8f2b0a6d0b4e2bb33b11c2a1&timestamp=1&h=BASE64HMAC
```

Request parameters: `id` (client ID), `otp`, `nonce` (16–40 random
characters, echoed back), optional `timestamp=1`, `sl` (sync level 0–100
%), `timeout`, and `h`, the HMAC-SHA1 of the alphabetically sorted
`key=value&...` string under the API key, base64-encoded.

Response (text, one `key=value` per line):

```text
h=vjhFxZrNHB5CjI6vhuSeF2n46a8=
t=2026-12-21T10:15:02Z0123
otp=cccjgjgkhcbbirdrfdnlnghhfgrtnnlgedjlftrbdeut
nonce=8d8f2b0a6d0b4e2bb33b11c2a1
sl=100
status=OK
```

| Status | Meaning |
|---|---|
| `OK` | Valid and not seen before |
| `BAD_OTP` | Invalid format or decryption/CRC failure |
| `REPLAYED_OTP` | Already seen (counter not greater) |
| `BAD_SIGNATURE` | Request HMAC wrong |
| `MISSING_PARAMETER` | Malformed request |
| `NO_SUCH_CLIENT` | Unknown client ID |
| `OPERATION_NOT_ALLOWED` | Client not permitted |
| `BACKEND_ERROR` | Server fault |
| `NOT_ENOUGH_ANSWERS` | Sync level not reached |
| `REPLAYED_REQUEST` | Same OTP+nonce already answered |

The client **must** check, in the response: the HMAC `h` (with the API
key), that `otp` and `nonce` match the request, and `status=OK`. Then it
must map the 12-character public ID to the user: the OTP proves possession
of *some* YubiKey; the application decides whose.

**Self-hosting.** Yubico's reference servers are `yubikey-val` (validation,
counters, PHP) and `yubikey-ksm` (Key Storage Module, AES keys, PHP);
both are no longer actively maintained (archived on GitHub, verify current
state). Alternatives: privacyIDEA, LinOTP, or a small custom verifier that
decrypts tokens as above and stores counters. A self-hosted deployment means
reprogramming slots with your own AES keys:

```bash
ykman otp yubiotp 1 --serial-public-id --generate-private-id --generate-key
# prints public ID, private ID and key: import them into your KSM, then
# protect the slot:
ykman otp yubiotp 1 ... --access-code   # (or set when writing)
```

Overwriting slot 1 permanently removes the factory YubiCloud credential;
Yubico closed the upload service for re-registering self-generated
credentials to YubiCloud (verify), so after reprogramming the key only works
with your own server.

### Linux integration

| Consumer | How |
|---|---|
| `pam_yubico` (mode `client`) | Online validation with YubiCloud or a custom URL (`urllist=`), public ID mapping in `~/.yubico/authorized_yubikeys` or `/etc/yubikey_mappings` |
| FreeRADIUS `rlm_yubikey` | Decrypt locally or call validation |
| privacyIDEA | Full token management, Yubico OTP token type |
| OpenVPN / web apps | Via RADIUS or PAM |

Details and exact PAM lines are in the Linux PAM chapter.

## OATH HOTP (RFC 4226)

### Algorithm

Given a secret key `K` (at least 128 bits, 160 recommended) and an 8-byte
big-endian counter `C`:

```text
HS      = HMAC-SHA-1(K, C)                    # 20 bytes
offset  = HS[19] & 0x0F                       # low nibble of last byte
P       = (HS[offset] & 0x7F) << 24
        |  HS[offset+1]       << 16
        |  HS[offset+2]       << 8
        |  HS[offset+3]                       # 31-bit integer (dynamic truncation)
HOTP    = P mod 10^Digits                     # Digits = 6 or 8
```

### Worked example (from RFC 4226 section 5.4)

```text
HS     = 1f 86 98 69 0e 02 ca 16 61 85 50 ef 7f 19 da 8e 94 5b 55 5a
HS[19] = 0x5a  -> offset = 0xa = 10
HS[10..13] = 50 ef 7f 19 -> 0x50ef7f19 & 0x7fffffff = 0x50ef7f19 = 1357872921
6 digits: 1357872921 mod 1 000 000 = 872921
```

RFC 4226 Appendix D test vectors, secret ASCII `12345678901234567890`
(hex `3132333435363738393031323334353637383930`):

| Counter | HMAC-SHA-1 (hex) | HOTP (6 digits) |
|---|---|---|
| 0 | `cc93cf18508d94934c64b65d8ba7667fb7cde4b0` | 755224 |
| 1 | `75a48a19d4cbe100644e8ac1397eea747a2d33ab` | 287082 |
| 2 | `0bacb7fa082fef30782211938bc1c5e70416ff44` | 359152 |
| 3 | `66c28227d03a2d5529262ff016a1e6ef76557ece` | 969429 |
| 4 | `a904c900a64b35909874b33e61c5938a8e15ed1c` | 338314 |
| 5 | `a37e783d7b7233c083d4f62926c7a25f238d0316` | 254676 |
| 6 | `bc9cd28561042c83f219324d3c607256c03272ae` | 287922 |
| 7 | `a4fb960c0bc06e1eabb804e5b397cdc4b45596fa` | 162583 |
| 8 | `1b3c89f65e6c9e883012052823443f048b4332db` | 399871 |
| 9 | `1637409809a679dc698207310c8c7fc07290d9e5` | 520489 |

Check them on Linux with `oathtool` (package `oathtool` / `oath-toolkit`):

```bash
K=3132333435363738393031323334353637383930
for c in 0 1 2 9; do oathtool --hotp -c "$c" "$K"; done
# 755224 287082 359152 520489
oathtool --hotp -c 0 -w 3 "$K"        # window: counters 0..3
```

And in Python, in a dozen lines:

```python
import hmac, hashlib, struct

def hotp(key: bytes, counter: int, digits: int = 6, algo=hashlib.sha1) -> str:
    hs = hmac.new(key, struct.pack(">Q", counter), algo).digest()
    off = hs[-1] & 0x0F
    p = struct.unpack(">I", hs[off:off + 4])[0] & 0x7FFFFFFF
    return str(p % 10 ** digits).zfill(digits)

assert hotp(b"12345678901234567890", 0) == "755224"
```

### Server side: look-ahead and resynchronization

The token increments its counter at each press; the server only when a code
is accepted. Unused presses desynchronize them. Servers accept a
**look-ahead window** (RFC 4226 suggests a parameter `s`, typically 10–50
codes) and then set their counter to the matched value + 1. Out-of-window
tokens need resynchronization with two consecutive codes. Every accepted
code must be marked used: an HOTP code is valid until a later one is used,
which makes intercepted unused codes dangerous.

## OATH TOTP (RFC 6238)

TOTP is HOTP with the counter replaced by a time step:

```text
T = floor((unix_time - T0) / X)     # T0 = 0, X = 30 seconds by default
TOTP = HOTP(K, T)                   # HMAC-SHA-1, -256 or -512
```

RFC 6238 Appendix B test vectors (8 digits; SHA-1 seed is ASCII
`12345678901234567890`; SHA-256 uses the 32-byte seed
`12345678901234567890123456789012`, SHA-512 the 64-byte seed):

| Unix time | UTC | T (hex) | SHA-1 | SHA-256 | SHA-512 |
|---|---|---|---|---|---|
| 59 | 1970-01-01 00:00:59 | `0000000000000001` | 94287082 | 46119246 | 90693936 |
| 1111111109 | 2005-03-18 01:58:29 | `00000000023523EC` | 07081804 | 68084774 | 25091201 |
| 1111111111 | 2005-03-18 01:58:31 | `00000000023523ED` | 14050471 | 67062674 | 99943326 |
| 1234567890 | 2009-02-13 23:31:30 | `000000000273EF07` | 89005924 | 91819424 | 93441116 |
| 2000000000 | 2033-05-18 03:33:20 | `0000000003F940AA` | 69279037 | 90698825 | 38618901 |
| 20000000000 | 2603-10-11 11:33:20 | `0000000027BC86AA` | 65353130 | 77737706 | 47863826 |

```bash
oathtool --totp -d 8 -N '@59' 3132333435363738393031323334353637383930   # 94287082
oathtool --totp=sha256 -d 8 -N '@1111111109' \
  3132333435363738393031323334353637383930313233343536373839303132          # 68084774
oathtool --totp -b JBSWY3DPEHPK3PXP        # base32 secret, current code
```

Worked step for time 59: `T = floor(59 / 30) = 1`, so the code equals
`HOTP(K, 1)` with 8 digits. With 6 digits that is 287082, the same value as
the HOTP counter-1 row above.

Practical rules:

* Server accepts ±1 step (±30 s) for clock drift; NTP on servers is
  mandatory.
* Each accepted `T` must be recorded to prevent replay within the window.
* The secret is usually distributed as base32 in an `otpauth://` URI
  (QR code):

```text
otpauth://totp/Example:alice@example.org?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30
otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&counter=0
```

Most services ignore `algorithm`, `digits` and `period` and assume SHA-1,
6 digits, 30 s; Google Authenticator historically ignored non-default
values.

## The YubiKey OATH application

### Model

The OATH applet is a CCID (smart card) application selected with AID
`A0 00 00 05 27 21 01`. It stores credentials (name, type TOTP/HOTP,
algorithm SHA-1/256/512, digits, period, counter, secret) and computes codes
on request. The YubiKey has **no clock**: the host sends the time step as
the challenge, and the key returns the truncated HMAC. The secret never
leaves the key after import.

| Property | Value (YubiKey 5, consulted 2026-12-21) |
|---|---|
| Credentials | 32 on firmware before 5.7; 64 on 5.7+ (verify) |
| Algorithms | HMAC-SHA1, HMAC-SHA256, HMAC-SHA512 (SHA-512 from firmware 4.3.1, verify) |
| Digits | 6, 7 or 8 |
| Per-credential touch | Yes (`--touch`) |
| Applet password | Optional; derived key `PBKDF2-HMAC-SHA1(password, salt=device ID, 1000 iterations, 16 bytes)`, mutual challenge-response with the host (verify parameters) |

Main APDUs (CLA `00`):

| INS | Command |
|---|---|
| `A4` | SELECT (returns version, name/salt, challenge if password set) |
| `01` | PUT (add credential) |
| `02` | DELETE |
| `03` | SET CODE (set/remove password) |
| `04` | RESET |
| `A1` | LIST |
| `A2` | CALCULATE (one credential) |
| `A3` | VALIDATE (password authentication) |
| `A4` | CALCULATE ALL (P2 = `01` for truncated codes) |
| `A5` | SEND REMAINING |

Note that `A4` is both SELECT (CLA 00 INS A4 P1 04) and CALCULATE ALL
(P1 `00`) per Yubico's OATH protocol document (verify).

### Managing credentials with ykman

```bash
ykman oath info
ykman oath accounts add -o TOTP -a SHA1 -d 6 -P 30 "Example:alice" JBSWY3DPEHPK3PXP
ykman oath accounts uri 'otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example'
ykman oath accounts add --touch "GitLab:alice" BASE32SECRET   # require touch per code
ykman oath accounts list
ykman oath accounts code                 # all TOTP codes (touch-protected ones prompt)
ykman oath accounts code Example         # filter
ykman oath accounts rename "Example:alice" "Example:alice@corp"
ykman oath accounts delete "Example:alice"
ykman oath access change                 # set applet password
ykman oath access remember               # store derived key on host (per device)
ykman oath reset
```

### Yubico Authenticator on Linux

Yubico Authenticator (Flutter-based desktop app, AppImage/tar.gz from
Yubico, also Flathub) reads the OATH applet over PC/SC and the FIDO/PIV
applications. Requirements: `pcscd` running and the reader not held
exclusively by `scdaemon` (`pcsc-shared` / `disable-ccid` in
`scdaemon.conf`, see the OpenPGP chapter). It can scan QR codes on screen to
add accounts.

| Symptom | Fix |
|---|---|
| "No YubiKey detected" but `ykman info` works over USB | Start `pcscd`: `sudo systemctl enable --now pcscd.socket` |
| Works only after unplugging | scdaemon held the card: `gpgconf --kill scdaemon` and configure `pcsc-shared` |
| Flatpak cannot reach pcscd | Allow `--socket=pcsc` (verify the Flatpak permission name) |

### OATH-HOTP in a keyboard slot

An HOTP credential can also live in an OTP slot, typed on touch (useful for
login prompts that accept a code but no software):

```bash
ykman otp hotp 2 BASE32SECRET --digits 6 --counter 0
```

The typed digits depend on the keyboard layout (see modhex section).

## HMAC-SHA1 challenge-response

### Mechanism

An OTP slot programmed in challenge-response mode stores a 20-byte HMAC-SHA1
key. The host sends a challenge (up to 64 bytes) through a HID feature
report; the key returns `HMAC-SHA1(key, challenge)` (20 bytes). Unlike
other OTP modes, nothing is typed and the host sees the full output.

| Variant | Challenge | Notes |
|---|---|---|
| Variable length (`HMAC_LT64`) | 0–63 bytes; a 64-byte buffer is padded, last byte value used to determine length (verify exact rule) | Default for `ykman otp chalresp` |
| Fixed 64-byte | Exactly 64 bytes | Older KeePass plugins |
| Yubico OTP challenge-response | 6-byte challenge, returns 16-byte AES block | Rare |

```bash
ykman otp chalresp --generate --touch 2       # random secret, touch required
ykman otp chalresp 2 0123456789abcdef0123456789abcdef01234567   # explicit secret (hex, 20 bytes)
ykchalresp -2 -x 00112233                      # package yubikey-personalization
ykman otp calculate 2 00112233                 # same with ykman
```

> **Warning.** If you need a backup key that produces the same responses
> (KeePassXC, LUKS, pam_yubico challenge mode with a spare), program the
> **same explicit secret** on both keys at enrolment time. A `--generate`
> secret cannot be read back from the YubiKey.

### KeePassXC

![KeePassXC challenge-response flow](diagrams/15-chalresp-keepassxc.svg)

KeePassXC adds the YubiKey response as a component of the composite master
key. Database Settings → Security → Add additional protection → Challenge-Response,
select "YubiKey [serial] Challenge-Response - Slot 2". The challenge is the
database master seed (32 bytes), which changes each time the database is
saved, so a captured response cannot be replayed against a newer file. An
attacker who steals the database file **and** can query the YubiKey once
(physical access, or malware while it is plugged in without touch) gets the
response for that seed.

Requirements on Linux: KeePassXC talks to the OTP HID interface directly
(no pcscd); the user needs access to `/dev/hidrawN` for the OTP interface
(Yubico's `69-yubikey.rules` / distribution `uaccess` rules) or the
`libyubikey`/`ykpers` backend depending on KeePassXC version (verify).

### Other consumers

| Consumer | Usage |
|---|---|
| `pam_yubico` mode=challenge-response | Offline login; state in `~/.yubico/challenge-SERIAL` created by `ykpamcfg -2` |
| `yubikey-luks` | Historical LUKS1/2 key slot unlocked by HMAC response of a passphrase-derived challenge (see disk encryption chapter) |
| `ykfde`, `mkinitcpio-ykfde` | Arch-specific full-disk unlock (verify maintenance status) |
| KeePass (Windows) plugins `KeeChallenge` | Fixed 64-byte mode |
| Password Safe | HMAC-SHA1 slot 2 |

## Static password

A slot can type a fixed string (up to 38 characters in "static" scan-code
mode on YubiKey 5, verify for your firmware). Useful as the hard-to-type
half of a long password (the user types a memorized prefix, then touches the
key), never as the only factor: a static password is a plain secret
readable by anyone who plugs the key into a text editor.

```bash
ykman otp static --generate --length 38 --keyboard-layout US 2
ykman otp static 2 'C0rrect-Horse-Prefix-Part'   # explicit
```

Avoid characters that differ across layouts; `--keyboard-layout MODHEX`
generates a layout-independent password.

## Replacing Google Authenticator, FreeOTP and similar apps

A YubiKey cannot "import" the codes you see; it needs the **original
secret** (seed) of each account. Codes are outputs; seeds are inputs.

| Source | How to get seeds |
|---|---|
| Original QR code / `otpauth://` URI | Best: scan again with Yubico Authenticator, or decode the QR (`zbarimg qr.png`) and `ykman oath accounts uri` |
| Google Authenticator "Transfer accounts" | Produces `otpauth-migration://offline?data=...` QR codes: base64 protobuf containing secrets. Decode offline with a tool such as `extract_otp_secrets` (verify the tool's provenance and run it on an offline machine) |
| FreeOTP (Red Hat) | Old versions: backup readable only with root; FreeOTP 2.x offers encrypted backups (verify format). FreeOTP+ exports JSON / URIs |
| Aegis, 2FAS, andOTP | Plain or encrypted export of URIs |
| Authy | No export by design; re-enrol each account |
| Services' "re-scan" | Most sites let you disable and re-enable 2FA to get a new seed: the most reliable path |

Recommended migration procedure:

1. For each account, log in, disable/re-enable TOTP or choose "move to
   another device", and scan the new QR **once** into two YubiKeys (primary
   and backup), or store the URI in an offline encrypted vault.
2. Verify a code from the YubiKey is accepted before removing the old app.
3. Prefer, where offered, registering the YubiKey as a FIDO2/WebAuthn
   factor instead: same hardware, phishing-resistant.

> **Security.** Decoded seed files and migration QR screenshots are full
> credentials. Process them on an offline machine, then shred them
> (`shred -u`), and never paste them into online decoders.

## Comparison and recommendations

| Need | Recommended | Avoid |
|---|---|---|
| Website 2FA | FIDO2/WebAuthn; TOTP in OATH applet as fallback | SMS |
| Linux local login | `pam_u2f` (FIDO) | Static password slot |
| Offline login without server | `pam_u2f` or `pam_yubico` challenge-response | Yubico OTP (needs server) |
| Corporate VPN with RADIUS | TOTP/HOTP via privacyIDEA, or EAP-TLS with PIV | Shared static passwords |
| Password manager database | KeePassXC challenge-response with two programmed keys | Single key with generated secret |
| Legacy apps accepting only a typed code | Yubico OTP (own validation server) or HOTP slot | |

## Sources

1. RFC 4226, HOTP: An HMAC-Based One-Time Password Algorithm, IETF, https://www.rfc-editor.org/rfc/rfc4226, consulted 2026-12-21.
2. RFC 6238, TOTP: Time-Based One-Time Password Algorithm, IETF, https://www.rfc-editor.org/rfc/rfc6238, consulted 2026-12-21.
3. RFC 2104, HMAC: Keyed-Hashing for Message Authentication, IETF, https://www.rfc-editor.org/rfc/rfc2104, consulted 2026-12-21.
4. Yubico, "OTPs Explained" and "Yubico OTP", https://developers.yubico.com/OTP/OTPs_Explained.html, consulted 2026-12-21.
5. Yubico, Validation Protocol Version 2.0, https://developers.yubico.com/OTP/Specifications/OTP_validation_protocol.html, consulted 2026-12-21.
6. Yubico, Modhex, https://developers.yubico.com/OTP/Modhex_Converter.html, consulted 2026-12-21.
7. Yubico, YKOATH protocol specification, https://developers.yubico.com/OATH/YKOATH_Protocol.html, consulted 2026-12-21.
8. Yubico, ykman CLI reference (otp, oath), https://docs.yubico.com/software/yubikey/tools/ykman/, consulted 2026-12-21.
9. Yubico, YubiKey 5 Series technical manual (OTP slots, OATH capacity), https://docs.yubico.com/hardware/yubikey/yk-tech-manual/, consulted 2026-12-21.
10. Yubico, yubikey-val and yubikey-ksm repositories, https://github.com/Yubico/yubikey-val and https://github.com/Yubico/yubikey-ksm, consulted 2026-12-21.
11. Key URI Format (otpauth), Google Authenticator wiki, https://github.com/google/google-authenticator/wiki/Key-Uri-Format, consulted 2026-12-21.
12. OATH Toolkit, oathtool manual, https://www.nongnu.org/oath-toolkit/oathtool.1.html, consulted 2026-12-21.
13. KeePassXC user guide, YubiKey challenge-response, https://keepassxc.org/docs/KeePassXC_UserGuide, consulted 2026-12-21.
