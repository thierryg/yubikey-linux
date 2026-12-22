# PKCS#11, p11-kit and OpenSSL 3 providers

PKCS#11 ("Cryptoki") is the lingua franca between applications and
cryptographic devices. A smart card, a USB security key in PIV mode, a
YubiHSM, a network HSM, a TPM and a purely software token all present the
same C API: slots, tokens, sessions, objects and mechanisms. On Linux,
`p11-kit` turns the set of installed PKCS#11 modules into a system-wide
registry, and OpenSSL 3 reaches tokens through **providers**, replacing the
deprecated ENGINE API. This chapter covers the standard in depth, the module
ecosystem, the configuration files, and working examples in shell, C and
Python.

## History and versions

| Version | Year | Publisher | Highlights |
|---|---|---|---|
| v1.0 | 1995 | RSA Laboratories | First Cryptoki |
| v2.01–v2.11 | 1997–2001 | RSA Laboratories | Mechanism growth, threading model |
| v2.20 | 2004 | RSA Laboratories | The long-lived baseline still targeted by many modules |
| v2.30 | 2009 (draft) | RSA Laboratories | Never finalized by RSA; handed to OASIS |
| v2.40 | 2015 (errata 2016) | OASIS PKCS#11 TC | Split into Base, Current Mechanisms, Historical Mechanisms, Profiles; GCM/CCM, SHA-2 family consolidated |
| v3.0 | 2020 | OASIS | `C_GetInterface`/`C_GetInterfaceList`, `C_LoginUser`, `C_SessionCancel`, message-based APIs (`C_MessageEncryptInit`...), EdDSA, ChaCha20-Poly1305, SHA-3, HKDF, profiles objects |
| v3.1 | 2023 | OASIS | Clarifications, additional mechanisms; consolidates errata (verify exact mechanism list against the specification) |
| v3.2 | 2024–2025 (committee drafts; verify status) | OASIS | Post-quantum mechanisms (ML-KEM, ML-DSA, SLH-DSA), encapsulation APIs |

Applications compiled against v2.40 headers work with v3.x modules: the v2
`C_GetFunctionList` entry point remains, and v3 functions are reached through
`C_GetInterface("PKCS 11", {3,0}, ...)`.

## The object model

![PKCS#11 object model](diagrams/11-pkcs11-objects.svg)

| Concept | Description |
|---|---|
| **Module** (library) | A shared object (`opensc-pkcs11.so`, `libykcs11.so`) exporting `C_GetFunctionList` |
| **Slot** | A logical reader. A PC/SC reader, an HSM partition, a SoftHSM token directory |
| **Token** | The device present in a slot; has a label, serial, flags, PINs |
| **Session** | A logical connection from an application to a token; read-only or read/write; carries login state |
| **Object** | Data, certificate, public key, private key, secret key, domain parameters, profile... defined entirely by **attributes** |
| **Mechanism** | An algorithm plus its parameters (`CKM_ECDSA_SHA256`, `CKM_AES_GCM`) |
| **User** | `CKU_SO` (security officer, initializes the token and sets the user PIN), `CKU_USER` (normal user), `CKU_CONTEXT_SPECIFIC` (re-authentication for one operation) |

### Token flags worth knowing

| Flag | Meaning in practice |
|---|---|
| `CKF_TOKEN_INITIALIZED` | Token has been initialized (has an SO PIN) |
| `CKF_LOGIN_REQUIRED` | Private objects require `C_Login` |
| `CKF_USER_PIN_INITIALIZED` | User PIN is set |
| `CKF_PROTECTED_AUTHENTICATION_PATH` | PIN is entered out-of-band (pinpad, biometrics); pass `NULL` PIN to `C_Login` |
| `CKF_USER_PIN_COUNT_LOW` / `CKF_USER_PIN_FINAL_TRY` / `CKF_USER_PIN_LOCKED` | Retry counter state |
| `CKF_RNG` | Token has a random number generator (`C_GenerateRandom`) |
| `CKF_WRITE_PROTECTED` | Read-only token |
| `CKF_SO_PIN_LOCKED` | SO PIN blocked — often means "factory reset only" |

### Session states

A session moves among five states depending on its type and on the login
status of the **application** (login is per application per token, not per
session — logging in on one session logs in all sessions of that process):

| State | R/O session | R/W session |
|---|---|---|
| Public | `CKS_RO_PUBLIC_SESSION` | `CKS_RW_PUBLIC_SESSION` |
| User logged in | `CKS_RO_USER_FUNCTIONS` | `CKS_RW_USER_FUNCTIONS` |
| SO logged in | not allowed | `CKS_RW_SO_FUNCTIONS` |

### Object classes and key attributes

| Class | Value | Typical object |
|---|---|---|
| `CKO_DATA` | `0x0` | Arbitrary blob (OpenSC stores some PIV data objects this way) |
| `CKO_CERTIFICATE` | `0x1` | X.509 certificate (`CKC_X_509`) |
| `CKO_PUBLIC_KEY` | `0x2` | RSA/EC/EdDSA public key |
| `CKO_PRIVATE_KEY` | `0x3` | Private key, normally non-extractable |
| `CKO_SECRET_KEY` | `0x4` | AES/HMAC/generic secret |
| `CKO_HW_FEATURE` | `0x5` | Clock, monotonic counter |
| `CKO_DOMAIN_PARAMETERS` | `0x6` | DSA/DH/EC parameters |
| `CKO_MECHANISM` | `0x7` | Mechanism object |
| `CKO_OTP_KEY` | `0x8` | OTP key (rare) |
| `CKO_PROFILE` | `0x9` | v3.0 profile object |

Security-relevant attributes:

| Attribute | Meaning | What to expect on a hardware token |
|---|---|---|
| `CKA_TOKEN` | Persistent (true) vs session object (false) | true for stored keys |
| `CKA_PRIVATE` | Requires login to see | true for private keys |
| `CKA_ID` | Byte string linking a key pair and its certificate | PIV: slot-derived; you choose it for SoftHSM |
| `CKA_LABEL` | Human-readable name | "PIV AUTH key", "Private key for Digital Signature" |
| `CKA_SENSITIVE` | Value cannot be read in clear | true; once true cannot be reset |
| `CKA_EXTRACTABLE` | Can be wrapped out | false; once false cannot be set true |
| `CKA_ALWAYS_SENSITIVE` / `CKA_NEVER_EXTRACTABLE` | Key has **always** been sensitive / never extractable | true means generated on the token, not imported |
| `CKA_LOCAL` | Generated on the token | true for on-card generation |
| `CKA_ALWAYS_AUTHENTICATE` | Every use needs `C_Login(CKU_CONTEXT_SPECIFIC)` | true for PIV slot 9C (digital signature) |
| `CKA_SIGN`, `CKA_DECRYPT`, `CKA_DERIVE`, `CKA_UNWRAP` | Allowed usages | Mirror the slot's purpose |
| `CKA_WRAP_WITH_TRUSTED`, `CKA_TRUSTED` | Wrapping only with trusted keys | HSM key-export policies |
| `CKA_MODULUS`, `CKA_PUBLIC_EXPONENT` | RSA public values | On public key objects |
| `CKA_EC_PARAMS`, `CKA_EC_POINT` | DER OID of the curve, DER OCTET STRING of the point | On EC public keys (and EC private keys for params) |
| `CKA_VALUE` | Raw value (certificate DER, secret key bytes) | Unreadable for sensitive keys (`CKR_ATTRIBUTE_SENSITIVE`) |
| `CKA_CERTIFICATE_CATEGORY` | Token user / authority / other | — |

> **Security.** `CKA_LOCAL = true` together with `CKA_NEVER_EXTRACTABLE = true`
> is the PKCS#11 way of asserting "this key was born on the token and never
> left it". It is the module's claim, not a proof; for proof use a vendor
> attestation (PIV attestation in chapter 12, YubiHSM attestation, HSM
> key-attestation blobs).

### Mechanisms

| Mechanism | Value | Use |
|---|---|---|
| `CKM_RSA_PKCS_KEY_PAIR_GEN` | `0x0000` | RSA key generation |
| `CKM_RSA_PKCS` | `0x0001` | RSA PKCS#1 v1.5 raw (caller provides DigestInfo) |
| `CKM_RSA_X_509` | `0x0003` | Raw RSA (no padding) |
| `CKM_RSA_PKCS_OAEP` | `0x0009` | RSA-OAEP decryption |
| `CKM_RSA_PKCS_PSS` | `0x000D` | RSA-PSS on a precomputed hash |
| `CKM_SHA256_RSA_PKCS` | `0x0040` | Hash-and-sign PKCS#1 v1.5 |
| `CKM_SHA256_RSA_PKCS_PSS` | `0x0043` | Hash-and-sign PSS |
| `CKM_EC_KEY_PAIR_GEN` | `0x1040` | EC key generation (curve in `CKA_EC_PARAMS`) |
| `CKM_ECDSA` | `0x1041` | ECDSA on a precomputed hash |
| `CKM_ECDSA_SHA256` | `0x1044` | Hash-and-sign ECDSA |
| `CKM_ECDH1_DERIVE` | `0x1050` | ECDH key agreement |
| `CKM_EC_EDWARDS_KEY_PAIR_GEN` | `0x1055` | Ed25519/Ed448 key generation (v3.0) |
| `CKM_EDDSA` | `0x1057` | EdDSA signatures (v3.0) |
| `CKM_AES_KEY_GEN` | `0x1080` | AES key generation |
| `CKM_AES_CBC_PAD` | `0x1085` | AES-CBC with PKCS#7 padding |
| `CKM_AES_GCM` | `0x1087` | AES-GCM AEAD |
| `CKM_SHA256_HMAC` | `0x0251` | HMAC-SHA-256 |
| `CKM_AES_KEY_WRAP` | `0x2109` | RFC 3394 key wrap |

`C_GetMechanismInfo` returns key-size bounds and flags (`CKF_SIGN`,
`CKF_HW`, `CKF_GENERATE_KEY_PAIR`, `CKF_EC_F_P`, `CKF_EC_NAMEDCURVE`...).
Hardware tokens frequently support only the "raw" variant (`CKM_ECDSA`,
`CKM_RSA_PKCS`) and let the module hash on the host; OpenSC and ykcs11 expose
both, hashing in software for the combined mechanisms.

### Return codes you will meet

| Code | Value | Usual meaning |
|---|---|---|
| `CKR_OK` | `0x000` | Success |
| `CKR_GENERAL_ERROR` | `0x005` | Module bug or unexpected card status |
| `CKR_ARGUMENTS_BAD` | `0x007` | Null pointer, bad template |
| `CKR_ATTRIBUTE_SENSITIVE` | `0x011` | Reading `CKA_VALUE` of a sensitive key |
| `CKR_DATA_LEN_RANGE` | `0x021` | Input length wrong for mechanism (e.g. hash size for `CKM_ECDSA`) |
| `CKR_DEVICE_ERROR` | `0x030` | Card returned an unexpected SW; reader error |
| `CKR_DEVICE_REMOVED` | `0x032` | Token unplugged during the session |
| `CKR_FUNCTION_NOT_SUPPORTED` | `0x054` | Module does not implement the call |
| `CKR_KEY_HANDLE_INVALID` | `0x060` | Stale handle |
| `CKR_MECHANISM_INVALID` | `0x070` | Mechanism not supported for this key/token |
| `CKR_OBJECT_HANDLE_INVALID` | `0x082` | Stale object handle |
| `CKR_PIN_INCORRECT` | `0x0A0` | Wrong PIN (one retry consumed) |
| `CKR_PIN_LEN_RANGE` | `0x0A2` | PIN too short/long |
| `CKR_PIN_LOCKED` | `0x0A4` | PIN blocked — unblock with SO PIN / PUK |
| `CKR_SESSION_HANDLE_INVALID` | `0x0B3` | Session closed (often after fork or token removal) |
| `CKR_SESSION_READ_ONLY` | `0x0B5` | Need `CKF_RW_SESSION` |
| `CKR_TEMPLATE_INCOMPLETE` | `0x0D0` | Missing mandatory attribute on create/generate |
| `CKR_TOKEN_NOT_PRESENT` | `0x0E0` | No token in slot |
| `CKR_USER_ALREADY_LOGGED_IN` | `0x100` | Harmless; treat as success |
| `CKR_USER_NOT_LOGGED_IN` | `0x101` | Login required (or `CKA_ALWAYS_AUTHENTICATE` re-login) |
| `CKR_USER_TYPE_INVALID` | `0x103` | Wrong user type |
| `CKR_BUFFER_TOO_SMALL` | `0x150` | Call again with a larger buffer |
| `CKR_CRYPTOKI_NOT_INITIALIZED` | `0x190` | `C_Initialize` not called (e.g. in a forked child) |
| `CKR_CRYPTOKI_ALREADY_INITIALIZED` | `0x191` | Two libraries initialized the same module in one process |

## The C_* call flow

![Typical PKCS#11 signing session](diagrams/11-pkcs11-call-flow.svg)

Functions grouped by purpose:

| Group | Functions |
|---|---|
| General | `C_Initialize`, `C_Finalize`, `C_GetInfo`, `C_GetFunctionList`, (v3) `C_GetInterfaceList`, `C_GetInterface` |
| Slot and token | `C_GetSlotList`, `C_GetSlotInfo`, `C_GetTokenInfo`, `C_WaitForSlotEvent`, `C_GetMechanismList`, `C_GetMechanismInfo`, `C_InitToken`, `C_InitPIN`, `C_SetPIN` |
| Session | `C_OpenSession`, `C_CloseSession`, `C_CloseAllSessions`, `C_GetSessionInfo`, `C_Login`, (v3) `C_LoginUser`, `C_Logout`, (v3) `C_SessionCancel` |
| Object | `C_CreateObject`, `C_CopyObject`, `C_DestroyObject`, `C_GetAttributeValue`, `C_SetAttributeValue`, `C_FindObjectsInit`, `C_FindObjects`, `C_FindObjectsFinal` |
| Crypto | `C_EncryptInit`/`C_Encrypt`/`Update`/`Final`, same for `Decrypt`, `Digest`, `Sign`, `Verify`, `SignRecover`, `VerifyRecover`; (v3) `C_MessageEncryptInit`, `C_EncryptMessage`... |
| Keys | `C_GenerateKey`, `C_GenerateKeyPair`, `C_WrapKey`, `C_UnwrapKey`, `C_DeriveKey` |
| Random | `C_SeedRandom`, `C_GenerateRandom` |

A minimal ECDSA signature in C, compiled against the OASIS headers (or
`p11-kit/pkcs11.h`):

```c
/* gcc -o p11sign p11sign.c -ldl */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include "pkcs11.h"   /* OASIS header with CK_PTR etc. defined */

#define CHECK(rv, what) do { if ((rv) != CKR_OK) { \
    fprintf(stderr, "%s: 0x%lx\n", what, (unsigned long)(rv)); return 1; } } while (0)

int main(int argc, char **argv) {
    const char *module = argc > 1 ? argv[1] : "/usr/lib/x86_64-linux-gnu/libykcs11.so";
    const char *pin = argc > 2 ? argv[2] : "123456";
    void *h = dlopen(module, RTLD_NOW);
    CK_C_GetFunctionList getfl = (CK_C_GetFunctionList)dlsym(h, "C_GetFunctionList");
    CK_FUNCTION_LIST_PTR p;
    CK_SLOT_ID slots[8]; CK_ULONG nslots = 8;
    CK_SESSION_HANDLE s; CK_OBJECT_HANDLE key; CK_ULONG n;
    CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
    CK_BYTE id = 0x01;                          /* ykcs11: PIV slot 9A */
    CK_ATTRIBUTE tmpl[] = { {CKA_CLASS, &cls, sizeof cls}, {CKA_ID, &id, 1} };
    CK_MECHANISM mech = { CKM_ECDSA_SHA256, NULL, 0 };
    CK_BYTE msg[] = "hello", sig[256]; CK_ULONG siglen = sizeof sig;

    getfl(&p);
    CHECK(p->C_Initialize(NULL), "C_Initialize");
    CHECK(p->C_GetSlotList(CK_TRUE, slots, &nslots), "C_GetSlotList");
    CHECK(p->C_OpenSession(slots[0], CKF_SERIAL_SESSION, NULL, NULL, &s), "C_OpenSession");
    CHECK(p->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR)pin, strlen(pin)), "C_Login");
    CHECK(p->C_FindObjectsInit(s, tmpl, 2), "C_FindObjectsInit");
    CHECK(p->C_FindObjects(s, &key, 1, &n), "C_FindObjects");
    p->C_FindObjectsFinal(s);
    if (n == 0) { fprintf(stderr, "key not found\n"); return 1; }
    CHECK(p->C_SignInit(s, &mech, key), "C_SignInit");
    CHECK(p->C_Sign(s, msg, sizeof msg - 1, sig, &siglen), "C_Sign");
    printf("signature: %lu bytes (raw r||s)\n", (unsigned long)siglen);
    p->C_Logout(s); p->C_CloseSession(s); p->C_Finalize(NULL);
    return 0;
}
```

Two details trip up first-time implementers:

* **ECDSA signatures are raw** `r || s` (each half the curve size), not DER.
  Convert before handing them to X.509 or OpenSSL APIs that expect DER.
* **Two-call buffer pattern.** Call `C_Sign`, `C_GetAttributeValue`, etc. with
  a `NULL` output first to learn the length, or with a buffer that may return
  `CKR_BUFFER_TOO_SMALL`.

### Threading and fork safety

`C_Initialize` takes `CK_C_INITIALIZE_ARGS`; passing `CKF_OS_LOCKING_OK` lets
the module use native mutexes. A module initialized in a parent process is
**not** usable in a forked child: the spec requires the child to call
`C_Initialize` again, and handles from the parent are invalid. Daemons that
pre-fork workers (Apache `mod_ssl`, `nginx`, OpenVPN) must initialize after
the fork. Two libraries in one process (for example OpenSSL's provider and
NSS) that both load the same module may collide on
`CKR_CRYPTOKI_ALREADY_INITIALIZED`; `p11-kit-proxy` deduplicates this.

## p11-kit: registering and sharing modules

Without coordination, every application needs its own list of PKCS#11 module
paths (Firefox `modutil`, OpenSSL config, `ssh -I`). `p11-kit` solves this
with a system-wide registry and a proxy module.

![p11-kit registration and the OpenSSL provider path](diagrams/11-p11kit-openssl.svg)

### Module registration files

A module is registered by a `.module` file:

| Location | Scope |
|---|---|
| `/usr/share/p11-kit/modules/` | Package-provided (OpenSC, SoftHSM, gnome-keyring, p11-kit-trust) |
| `/etc/pkcs11/modules/` | Administrator overrides |
| `~/.config/pkcs11/modules/` | Per-user (only if `user-config` allows it in `/etc/pkcs11/pkcs11.conf`) |

```ini
# /etc/pkcs11/modules/ykcs11.module
module: /usr/lib/x86_64-linux-gnu/libykcs11.so
# load only in these programs (basename of argv[0]); or use disable-in
enable-in: ssh, pkcs11-tool, p11tool
priority: 10
critical: no
```

| Key | Meaning |
|---|---|
| `module` | Path or bare file name (resolved in the p11-kit module directory) |
| `critical` | If yes, a load failure aborts initialization of the whole proxy |
| `enable-in` / `disable-in` | Comma list of program names |
| `priority` | Higher first, for lookups by URI across modules |
| `trust-policy` | Module provides trust anchors (p11-kit-trust) |
| `managed` | Whether p11-kit manages initialization (default yes) |
| `remote` | Forward the module from another host/socket (`unix:path=...`) |

```bash
p11-kit list-modules          # modules, tokens, flags
p11tool --list-tokens         # GnuTLS front end, prints RFC 7512 URIs
p11tool --list-all "pkcs11:token=YubiKey%20PIV%20%2312345678"
```

> **Warning.** Do not register `opensc-pkcs11.so` and `libykcs11.so` for the
> same YubiKey in one application unless you mean it: two modules then
> SELECT the PIV applet in turns, PIN state is lost between them, and you see
> the same key twice. Pick one per application with `enable-in`.

### The proxy module

`p11-kit-proxy.so` (often also installed as `/usr/lib/.../pkcs11/p11-kit-proxy.so`)
is a PKCS#11 module that aggregates every registered module as a separate slot
range. Point an application at it to get all tokens with one path:

```bash
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/p11-kit-proxy.so -L
```

### Remoting

`p11-kit server` exports a module (or a token by URI) over a UNIX socket and
`p11-kit-client.so` consumes it. This is how a key on a laptop can be used
from a container or VM without passing the USB device through:

```bash
# host
eval "$(p11-kit server --provider /usr/lib/x86_64-linux-gnu/libykcs11.so 'pkcs11:token=YubiKey%20PIV%20%2312345678')"
echo "$P11_KIT_SERVER_ADDRESS"     # unix:path=/run/user/1000/p11-kit/pkcs11-XXXX
# container / remote side (socket forwarded, e.g. ssh -R)
P11_KIT_SERVER_ADDRESS=unix:path=/run/p11.sock \
  pkcs11-tool --module /usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-client.so -O
```

> **Security.** Whoever can connect to the socket can use the token with the
> PIN that the client supplies. Protect the socket path and remember the PIN
> still travels to the host module.

### PKCS#11 URIs (RFC 7512)

RFC 7512 defines a `pkcs11:` URI that identifies a module, token or object:

```text
pkcs11:token=YubiKey%20PIV%20%2312345678;id=%01;type=private?pin-source=file:/run/secrets/pin
       '----------- path attributes (;) ------------------'  '----- query attributes (&) -----'
```

| Path attribute | Matches |
|---|---|
| `library-manufacturer`, `library-description`, `library-version` | `CK_INFO` |
| `slot-manufacturer`, `slot-description`, `slot-id` | `CK_SLOT_INFO` (later addition, supported by p11-kit/OpenSC — verify for your tool) |
| `manufacturer`, `model`, `serial`, `token` | `CK_TOKEN_INFO` (token = label) |
| `object` | `CKA_LABEL` |
| `id` | `CKA_ID` (percent-encoded bytes) |
| `type` | `cert`, `data`, `private`, `public`, `secret-key` |

| Query attribute | Meaning |
|---|---|
| `pin-value` | PIN inline (avoid: ends up in process lists and shell history) |
| `pin-source` | `file:` URI or path holding the PIN |
| `module-name` | Module file name without path/suffix (`opensc-pkcs11`) |
| `module-path` | Absolute module path |

Values are UTF-8 and percent-encoded: spaces become `%20`, `#` becomes `%23`.
Get canonical URIs from `p11tool --list-all` or
`pkcs11-tool --list-objects` (OpenSC ≥ 0.22 prints `uri:` lines).

## The module ecosystem

| Module | Package | Talks to | Notes |
|---|---|---|---|
| `opensc-pkcs11.so` | `opensc` | PC/SC cards: PIV, OpenPGP, CAC, many national eIDs, IsoApplet, SmartCard-HSM | Read/write via PKCS#15 emulation; `onepin-opensc-pkcs11.so` hides the signature PIN |
| `libykcs11.so` | `ykcs11` / `yubico-piv-tool` | YubiKey PIV applet | Exposes all PIV slots incl. retired, attestation |
| `yubihsm_pkcs11.so` | `yubihsm-shell` | YubiHSM 2 via `yubihsm-connector` or direct USB | PIN = key ID + password |
| `libsofthsm2.so` | `softhsm2` | Files on disk | Development, CI; not a security boundary |
| `libtpm2_pkcs11.so` | `tpm2-pkcs11` | TPM 2.0 | Tokens stored in SQLite store, keys TPM-wrapped |
| `p11-kit-trust.so` | `p11-kit-modules` | System CA store | Read-only trust anchors |
| `libnssckbi.so` | NSS | Built-in Mozilla roots | — |
| `libcackey.so`, `libcoolkeypk11.so` | legacy | CAC/CoolKey | Mostly superseded by OpenSC |
| Vendor HSM modules | vendor | Network/PCIe HSM (Luna `libCryptoki2_64.so`, nShield `libcknfast.so`, Utimaco `libcs_pkcs11_R3.so`) | Require vendor client configuration |

### OpenSC

```bash
pkcs11-tool -L                                # list slots (default module = OpenSC)
pkcs11-tool -T                                # list token slots only
pkcs11-tool -M                                # list mechanisms
pkcs11-tool -O --login                        # list objects incl. private
pkcs11-tool --login --keypairgen --key-type EC:secp256r1 \
            --id 01 --label "PIV AUTH key"    # generate (card permitting)
pkcs11-tool --login --sign --mechanism ECDSA-SHA256 \
            --id 01 --input-file msg.bin --output-file sig.bin --signature-format openssl
pkcs11-tool --read-object --type cert --id 01 --output-file cert.der
pkcs11-tool --login --test                    # self-test sign/verify/decrypt
pkcs11-tool --generate-random 32 | xxd
pkcs15-tool --dump                            # OpenSC PKCS#15 view of the card
```

`--signature-format openssl` converts raw ECDSA to DER. OpenSC configuration
(`/etc/opensc.conf`) controls card drivers (`card_drivers = ...`), PIN cache
(`use_pin_caching`, `pin_cache_ignore_user_consent`), and per-application
behavior blocks (`app onepin-opensc-pkcs11 { ... }`).

### ykcs11

`libykcs11.so` maps PIV slots to `CKA_ID` values (verify against the ykcs11
documentation for your version):

| PIV slot | `CKA_ID` | Label prefix |
|---|---|---|
| 9A | `01` | PIV Authentication |
| 9C | `02` | Digital Signature (`CKA_ALWAYS_AUTHENTICATE`) |
| 9D | `03` | Key Management |
| 9E | `04` | Card Authentication (no PIN) |
| 82–95 | `05`–`18` | Retired Key Management 1–20 |
| F9 | `19` | Attestation |

ykcs11 logs in as `CKU_SO` with the PIV **management key** (hex) to write
objects or generate keys, and as `CKU_USER` with the PIN to use keys. It also
exposes attestation certificates as objects, letting a PKCS#11 client prove a
key was generated on the device.

```bash
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/libykcs11.so -O
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/libykcs11.so --login --login-type so \
  --so-pin 010203040506070801020304050607080102030405060708 \
  --keypairgen --id 2 --key-type EC:prime256v1   # default mgmt key: change it!
```

### yubihsm_pkcs11

The YubiHSM 2 module reads `yubihsm_pkcs11.conf` (path from
`YUBIHSM_PKCS11_CONF`, default current directory):

```ini
connector = http://127.0.0.1:12345
# or direct USB without the connector daemon:
# connector = yhusb://
debug
```

The "PIN" is the authentication key ID in four hex digits followed by its
password: `0001password` for the factory default key ID 1 (delete it in
production). Each YubiHSM session is an authenticated, encrypted SCP03-like
channel; the module opens one per PKCS#11 session.

### SoftHSM2

```bash
export SOFTHSM2_CONF="$HOME/.config/softhsm2/softhsm2.conf"
mkdir -p ~/.local/share/softhsm/tokens
cat > "$SOFTHSM2_CONF" <<'EOF'
directories.tokendir = /home/alice/.local/share/softhsm/tokens
objectstore.backend = file
log.level = INFO
slots.removable = false
EOF
softhsm2-util --init-token --free --label dev --pin 1234 --so-pin 12345678
softhsm2-util --show-slots
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin 1234 \
  --keypairgen --key-type EC:prime256v1 --id 01 --label devkey
softhsm2-util --import key.pem --token dev --label imported --id 02 --pin 1234
```

> **Note.** SoftHSM2 keys are encrypted at rest with a key derived from the
> user PIN, but a local attacker who captures the PIN gets everything. Use it
> to develop against the PKCS#11 API and to run CI tests, then swap the module
> path for the real device.

## OpenSSL 3: providers

OpenSSL 3.0 (2021) replaced ENGINEs with **providers**: dynamically loaded
modules that register algorithm implementations, key-management, encoders,
decoders and **store loaders** with the library context (`OSSL_LIB_CTX`).
ENGINE support still compiles but is deprecated and absent from some
distribution builds; new work should target providers.

| Built-in provider | Contents |
|---|---|
| `default` | All standard algorithms |
| `base` | Encoders/decoders and store only (paired with `fips`) |
| `fips` | FIPS 140-validated subset (when built and installed) |
| `legacy` | MD4, RC4, Blowfish, DES, etc. |
| `null` | Nothing (for testing) |

Fetching works by **property queries**: when an application asks for
`EVP_PKEY_sign` on a key held by the `pkcs11` provider, OpenSSL dispatches to
that provider's signature implementation because the key's `keymgmt` belongs
to it. Key references come from the **store API**: `OSSL_STORE_open` with a
URI; each provider registers the URI schemes it understands
(`pkcs11:`, `handle:` for TPM persistent handles, `file:`).

### pkcs11-provider (latchset)

The `pkcs11-provider` project (packaged as `pkcs11-provider` on Fedora/RHEL 9+,
Debian 13 / Ubuntu 24.04+ — verify package names) loads a PKCS#11 module and
exposes its keys to any OpenSSL 3 application. Configuration in an OpenSSL
config file:

```ini
# /etc/ssl/openssl-pkcs11.cnf  (use with OPENSSL_CONF=... or .include it)
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11  = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so
pkcs11-module-path = /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
# optional: PIN from a file instead of an interactive prompt
# pkcs11-module-token-pin = file:/run/user/1000/pin.txt
# load the PKCS#11 module at provider start-up instead of on first use
pkcs11-module-load-behavior = early
activate = 1
```

| Directive | Effect |
|---|---|
| `pkcs11-module-path` | PKCS#11 module to load (can be `p11-kit-proxy.so`); env `PKCS11_PROVIDER_MODULE` overrides |
| `pkcs11-module-token-pin` | PIN (prefer `file:` reference) |
| `pkcs11-module-load-behavior` | `early` or lazy (default) |
| `pkcs11-module-allow-export` | Whether public material may be exported to other providers |
| `pkcs11-module-quirks` | Work around module bugs (`no-deinit`, `no-operation-state`) |
| `pkcs11-module-cache-pins` | Cache the PIN in memory (`cache` / none) |

Usage with standard OpenSSL commands:

```bash
export OPENSSL_CONF=/etc/ssl/openssl-pkcs11.cnf
URI='pkcs11:token=dev;object=devkey'

openssl pkey -in "$URI;type=public" -pubout -out devkey.pub.pem
openssl req -new -key "$URI;type=private" -subj "/CN=dev.example.org" -out dev.csr
openssl x509 -req -in dev.csr -key "$URI;type=private" -days 30 -out dev.crt   # self-signed
printf 'hello' > msg.txt
openssl dgst -sha256 -sign "$URI;type=private" -out msg.sig msg.txt
openssl dgst -sha256 -verify devkey.pub.pem -signature msg.sig msg.txt
openssl storeutl -keys -text "pkcs11:token=dev"
# TLS server or client keys on the token
openssl s_server -accept 8443 -cert dev.crt -key "$URI;type=private"
```

Instead of `OPENSSL_CONF`, any OpenSSL 3 command accepts
`-provider pkcs11 -provider default` when the provider's module path is known
through `PKCS11_PROVIDER_MODULE`.

> **Warning.** Load `default` alongside `pkcs11`. With only `pkcs11` active,
> hashing, X.509 parsing helpers and public-key operations the token does not
> implement fail with "unsupported" errors.

### libp11 and the legacy engine

`libp11` provides `libp11` (a PKCS#11 wrapper library) and the
`pkcs11` ENGINE (`engine_pkcs11`, installed as `.../engines-3/pkcs11.so`).
Older guides and tools (OpenVPN 2.4, `curl` builds, `nginx` on older
distributions) still use it:

```bash
openssl req -engine pkcs11 -keyform engine \
  -key "pkcs11:token=dev;object=devkey;type=private" \
  -new -subj "/CN=legacy" -out legacy.csr
```

```ini
[openssl_init]
engines = engine_section
[engine_section]
pkcs11 = pkcs11_section
[pkcs11_section]
engine_id = pkcs11
dynamic_path = /usr/lib/x86_64-linux-gnu/engines-3/pkcs11.so
MODULE_PATH = /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
init = 0
```

Recent libp11 releases (0.4.13 and later — verify) also ship an OpenSSL 3
provider (`pkcs11prov`). For new deployments choose one provider and stick to
it; mixing the engine and a provider in one process leads to double
`C_Initialize`.

### tpm2-openssl

`tpm2-openssl` is a provider for TPM 2.0 (chapter 22): it loads keys by
persistent handle (`handle:0x81000001`) or from TSS2 PEM files
(`-----BEGIN TSS2 PRIVATE KEY-----`) and generates keys inside the TPM.

```bash
openssl genpkey -provider tpm2 -provider default -algorithm EC \
  -pkeyopt group:P-256 -out tpmkey.pem          # TSS2 PEM, wrapped by the TPM
openssl req -provider tpm2 -provider default -new -key tpmkey.pem \
  -subj "/CN=host.example.org" -out host.csr
```

Alternatively, `tpm2-pkcs11` exposes the TPM as a PKCS#11 token and
`pkcs11-provider` then reaches it like any other token.

### Application support matrix

| Application | How it reaches a token | Notes |
|---|---|---|
| OpenSSL CLI and libraries (3.x) | Provider + `pkcs11:` URI | Any app using `OSSL_STORE`/`EVP` |
| GnuTLS (`certtool`, `p11tool`, `gnutls-cli`) | p11-kit natively | URIs everywhere |
| NSS (Firefox, Thunderbird, Chromium) | NSS module DB (`modutil`), or p11-kit-proxy via `p11-kit-proxy` integration | Firefox: Settings → Security Devices |
| OpenSSH | `PKCS11Provider` / `ssh -I` / `ssh-add -s` | Chapter 17 |
| OpenVPN | `--pkcs11-providers`, or `--cryptoapicert` on Windows | Chapter 20 |
| curl | `--cert 'pkcs11:...'` with OpenSSL provider/engine or GnuTLS | Build-dependent |
| strongSwan | `pkcs11` plugin in `strongswan.conf` | Chapter 20 |
| Java | SunPKCS11 provider with a config file | `name`, `library`, `slotListIndex` |
| HashiCorp Vault | PKCS#11 seal (Enterprise) | Chapter 21 |

## Python: python-pkcs11

```python
#!/usr/bin/env python3
"""Generate an EC key on a token, sign, and verify with the 'cryptography' package."""
import pkcs11
from pkcs11 import KeyType, Mechanism, ObjectClass, Attribute
from pkcs11.util.ec import encode_named_curve_parameters, encode_ec_public_key
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes

LIB = "/usr/lib/softhsm/libsofthsm2.so"
lib = pkcs11.lib(LIB)
token = lib.get_token(token_label="dev")

with token.open(user_pin="1234", rw=True) as session:
    params = session.create_domain_parameters(
        KeyType.EC,
        {Attribute.EC_PARAMS: encode_named_curve_parameters("secp256r1")},
        local=True,
    )
    pub, priv = params.generate_keypair(
        store=True, label="pydemo", id=b"\x42",
        private_template={Attribute.SENSITIVE: True, Attribute.EXTRACTABLE: False},
    )
    data = b"message to sign"
    sig = priv.sign(data, mechanism=Mechanism.ECDSA_SHA256)   # raw r||s, 64 bytes

    der_pub = encode_ec_public_key(pub)
    pk = load_der_public_key(der_pub)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    pk.verify(utils.encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
    print("verified; never-extractable =", priv[Attribute.NEVER_EXTRACTABLE])

    for obj in session.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY}):
        print(obj.label, obj.id.hex())
```

`PyKCS11` is a lower-level alternative that mirrors the C API one-to-one and is
handy for exploring module quirks.

## Debugging PKCS#11

| Tool | Use |
|---|---|
| `pkcs11-spy.so` (OpenSC) | Interposer module that logs every call, argument and return value. Set `PKCS11SPY=/real/module.so` and `PKCS11SPY_OUTPUT=/tmp/spy.log`, then point the application at `pkcs11-spy.so` |
| `p11-kit list-modules` | Which modules and tokens the proxy sees |
| `pkcs11-tool --test` | Quick functional test |
| `OPENSC_DEBUG=9` / `opensc.conf` debug | APDU-level trace for OpenSC (contains PINs) |
| `YKCS11_DBG=1` (ykcs11 — verify variable name) | ykcs11 debug output |
| `PKCS11_PROVIDER_DEBUG=file:/tmp/p11prov.log,level:2` | pkcs11-provider trace |
| `pcscd --foreground --apdu` | Card-level trace (chapter 10) |

```bash
PKCS11SPY=/usr/lib/x86_64-linux-gnu/libykcs11.so PKCS11SPY_OUTPUT=/tmp/spy.log \
  ssh -I /usr/lib/x86_64-linux-gnu/pkcs11-spy.so user@host
less /tmp/spy.log
```

Troubleshooting:

| Symptom | Likely cause | Fix |
|---|---|---|
| `CKR_TOKEN_NOT_PRESENT` but `pcsc_scan` sees the card | Module card driver mismatch (OpenSC chose wrong driver) | Force driver in `opensc.conf`; use ykcs11 |
| `CKR_USER_NOT_LOGGED_IN` on second signature | `CKA_ALWAYS_AUTHENTICATE` (PIV 9C) | Supply context-specific login each time |
| `CKR_DATA_LEN_RANGE` with `CKM_ECDSA` | Passing the message instead of its hash | Hash first or use `CKM_ECDSA_SHA256` |
| `CKR_MECHANISM_INVALID` for PSS | Token lacks PSS for this key size | Use PKCS#1 v1.5 or a different token |
| Key listed twice | Two modules for the same device | Restrict with p11-kit `enable-in` |
| OpenSSL "could not load provider" | Wrong `module` path or ABI mismatch | `openssl list -providers -verbose`; check package for your OpenSSL version |
| Works in shell, fails in service | `pcscd` polkit, `HOME`/`SOFTHSM2_CONF` not set | Polkit rule (chapter 10); explicit config env |
| Hang on `C_Sign` | Touch policy waiting for touch | Touch the key; set touch policy consciously |

## Security considerations

* **The PIN crosses the host.** PKCS#11 has no trusted path except
  `CKF_PROTECTED_AUTHENTICATION_PATH`. Keep PINs out of URIs, command lines
  and environment variables visible in `/proc/PID/environ`.
* **Session login is process-wide.** Any thread in the process can use a
  logged-in key. Long-running daemons keep keys "unlocked"; use touch policies
  or `CKA_ALWAYS_AUTHENTICATE` for high-value keys.
* **Module = code in your address space.** A PKCS#11 module runs with the
  privileges of the calling process; load only trusted modules (this is why
  `ssh-agent` restricts `-P` allowed provider paths).
* **Software tokens are not HSMs.** SoftHSM, NSS soft token, and
  `tpm2-pkcs11` with weak auth have very different threat models from a
  certified device (chapters 2 and 8).
* **Attributes are policy.** Generate with `CKA_SENSITIVE=true`,
  `CKA_EXTRACTABLE=false`; check `CKA_NEVER_EXTRACTABLE` after import to catch
  keys that were imported rather than generated.

## Sources

1. PKCS #11 Cryptographic Token Interface Base Specification Version 3.0, OASIS, https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/pkcs11-base-v3.0.html (consulted 2026-12-21)
2. PKCS #11 Specification Version 3.1, OASIS, https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/pkcs11-spec-v3.1.html (consulted 2026-12-21)
3. PKCS #11 Cryptographic Token Interface Base Specification Version 2.40, OASIS, https://docs.oasis-open.org/pkcs11/pkcs11-base/v2.40/pkcs11-base-v2.40.html (consulted 2026-12-21)
4. OASIS PKCS 11 Technical Committee (work products incl. v3.2 drafts), https://www.oasis-open.org/committees/pkcs11/ (consulted 2026-12-21)
5. RFC 7512 The PKCS #11 URI Scheme, IETF, https://www.rfc-editor.org/rfc/rfc7512 (consulted 2026-12-21)
6. p11-kit manual (configuration, sharing, remoting), freedesktop.org, https://p11-glue.github.io/p11-glue/p11-kit/manual/ (consulted 2026-12-21)
7. OpenSC wiki and pkcs11-tool man page, OpenSC project, https://github.com/OpenSC/OpenSC/wiki (consulted 2026-12-21)
8. YKCS11 documentation, Yubico, https://developers.yubico.com/yubico-piv-tool/YKCS11/ (consulted 2026-12-21)
9. YubiHSM 2 PKCS#11 module, Yubico, https://developers.yubico.com/YubiHSM2/Component_Reference/PKCS_11/ (consulted 2026-12-21)
10. SoftHSM v2, OpenDNSSEC, https://www.opendnssec.org/softhsm/ (consulted 2026-12-21)
11. OpenSSL 3 provider(7) and migration guide, OpenSSL Project, https://docs.openssl.org/3.0/man7/provider/ and https://docs.openssl.org/3.0/man7/migration_guide/ (consulted 2026-12-21)
12. pkcs11-provider, latchset, https://github.com/latchset/pkcs11-provider (consulted 2026-12-21)
13. libp11, OpenSC project, https://github.com/OpenSC/libp11 (consulted 2026-12-21)
14. tpm2-openssl, tpm2-software, https://github.com/tpm2-software/tpm2-openssl (consulted 2026-12-21)
15. python-pkcs11 documentation, https://python-pkcs11.readthedocs.io/ (consulted 2026-12-21)
