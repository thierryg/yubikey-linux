# Post-Quantum Cryptography

Every public-key algorithm deployed in today's security keys, smart cards,
TPMs and most HSMs — RSA, finite-field Diffie–Hellman, ECDSA, EdDSA, ECDH —
would be broken by a sufficiently large fault-tolerant quantum computer.
This chapter explains the threat, the new NIST standards, the national
positions that drive migration in Europe and the United States, and the
practical status of post-quantum cryptography (PQC) in hardware and on Linux
as of 2026-12-21.

## The quantum threat

### Shor's algorithm

Peter Shor (1994) showed that a quantum computer solves integer
factorization and discrete logarithms (in any group, including elliptic-curve
groups) in polynomial time by finding the period of `f(x) = a^x mod N` with the
Quantum Fourier Transform. Resource estimates have fallen steadily:

| Estimate | Target | Physical qubits (order of magnitude) | Run time |
|---|---|---|---|
| Gidney and Ekerå, 2019 | RSA-2048 | 20 million (noisy, surface code, 0.1 % error) | about 8 hours |
| Gidney, 2025 | RSA-2048 | under 1 million | under one week |
| Various (Roetteler et al. 2017; Litinski 2023) | ECC P-256 | fewer logical qubits than RSA-2048 (about 2,300 logical for P-256) | hours to days |

No machine close to these numbers exists as of the consultation date; public
devices have hundreds to low thousands of noisy physical qubits. The danger
is temporal:

* **Harvest now, decrypt later (HNDL)**: encrypted traffic and key
  exchanges recorded today can be decrypted once a cryptographically relevant
  quantum computer (CRQC) exists. Confidentiality with long secrecy
  requirements is already at risk.
* **Mosca's inequality**: if `x` = years data must stay secret, `y` = years
  needed to migrate, `z` = years until a CRQC, then you have a problem if
  `x + y > z`.
* **Signatures** are at risk only from the day a CRQC exists, but
  long-lived trust anchors (root CA keys valid 20–25 years, firmware signing
  keys burned into ROM, secure boot keys) must be replaced long before.

### Grover's algorithm

Grover (1996) gives a quadratic speed-up for unstructured search: brute-forcing
a k-bit key costs about 2^(k/2) quantum operations. However, Grover's
iterations are inherently sequential, parallelization only gives a square-root
benefit, and error-correction overhead is enormous. NIST considers AES-128
acceptable in its PQC security categories; CNSA 2.0 nevertheless requires
AES-256 and SHA-384/512.

### NIST security categories

| Category | Reference difficulty | Example |
|---|---|---|
| 1 | Key search on AES-128 | ML-KEM-512, SLH-DSA-128s/f |
| 2 | Collision search on SHA-256 | ML-DSA-44 |
| 3 | Key search on AES-192 | ML-KEM-768, ML-DSA-65 |
| 4 | Collision search on SHA-384 | — |
| 5 | Key search on AES-256 | ML-KEM-1024, ML-DSA-87, SLH-DSA-256s/f |

## The NIST standards

NIST started its PQC process in 2016 (82 submissions, 69 accepted in round 1),
announced the first selections in July 2022 and published three FIPS on
**13 August 2024**.

### FIPS 203 — ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)

Derived from CRYSTALS-Kyber. Security rests on the **Module Learning With
Errors (MLWE)** problem over the ring `R_q = Z_q[X]/(X^256 + 1)` with
`q = 3329`. A KEM is not a public-key encryption scheme nor a Diffie–Hellman
replacement in the strict sense: it offers three algorithms,
`KeyGen() -> (ek, dk)`, `Encaps(ek) -> (K, c)` and `Decaps(dk, c) -> K`.
ML-KEM uses the Fujisaki–Okamoto transform with **implicit rejection**: an
invalid ciphertext yields a pseudo-random key derived from a secret `z`
rather than an error, defeating chosen-ciphertext oracles.

| Parameter set | k | Category | Encapsulation key | Decapsulation key | Ciphertext | Shared secret |
|---|---|---|---|---|---|---|
| ML-KEM-512 | 2 | 1 | 800 B | 1632 B | 768 B | 32 B |
| ML-KEM-768 | 3 | 3 | 1184 B | 2400 B | 1088 B | 32 B |
| ML-KEM-1024 | 4 | 5 | 1568 B | 3168 B | 1568 B | 32 B |

Implementation notes for hardware:

* Core operations: Number-Theoretic Transform (NTT) on 256-coefficient
  polynomials, sampling from centered binomial distributions, SHA3/SHAKE.
  Hardware needs a Keccak accelerator and modular arithmetic for 12-bit q.
* The decapsulation key can be stored as the 64-byte **seed** `(d, z)`
  instead of the expanded 2400-byte form, which matters for small secure
  elements; FIPS 203 allows seed storage, and PKCS#11 / IETF formats discuss
  seed-only private keys (verify the final format decisions).
* Side channels: decapsulation re-encrypts and compares; the comparison and
  the FO transform must be constant-time (KyberSlash, 2024, found
  timing leaks from secret-dependent divisions in several implementations).

### FIPS 204 — ML-DSA (Module-Lattice-Based Digital Signature Algorithm)

Derived from CRYSTALS-Dilithium; Fiat–Shamir with aborts over
`Z_q[X]/(X^256 + 1)`, `q = 8380417`. Signing is **hedged** by default (fresh
randomness mixed with the key-derived seed), a deterministic variant exists.
FIPS 204 also defines **HashML-DSA** (pre-hash variant) and a *context
string* of up to 255 bytes for domain separation.

| Parameter set | (k, l) | Category | Public key | Private key | Signature |
|---|---|---|---|---|---|
| ML-DSA-44 | (4, 4) | 2 | 1312 B | 2560 B | 2420 B |
| ML-DSA-65 | (6, 5) | 3 | 1952 B | 4032 B | 3309 B |
| ML-DSA-87 | (8, 7) | 5 | 2592 B | 4896 B | 4627 B |

The *rejection loop* makes signing time variable (average about 4–5
iterations for ML-DSA-65); implementations must not leak through the number
of iterations which values were rejected.

### FIPS 205 — SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)

Derived from SPHINCS+. Security relies only on hash functions (SHA-2 or
SHAKE): a hypertree of XMSS-like trees with WOTS+ one-time signatures, and
FORS few-time signatures at the bottom, with pseudo-random leaf selection so
no state is needed. Conservative but large and slow:

| Parameter set | Category | Public key | Signature | Relative speed |
|---|---|---|---|---|
| SLH-DSA-SHA2-128s / SHAKE-128s | 1 | 32 B | 7,856 B | Small signature, slow signing |
| SLH-DSA-SHA2-128f / SHAKE-128f | 1 | 32 B | 17,088 B | Fast signing, large signature |
| SLH-DSA-*-192s | 3 | 48 B | 16,224 B | Slow |
| SLH-DSA-*-192f | 3 | 48 B | 35,664 B | Fast |
| SLH-DSA-*-256s | 5 | 64 B | 29,792 B | Slow |
| SLH-DSA-*-256f | 5 | 64 B | 49,856 B | Fast |

SLH-DSA is a good choice for **long-lived roots of trust** (root CA, firmware
signing) where signatures are rare and conservatism is valued.

### FN-DSA (FIPS 206, Falcon)

Falcon was selected in 2022 for its compact signatures (Falcon-512:
public key 897 B, signature about 666 B; Falcon-1024: 1,793 B and about
1,280 B). It relies on NTRU lattices and fast Fourier sampling with
**floating-point arithmetic**, which is difficult to implement in constant
time and to protect against side channels on embedded hardware. FIPS 206
"FN-DSA" was announced; verify whether the draft or final standard has been
published by the date of reading.

### HQC and the additional signature on-ramp

* **HQC** (Hamming Quasi-Cyclic, code-based KEM) was selected on 11 March
  2025 as a second KEM, diversifying away from lattices. A draft standard is
  expected around 2026 and a final standard around 2027 (verify).
* Round-4 KEMs **BIKE** and **Classic McEliece** were not selected by NIST;
  Classic McEliece remains recommended by BSI and is being standardized by
  ISO (verify).
* NIST's **additional digital signature** process (2023) advanced 14
  candidates to round 2 in October 2024: CROSS, FAEST, HAWK, LESS, MAYO,
  Mirath, MQOM, PERK, QR-UOV, RYDE, SDitH, SNOVA, SQIsign, UOV (verify current
  round).

### Algorithm size comparison

| Algorithm | Public key | Signature / ciphertext | Classical equivalent |
|---|---|---|---|
| ECDSA P-256 | 64 B | 64 B | — |
| Ed25519 | 32 B | 64 B | — |
| RSA-3072 | 384 B | 384 B | — |
| ML-DSA-65 | 1,952 B | 3,309 B | ~ category 3 |
| FN-DSA-512 | 897 B | ~666 B | category 1 |
| SLH-DSA-128s | 32 B | 7,856 B | category 1 |
| LMS (H10, W4, SHA-256/192 vs /256) | 56 B (SHA-256) | ~2.5 KB | — |
| X25519 | 32 B | 32 B | — |
| ML-KEM-768 | 1,184 B | 1,088 B | category 3 |

The size increase matters for constrained transports: a CTAPHID message is
limited to 7,609 bytes and NFC APDUs to 255 bytes short / 65,535 bytes
extended, so an ML-DSA-65 signature plus authenticator data fits in CTAPHID
but requires extended APDUs or chaining on NFC.

## Stateful hash-based signatures: LMS and XMSS

**LMS** (Leighton–Micali, RFC 8554, 2019) and **XMSS** (RFC 8391, 2018) build
a Merkle tree over 2^h one-time-signature (OTS) key pairs. Each signature
uses one leaf; **reusing a leaf breaks security** (an attacker can forge).
Multi-level variants (HSS for LMS, XMSS^MT) allow very large numbers of
signatures.

NIST **SP 800-208** (October 2020) approves LMS/HSS and XMSS/XMSS^MT with
SHA-256, SHA-256/192, SHAKE256 and SHAKE256/192, and imposes a crucial
restriction: key generation and signing **shall** be performed in hardware
cryptographic modules that do not allow export of the private key, validated
at FIPS 140 Level 3 or higher (verify the exact clause wording in Section 8.1).
The rationale: state management (never sign twice with the same leaf, even
after a crash, backup restore or cloning) can only be guaranteed inside a
module with atomic, non-volatile counters and no copy of the key.

LMS signature size for one tree level (n = 32 bytes, Winternitz w):

```text
p (number of OTS chains) = 34 (w=8), 67 (w=4), 133 (w=2), 265 (w=1)
OTS signature  = 4 + n + p*n
LMS signature  = 4 + OTS signature + 4 + h*n
Example h=10, w=4: 4 + (4 + 32 + 67*32) + 4 + 10*32 = 2,512 bytes
```

Why stateful HBS suit HSMs:

1. Security reduces to the hash function only (no new hardness assumption).
2. Signing volume for firmware or root CAs is small and predictable.
3. The HSM provides the monotonic state, atomic update and non-exportability.
4. CNSA 2.0 requires LMS or XMSS for software and firmware signing, with
   LMS preferred by NSA guidance (verify).

Operational pitfalls: HSM backup and HA replication can **duplicate state**;
vendors either forbid backup of LMS keys, or reserve disjoint leaf ranges per
module (verify each vendor's approach). Plan the total number of signatures
(2^h) at key generation.

## Hybrid modes

During the transition, most authorities recommend combining a classical and
a post-quantum algorithm so that security holds if either remains unbroken.

### Hybrid key establishment

TLS 1.3 hybrid groups (IETF `draft-ietf-tls-ecdhe-mlkem`) concatenate key
shares and shared secrets:

| Group | Code point | Components |
|---|---|---|
| X25519MLKEM768 | 0x11EC | ML-KEM-768 then X25519 (order chosen for FIPS compliance) |
| SecP256r1MLKEM768 | 0x11EB | P-256 ECDH + ML-KEM-768 |
| SecP384r1MLKEM1024 | 0x11ED | P-384 ECDH + ML-KEM-1024 |

OpenSSH added `sntrup761x25519-sha512` (default since 9.0, 2022) and
`mlkem768x25519-sha256` (9.9, 2024; default since 10.0, April 2025).

![Hybrid X25519MLKEM768 key exchange in TLS 1.3](diagrams/06-hybrid-tls.svg)

### Hybrid and composite signatures

* **Composite signatures** (IETF LAMPS `draft-ietf-lamps-pq-composite-sigs`):
  one X.509 key and signature containing, for example, ML-DSA-65 +
  ECDSA-P256; both must verify.
* **Dual certificates / parallel PKIs**: separate classical and PQC chains.
* **Chameleon / related certificates** (RFC 9763 for related certificates,
  verify number) let clients choose.

### X.509 and CMS

IETF LAMPS has specified ML-DSA, SLH-DSA and ML-KEM in X.509 and CMS (several
documents published as RFCs in 2025; verify the RFC numbers for your
toolchain). OpenSSL 3.5+ can create ML-DSA certificates directly:

```bash
openssl req -x509 -newkey ML-DSA-65 -keyout root.key -out root.crt \
        -days 3650 -subj "/CN=PQC Test Root" -nodes
openssl x509 -in root.crt -noout -text | grep -A1 "Signature Algorithm"
```

## Migration timelines and national positions

### United States: CNSA 2.0 and NIST IR 8547

NSA's **Commercial National Security Algorithm Suite 2.0** (September 2022,
FAQ updated since) applies to National Security Systems:

| Use | Algorithm |
|---|---|
| Symmetric encryption | AES-256 |
| Hashing | SHA-384, SHA-512 |
| Key establishment | ML-KEM-1024 |
| General signatures | ML-DSA-87 |
| Software/firmware signing | LMS or XMSS (SP 800-208) |

| Category | Support and prefer CNSA 2.0 by | Exclusively CNSA 2.0 by |
|---|---|---|
| Software / firmware signing | 2025 | 2030 |
| Web browsers, servers, cloud services | 2025 | 2033 |
| Traditional networking equipment (VPN, routers) | 2026 | 2030 |
| Operating systems | 2027 | 2033 |
| Niche equipment | 2030 | 2033 |
| Custom applications and legacy equipment | Update or replace | 2033 |

Overall goal: National Security Systems quantum-resistant by 2035
(NSM-10, May 2022).

**NIST IR 8547** (initial public draft, November 2024) proposes: 112-bit
classical algorithms (RSA-2048, P-224, …) **deprecated after 2030**, and all
quantum-vulnerable public-key algorithms (including RSA-3072, P-256, P-384)
**disallowed after 2035** for federal use (verify the final version).

### France: ANSSI

ANSSI's position papers (2022, follow-up December 2023, and later FAQs) set
out three phases:

1. **Phase 1** (now): hybridization recommended as defense in depth for
   products needing long-term protection; PQC adds security but classical
   security must not be lowered.
2. **Phase 2** (after roughly 2025): hybridization **mandatory** to claim
   post-quantum security; ANSSI qualification/certification will check PQC.
3. **Phase 3** (around 2030 or later): standalone PQC may be acceptable.

ANSSI recommends security category 3 or 5 parameter sets (ML-KEM-768/1024,
ML-DSA-65/87), accepts FrodoKEM and Classic McEliece as conservative options,
and allows hash-based signatures (SLH-DSA, LMS, XMSS) without hybridization
(verify current FAQ). ANSSI has stated that it will not certify PQC products
without hybridization during phase 2 except for hash-based signatures.

### Germany: BSI

BSI TR-02102-1 recommends hybrid key establishment combining a classical
algorithm with ML-KEM-768/1024, FrodoKEM-976/1344 or Classic McEliece, and
recommends SLH-DSA, XMSS and LMS for signatures; BSI also favors category 3
or higher. BSI and ANSSI, together with Dutch and Swedish agencies, published
joint position papers on PQC (2023–2024, verify).

### European Union

* November 2024: joint statement of 18 EU member states calling for
  transition, with protection of the most sensitive data by 2030.
* June 2025: **EU Coordinated Implementation Roadmap** (NIS Cooperation
  Group): all member states start transitioning by end of 2026, high-risk use
  cases migrated by 2030, as many systems as feasible by 2035 (verify).

## PQC in hardware: status

Vendor claims change quickly; every row below must be verified against the
vendor's current data sheet and, for compliance, against the CMVP/CAVP
listings (consulted 2026-12-21).

| Device class | Status | Notes |
|---|---|---|
| Network/PCIe HSMs (Thales Luna 7, Entrust nShield 5, Utimaco u.trust Se, Securosys Primus, Crypto4A QxHSM, Eviden Proteccio) | Vendors announce ML-KEM, ML-DSA, and LMS/XMSS support in recent firmware; some offer SLH-DSA (verify per firmware) | CAVP algorithm certificates for ML-KEM/ML-DSA exist for several vendors; FIPS 140-3 module certificates covering PQC are emerging (verify) |
| Cloud KMS / HSM | AWS KMS added ML-DSA signing keys (2025, verify); Google Cloud KMS added quantum-safe signatures in preview (2025, verify) | Check region and protection level |
| USB HSM (YubiHSM 2) | No PQC as of consultation date (verify) | Classical only |
| Security keys (YubiKey, Titan, Nitrokey) | No production PQC FIDO credentials (verify) | Google/ETH research prototype of hybrid ECDSA + Dilithium FIDO2 key on OpenSK (2023) |
| Smart cards / SEs | Chip vendors (Infineon, NXP, Samsung) demonstrate PQC on secure MCUs; Infineon announced CC certification of an ML-KEM implementation on a security controller (2024–2025, verify) | Memory constraints favor seed-based keys |
| TPM 2.0 | TCG work on PQC for a future TPM specification (verify) | No shipping PQC TPMs known |
| FIDO / WebAuthn | COSE algorithm identifiers for ML-DSA registered by IETF (verify); WebAuthn/CTAP support not yet deployed | Large signatures fit CTAPHID; NFC needs extended APDUs |
| PKCS#11 | Version 3.2 adds ML-KEM, ML-DSA, SLH-DSA mechanisms and encapsulation functions (verify final status and function names) | OpenSSL `pkcs11-provider` support follows |

## PQC on Linux

### OpenSSL 3.5 and later

OpenSSL 3.5 (April 2025, LTS) added native ML-KEM, ML-DSA and SLH-DSA in the
default provider, and hybrid TLS groups with X25519MLKEM768 in the default
key-share list. Commands verified with OpenSSL 3.6.2:

```bash
openssl list -kem-algorithms          # ML-KEM-512/768/1024, X25519MLKEM768, ...
# ML-DSA-65 key and signature (3309 bytes)
openssl genpkey -algorithm ML-DSA-65 -out mldsa.pem
openssl pkey -in mldsa.pem -pubout -out mldsa.pub
openssl pkeyutl -sign -rawin -inkey mldsa.pem -in msg.txt -out msg.sig
openssl pkeyutl -verify -rawin -pubin -inkey mldsa.pub -in msg.txt -sigfile msg.sig
# ML-KEM-768 encapsulation (1088-byte ciphertext, 32-byte secret)
openssl genpkey -algorithm ML-KEM-768 -out kem.pem
openssl pkey -in kem.pem -pubout -out kem.pub
openssl pkeyutl -encap -pubin -inkey kem.pub -out ct.bin -secret ss.bin
openssl pkeyutl -decap -inkey kem.pem -in ct.bin -secret ss2.bin
cmp ss.bin ss2.bin && echo "shared secrets match"
# TLS client restricted to the hybrid group
openssl s_client -connect example.org:443 -groups X25519MLKEM768
```

### liboqs and oqs-provider

The **Open Quantum Safe** project (now under the Linux Foundation's
Post-Quantum Cryptography Alliance, PQCA) provides:

* **liboqs** — C library with ML-KEM, ML-DSA, SLH-DSA, Falcon, HQC, Classic
  McEliece, FrodoKEM, BIKE and signature on-ramp candidates;
* **oqs-provider** — an OpenSSL 3 provider exposing liboqs algorithms
  (including those not in OpenSSL, such as Falcon and FrodoKEM) to any
  OpenSSL application, TLS groups and X.509;
* language bindings (Python `liboqs-python`, Go, Rust, Java).

```ini
# /etc/ssl/openssl-oqs.cnf  (use with OPENSSL_CONF=/etc/ssl/openssl-oqs.cnf)
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
oqsprovider = oqs_sect

[default_sect]
activate = 1

[oqs_sect]
activate = 1
```

```bash
OPENSSL_CONF=/etc/ssl/openssl-oqs.cnf openssl list -signature-algorithms -provider oqsprovider
```

> **Warning.** liboqs is a research and prototyping library; its
> documentation states that it should not be used in production without
> careful review. Prefer OpenSSL's built-in ML-KEM/ML-DSA for production on
> OpenSSL 3.5+.

### Other Linux components

| Component | PQC status (verify versions) |
|---|---|
| OpenSSH | `mlkem768x25519-sha256` default KEX since 10.0; no PQC host/user signature keys yet |
| GnuTLS | X25519MLKEM768 support (3.8.x with leancrypto, verify) |
| GnuPG | Kyber (ML-KEM) + X25519 composite encryption in GnuPG 2.5 (verify); RFC 9580 OpenPGP v6 |
| Linux kernel | ML-DSA verification for module signing under discussion/merged (verify) |
| Sequoia PGP | PQC drafts experimental (verify) |
| strongSwan | ML-KEM in IKEv2 (RFC 9370 multiple key exchanges) since 6.0 |
| WireGuard | No PQC; Rosenpass adds a PQC pre-shared key |
| pkcs11-provider | Follows PKCS#11 3.2 PQC mechanisms (verify) |

## Migration strategy for hardware-backed systems

1. **Inventory**: list every key and algorithm (cryptographic bill of
   materials, CBOM), including keys in tokens and HSMs and their validity.
2. **Prioritize by Mosca**: long-secrecy key exchanges (VPNs, TLS for sensitive
   data) first; long-lived roots (CA, firmware) second.
3. **Crypto-agility**: abstract algorithms behind PKCS#11 / OpenSSL providers
   so that HSM firmware updates enable PQC without application rewrites.
4. **Hybrid first**: X25519MLKEM768 for TLS/SSH today; composite or dual
   signatures for PKI.
5. **Hash-based roots**: consider LMS/XMSS (in HSM) or SLH-DSA for firmware
   and root signing keys created now.
6. **Hardware refresh planning**: security keys and smart cards cannot be
   updated; budget replacement cycles aligned with FIDO PQC standardization.
7. **Size budget**: test protocol limits (APDU sizes, certificate chain
   sizes, DNSSEC UDP limits) with PQC parameters.

## Sources

1. Shor, "Algorithms for quantum computation: discrete logarithms and factoring", FOCS 1994, <https://doi.org/10.1109/SFCS.1994.365700>, consulted 2026-12-21.
2. Gidney, Ekerå, "How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits", Quantum, 2021, <https://quantum-journal.org/papers/q-2021-04-15-433/>, consulted 2026-12-21.
3. Gidney, "How to factor 2048 bit RSA integers with less than a million noisy qubits", 2025, <https://arxiv.org/abs/2505.15917>, consulted 2026-12-21.
4. NIST FIPS 203 (ML-KEM), <https://csrc.nist.gov/pubs/fips/203/final>, consulted 2026-12-21.
5. NIST FIPS 204 (ML-DSA), <https://csrc.nist.gov/pubs/fips/204/final>, consulted 2026-12-21.
6. NIST FIPS 205 (SLH-DSA), <https://csrc.nist.gov/pubs/fips/205/final>, consulted 2026-12-21.
7. NIST, "NIST Selects HQC as Fifth Algorithm for Post-Quantum Encryption", 11 March 2025, <https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption>, consulted 2026-12-21.
8. NIST SP 800-208, "Recommendation for Stateful Hash-Based Signature Schemes", 2020, <https://csrc.nist.gov/pubs/sp/800/208/final>, consulted 2026-12-21.
9. RFC 8554 (LMS) and RFC 8391 (XMSS), <https://www.rfc-editor.org/rfc/rfc8554>, consulted 2026-12-21.
10. NIST IR 8547 ipd, "Transition to Post-Quantum Cryptography Standards", 2024, <https://csrc.nist.gov/pubs/ir/8547/ipd>, consulted 2026-12-21.
11. NSA, "Announcing the Commercial National Security Algorithm Suite 2.0", 2022, <https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF>, consulted 2026-12-21.
12. ANSSI, "ANSSI views on the Post-Quantum Cryptography transition" and follow-up, <https://cyber.gouv.fr/en/publications/anssi-views-post-quantum-cryptography-transition>, consulted 2026-12-21.
13. BSI, TR-02102-1 "Cryptographic Mechanisms: Recommendations and Key Lengths", <https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html>, consulted 2026-12-21.
14. NIS Cooperation Group, "A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography", June 2025, <https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography>, consulted 2026-12-21.
15. OpenSSL 3.5 release notes, <https://openssl-library.org/news/openssl-3.5-notes/>, consulted 2026-12-21.
16. Open Quantum Safe, liboqs and oqs-provider, <https://openquantumsafe.org/>, consulted 2026-12-21.
17. IETF, "Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLSv1.3", <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>, consulted 2026-12-21.
18. OpenSSH release notes 9.9 and 10.0, <https://www.openssh.com/releasenotes.html>, consulted 2026-12-21.
19. Google Security Blog, "Toward Quantum Resilient Security Keys", August 2023, <https://security.googleblog.com/2023/08/toward-quantum-resilient-security-keys.html>, consulted 2026-12-21.
