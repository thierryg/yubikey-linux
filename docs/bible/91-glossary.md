# Glossary

This glossary defines the terms used throughout the book. Terms are sorted
alphabetically (case-insensitive, digits first). Product and vendor entries
summarize the facts used in the vendor chapters; see those chapters for dates
of consultation.

3DES
:   Triple DES, the DES block cipher applied three times with two or three keys; deprecated by NIST for encryption after 2023, still found as the legacy PIV management key algorithm.

802.1X
:   IEEE port-based network access control, used with EAP-TLS and certificates for wired and Wi-Fi authentication.

AAGUID
:   Authenticator Attestation GUID, a 128-bit identifier of an authenticator model carried in FIDO2 attestation data.

ACME
:   Automatic Certificate Management Environment (RFC 8555), the protocol used to automate issuance and renewal of X.509 certificates.

AEAD
:   Authenticated Encryption with Associated Data, an encryption mode that provides confidentiality and integrity in one primitive (AES-GCM, AES-CCM, ChaCha20-Poly1305).

AES
:   Advanced Encryption Standard (FIPS 197), the 128-bit block cipher with 128, 192 or 256-bit keys used by virtually every HSM and secure element.

AES Key Wrap
:   AES-KW and AES-KWP (SP 800-38F, RFC 3394 and RFC 5649), deterministic modes designed to encrypt key material for transport or storage.

AES-CCM
:   Counter with CBC-MAC mode of AES (SP 800-38C), an AEAD mode used for example by YubiHSM 2 wrapped exports.

AES-GCM
:   Galois/Counter Mode of AES (SP 800-38D), the most widely used AEAD mode, mandatory in TLS 1.3.

Ansible Vault
:   Ansible's built-in encryption of files and variables with a symmetric key derived from a vault password; the password can be supplied by a script that decrypts it with an OpenPGP card (Chapter 24).

ANSSI
:   Agence nationale de la sécurité des systèmes d'information, the French national cybersecurity agency, which certifies (CC, CSPN) and qualifies security products.

Answer To Reset
:   ATR, the byte string a smart card returns after reset (ISO/IEC 7816-3); its historical bytes often identify the card or applet.

APDU
:   Application Protocol Data Unit, the command/response unit exchanged with a smart card (ISO/IEC 7816-4): CLA, INS, P1, P2, data and status word.

Applet
:   An application running on a smart card operating system such as Java Card (PIV, OpenPGP, SmartCard-HSM applets).

Attestation
:   A signed statement by a device that a key was generated inside it, or that the device is of a given model; used by FIDO2, PIV, YubiHSM 2 and TPM.

Audit log
:   A tamper-evident record of operations kept by an HSM, often hash-chained, used for accountability and compliance.

auditd
:   The Linux Audit daemon, which records kernel audit events (file watches, system calls) defined by rules loaded with auditctl or augenrules (Chapter 23).

Authenticator
:   In FIDO terms, the device or software that holds credentials and produces assertions; a security key is a roaming authenticator.

Backup HSM
:   A device dedicated to storing wrapped copies of keys or partitions of a production HSM, such as the Luna Backup HSM 7.

Bare-metal HSM
:   A dedicated appliance hosted in a provider data center but fully administered by the customer, for example Azure Dedicated HSM or Azure Payment HSM.

BIOS
:   Basic Input/Output System, legacy PC firmware; on modern systems replaced by UEFI, which measures boot components into the TPM.

BOOTSEL
:   The RP2040 boot-mode button that starts the mask ROM USB bootloader, allowing anyone with physical access to load new firmware.

Brainpool curves
:   Elliptic curves defined in RFC 5639 with verifiably random parameters, required by some European (BSI) profiles.

BSI
:   Bundesamt für Sicherheit in der Informationstechnik, the German federal cybersecurity agency and Common Criteria certification body.

BYOK
:   Bring Your Own Key, importing customer-generated key material, wrapped, into a cloud KMS or HSM.

CA
:   Certification Authority, the entity that signs X.509 certificates; its private key is the asset HSMs most commonly protect.

CAVP
:   Cryptographic Algorithm Validation Program of NIST, which tests implementations of approved algorithms; a prerequisite of FIPS 140 module validation.

CC
:   Common Criteria for Information Technology Security Evaluation (ISO/IEC 15408), an international framework for security evaluation against protection profiles.

CCID
:   Chip Card Interface Device, the USB device class 0x0B for smart card readers, handled on Linux by libccid under pcscd.

Certificate revocation list
:   CRL, a signed list of revoked certificate serial numbers published by a CA (RFC 5280).

Chain of trust
:   A sequence of components each verifying the next (boot ROM, bootloader, kernel; or root CA, intermediate CA, leaf).

Challenge-response
:   An authentication pattern where a device proves possession of a secret by computing a function (HMAC-SHA1 on YubiKey slots) of a host challenge.

Clevis
:   A Linux framework for automated decryption that binds LUKS volumes to TPM2, Tang servers or other pins.

Cloning
:   Thales Luna's protocol for copying objects between Luna HSMs that share a cloning domain.

Cloud EKM
:   Google Cloud External Key Manager, a HYOK service where Cloud KMS calls a customer-operated external key manager.

CloudHSM
:   AWS CloudHSM, a single-tenant cluster HSM service accessed with PKCS#11, JCE, OpenSSL and CNG.

CMVP
:   Cryptographic Module Validation Program, the joint NIST/CCCS program that validates modules against FIPS 140-2 and FIPS 140-3.

CNG
:   Cryptography API: Next Generation, the Windows cryptographic API; HSMs plug into it through Key Storage Providers.

Code signing
:   Signing software artifacts so that their origin and integrity can be verified; a primary use of HSM-protected keys.

Cold boot attack
:   Recovering secrets from DRAM remanence after a power cycle; a reason to keep keys inside HSMs rather than in host memory.

Composite evaluation
:   A Common Criteria evaluation of a product built on an already certified component (for example an applet on a certified chip).

cosign
:   Sigstore's tool for signing and verifying container images and other OCI artifacts, with keys in files, PIV tokens, PKCS#11 modules, cloud KMS or keyless certificates (Chapters 21, 24).

Crypto Express
:   IBM's family of PCIe cryptographic coprocessors for IBM Z and LinuxONE (CEX6S, CEX7S, CEX8S).

Crypto officer
:   The administrative role of a cryptographic module that manages keys and users (FIPS 140 terminology).

Cryptoki
:   The C API defined by PKCS#11, often used as a synonym of the standard itself.

CSPN
:   Certification de Sécurité de Premier Niveau, the ANSSI lightweight, time-boxed security certification.

CSR
:   Certificate Signing Request (PKCS#10, RFC 2986), a signed request carrying a public key and subject to be certified.

CTAP
:   Client to Authenticator Protocol of the FIDO Alliance; CTAP1 is U2F, CTAP2 (2.0, 2.1, 2.2) underlies FIDO2.

CTAPHID
:   The CTAP transport over USB HID reports of 64 bytes, using the FIDO usage page 0xF1D0.

Curve25519
:   The Montgomery curve of RFC 7748 used for X25519 key agreement; its twisted Edwards form underlies Ed25519.

CVC
:   Card Verifiable Certificate, a compact certificate format (ISO/IEC 7816-8) used by eID cards and the SmartCard-HSM device certificates.

DEK
:   Data Encryption Key, a key that encrypts data and is itself wrapped by a key encryption key.

Device certificate
:   A certificate embedded at manufacture that identifies a genuine device and anchors its attestation.

Discoverable credential
:   A FIDO2 credential stored on the authenticator together with user information, enabling username-less login.

DKEK
:   Device Key Encryption Key, the AES key of the SmartCard-HSM and Nitrokey HSM 2 that wraps exported keys, built from one or more shares.

DNSSEC
:   DNS Security Extensions, which sign DNS zones; zone and key signing keys are commonly kept in HSMs.

Domain
:   In YubiHSM 2, one of 16 labels that partition objects; a session can only use objects sharing a domain with its authentication key.

DPA
:   Differential Power Analysis, a statistical side-channel attack correlating power consumption with key-dependent intermediate values.

DPoD
:   Thales Data Protection on Demand, the cloud platform delivering Luna Cloud HSM services.

DUKPT
:   Derived Unique Key Per Transaction (ANSI X9.24), a payment key management scheme implemented by payment HSMs.

EAL
:   Evaluation Assurance Level, the Common Criteria scale from EAL1 to EAL7 describing evaluation depth; augmented levels are written EAL4+, EAL6+.

EAP-TLS
:   Extensible Authentication Protocol with TLS mutual certificate authentication (RFC 5216, RFC 9190).

ECC
:   Elliptic Curve Cryptography, public-key cryptography over elliptic curve groups (ECDSA, ECDH, EdDSA).

ECDH
:   Elliptic Curve Diffie-Hellman key agreement (SP 800-56A).

ECDSA
:   Elliptic Curve Digital Signature Algorithm (FIPS 186-5).

Ed25519
:   EdDSA over the edwards25519 curve (RFC 8032), a fast deterministic signature scheme supported by OpenSSH, YubiHSM 2 and recent YubiKey firmware.

EdDSA
:   Edwards-curve Digital Signature Algorithm (RFC 8032, FIPS 186-5), with Ed25519 and Ed448 instances.

eIDAS
:   EU Regulation 910/2014 (amended by Regulation 2024/1183) on electronic identification and trust services, defining qualified signatures and QSCDs.

EJBCA
:   An open-source and commercial PKI platform by Keyfactor with broad PKCS#11 HSM support.

EM analysis
:   Electromagnetic side-channel analysis, measuring emanations near a chip to recover secrets.

EN 419 221-5
:   The CEN protection profile for cryptographic modules of trust service providers, used to certify HSMs as eIDAS QSCDs for remote signing.

Enclave
:   An isolated execution environment inside a processor (Intel SGX, Arm TrustZone secure world, AMD SEV guests).

Enterprise attestation
:   A CTAP 2.1 feature that lets an organization obtain device-identifying attestation for keys it provisions.

Entropy source
:   The physical noise source feeding a random bit generator; validated under SP 800-90B and NIST ESV.

ESD protection
:   Components (TVS diodes) that protect circuits from electrostatic discharge, required on exposed USB lines.

ESV
:   Entropy Source Validation, the NIST program that issues certificates for entropy sources under SP 800-90B.

EUCLEAK
:   A 2024 side-channel attack by NinjaLab on the ECDSA implementation of the Infineon cryptographic library used in YubiKey 5 firmware before 5.7.

Extended APDU
:   An APDU with up to 65535 bytes of data, needed for RSA-4096 and large certificates.

External Key Store
:   XKS, the AWS KMS feature in which keys stay in a customer-controlled key manager reached through a proxy.

Fault injection
:   Inducing errors in a computation (voltage or clock glitches, laser, EM pulses) to bypass checks or leak keys.

FIDO Alliance
:   The industry consortium that publishes U2F, CTAP and certification programs for authenticators.

FIDO2
:   The combination of W3C WebAuthn and FIDO CTAP2, enabling passwordless and phishing-resistant authentication.

FIPS 140-3
:   The US/Canadian standard for cryptographic modules (2019), aligned on ISO/IEC 19790 and 24759, with four security levels.

FIPS 186-5
:   The NIST Digital Signature Standard (2023) covering RSA, ECDSA and EdDSA.

FIPS 197
:   The NIST standard specifying AES.

FIPS 203
:   ML-KEM, the NIST module-lattice key encapsulation mechanism standard (2024), derived from CRYSTALS-Kyber.

FIPS 204
:   ML-DSA, the NIST module-lattice digital signature standard (2024), derived from CRYSTALS-Dilithium.

FIPS 205
:   SLH-DSA, the NIST stateless hash-based signature standard (2024), derived from SPHINCS+.

Firmware
:   The software running inside a device; for certified modules, the validated firmware version is part of the certificate.

FreeIPA
:   An integrated identity management solution for Linux (LDAP, Kerberos, Dogtag CA, SSSD).

FreeRADIUS
:   The most widely used open-source RADIUS server, used for 802.1X EAP-TLS authentication.

Glitching
:   Fault injection by short perturbations of supply voltage or clock.

GlobalPlatform
:   The consortium specifying secure element card management, secure channel protocols (SCP03, SCP11) and TEE APIs.

Gnuk
:   An open-source OpenPGP card implementation for STM32 microcontrollers, used by the Nitrokey Start and FST-01.

GnuPG
:   GNU Privacy Guard, the OpenPGP implementation whose scdaemon talks to OpenPGP cards.

HKDF
:   HMAC-based Key Derivation Function (RFC 5869).

HMAC
:   Hash-based Message Authentication Code (FIPS 198-1, RFC 2104).

hmac-secret
:   A CTAP2 extension returning a per-credential HMAC output, used by systemd-cryptenroll and others to derive disk keys.

HOTP
:   HMAC-based One-Time Password (RFC 4226), counter-based.

HSM
:   Hardware Security Module, a hardened, often certified device that generates, stores and uses cryptographic keys inside a protected boundary.

HSM as a Service
:   A hosted HSM offering operated by a vendor or cloud provider (Luna Cloud HSM, nShield as a Service, Trustway HSMaaS).

HYOK
:   Hold Your Own Key, an architecture where keys remain in customer-controlled HSMs and the cloud calls out for each operation.

I2C
:   Inter-Integrated Circuit, a two-wire serial bus commonly used between a microcontroller and a secure element.

Identity provider
:   IdP, the service that authenticates users and issues assertions or tokens (OIDC, SAML) to applications.

Infineon
:   German semiconductor vendor of OPTIGA TPMs, OPTIGA Trust secure elements and smart card controllers.

ISO/IEC 14443
:   The standard for proximity contactless cards used by NFC security keys.

ISO/IEC 15408
:   The international standard form of the Common Criteria.

ISO/IEC 19790
:   Security requirements for cryptographic modules, the basis of FIPS 140-3.

ISO/IEC 24759
:   Test requirements for cryptographic modules, companion of ISO/IEC 19790.

ISO/IEC 7816
:   The family of standards for contact smart cards: physical characteristics, electrical interface (part 3), commands (part 4) and more.

Java Card
:   A platform for running applets on smart cards, specified by Oracle.

JCE
:   Java Cryptography Extension, the Java provider architecture through which HSM vendors expose keys to Java applications.

JCOP
:   NXP's Java Card OpenPlatform smart card operating system.

KCV
:   Key Check Value, a short value computed from a key (for example encrypting zeros) to compare keys without revealing them.

KDF
:   Key Derivation Function, deriving keys from a secret (SP 800-108, SP 800-56C, HKDF, PBKDF2).

KEK
:   Key Encryption Key, a key used only to wrap other keys.

Kernel lockdown
:   A Linux security module mode (integrity or confidentiality) that prevents even root from modifying or reading the running kernel through unsigned modules, /dev/mem, unsigned kexec and similar interfaces; often enabled automatically with Secure Boot.

Key ceremony
:   A scripted, witnessed and recorded procedure for generating or using high-value keys such as a root CA key.

Key domain
:   In SmartCard-HSM, an independent DKEK context allowing separate backup custodians per group of keys.

Key rotation
:   Replacing a key with a new one on a schedule or after an event, and re-encrypting or re-signing dependent material.

Key Storage Provider
:   KSP, a Windows CNG plug-in exposing keys stored in an HSM or smart card.

Key wrapping
:   Encrypting a key under another key for storage or transport.

KMIP
:   Key Management Interoperability Protocol (OASIS), used between key managers and storage, databases or HSMs.

KMS
:   Key Management Service, typically a multi-tenant cloud service that stores keys in provider HSMs and exposes a REST API.

KSOPS
:   A Kustomize exec plugin that decrypts SOPS-encrypted files during kustomize build, commonly used with Argo CD for GitOps secrets.

Lattice-based cryptography
:   Cryptography based on hard problems in lattices (Module-LWE for ML-KEM and ML-DSA).

libfido2
:   Yubico's open-source C library and tools (fido2-token, fido2-cred) for CTAP1 and CTAP2 devices.

LiquidSecurity
:   Marvell's family of partitioned PCIe HSM adapters used by cloud providers, including Google Cloud HSM.

LMS
:   Leighton-Micali Signatures (RFC 8554, SP 800-208), a stateful hash-based signature scheme for firmware signing.

LUKS
:   Linux Unified Key Setup, the on-disk format of dm-crypt with keyslots that can be bound to FIDO2, PKCS#11 or TPM2.

Luna
:   Thales's family of general-purpose HSMs (Network, PCIe, USB, Backup, Luna 8, Cloud HSM).

M-of-N
:   A quorum rule requiring M of N custodians to authorize an action or reconstruct a secret.

Managed HSM
:   Azure Key Vault Managed HSM, a single-tenant HSM pool service with a customer-controlled security domain.

Management key
:   The PIV administrative key (3DES or AES) required to generate keys or import certificates on a PIV card.

Marvell
:   US semiconductor company producing LiquidSecurity HSM adapters (heritage of Cavium).

Measured boot
:   Recording hashes of boot components into TPM PCRs so that the platform state can be attested or used to seal secrets.

Microchip
:   US vendor of ATECC608 CryptoAuthentication secure elements and the Trust Platform.

ML-DSA
:   Module-Lattice-Based Digital Signature Algorithm (FIPS 204).

ML-KEM
:   Module-Lattice-Based Key-Encapsulation Mechanism (FIPS 203).

MPC
:   Secure Multi-Party Computation; applied to keys, threshold signing without any party holding the full key.

Multi-tenancy
:   Hosting several isolated customers or partitions on one HSM.

NetHSM
:   Nitrokey's open-source network HSM with REST and PKCS#11 interfaces.

NFC
:   Near Field Communication, the 13.56 MHz contactless interface of many security keys (ISO/IEC 14443).

Nitrokey
:   German vendor of open-source security keys (Nitrokey 3), the Nitrokey HSM 2 and NetHSM.

Non-exportable key
:   A key whose attributes forbid its extraction from the device (PKCS#11 CKA_SENSITIVE true and CKA_EXTRACTABLE false).

nShield
:   Entrust's HSM family (nShield 5c, 5s, Edge, Connect, Solo), descended from nCipher.

NXP
:   Dutch semiconductor vendor of EdgeLock SE05x secure elements and JCOP smart card platforms.

OATH
:   Initiative for Open Authentication, origin of HOTP and TOTP.

Object policy
:   Per-key access rules enforced inside a secure element or HSM (allowed operations, required authentication).

OCSP
:   Online Certificate Status Protocol (RFC 6960) for real-time revocation checks.

OIDC
:   OpenID Connect, an identity layer over OAuth 2.0 used for SSO and for issuing short-lived cloud credentials.

OnlyKey
:   A hardware secret manager with an on-device PIN pad that types passwords and supports FIDO2 and OpenPGP through an agent.

OpenPGP card
:   The smart card application specification (version 3.4) for OpenPGP keys, implemented by YubiKey, Nitrokey and Gnuk.

OpenSC
:   The open-source smart card framework providing drivers, tools (pkcs11-tool, pkcs15-tool) and the opensc-pkcs11 module.

OpenSK
:   Google's open-source FIDO2 authenticator firmware in Rust.

OpenSSH
:   The SSH implementation that supports PKCS#11 keys and FIDO2 security key types ecdsa-sk and ed25519-sk.

OpenSSL 3 provider
:   The OpenSSL 3 plug-in architecture replacing engines; pkcs11-provider exposes PKCS#11 keys through it.

OPTIGA
:   Infineon's brand of TPMs (OPTIGA TPM) and secure elements (OPTIGA Trust M, OPTIGA Authenticate).

OTP
:   One-Time Password; also the YubiKey application producing Yubico OTP, HOTP, static passwords and challenge-response.

p11-kit
:   A Linux library that registers PKCS#11 modules system-wide, handles pkcs11: URIs and can proxy modules over a socket.

PAM
:   Pluggable Authentication Modules, the Linux authentication framework (pam-u2f, pam_sss, pam_yubico).

pam-u2f
:   Yubico's PAM module for FIDO U2F and FIDO2 authentication on Linux.

Partition
:   An isolated slice of an HSM with its own keys and roles (Luna partitions, cloud HSM partitions).

pass (password-store)
:   The standard Unix password manager: one GnuPG-encrypted file per secret under ~/.password-store, encrypted to the key IDs listed in .gpg-id files, optionally versioned with Git.

Passkey
:   A FIDO2 discoverable credential, possibly synchronized across devices or bound to one security key.

Payment HSM
:   An HSM providing payment-specific functions (PIN translation, card verification values, EMV) certified to PCI PTS HSM.

payShield
:   Thales's payment HSM family (payShield 10K, payShield Cloud HSM).

PBKDF2
:   Password-Based Key Derivation Function 2 (RFC 8018, SP 800-132).

PCI PTS HSM
:   The PCI Security Standards Council requirements for payment HSMs.

PCR
:   Platform Configuration Register, a TPM register extended with measurements during boot.

pcsc-lite
:   The PC/SC middleware daemon (pcscd) and library for smart cards on Linux.

PED
:   PIN Entry Device, Thales Luna's handheld trusted-path device with physical PED keys for multi-factor quorum authentication.

PIN
:   Personal Identification Number; on smart cards it is verified by the card with a retry counter.

PIV
:   Personal Identity Verification, the US federal smart card standard (FIPS 201, SP 800-73-4) with fixed key slots 9a, 9c, 9d, 9e.

PKCS#1
:   RSA cryptography specification (RFC 8017) defining RSASSA-PSS, RSASSA-PKCS1-v1_5 and RSAES-OAEP.

PKCS#11
:   The OASIS Cryptographic Token Interface standard (versions 2.40, 3.0, 3.1), the dominant API for HSMs and tokens.

PKCS#11 URI
:   A URI scheme (RFC 7512) identifying tokens and objects, such as pkcs11:token=ca;object=root.

PKCS#12
:   A container format (RFC 7292) for private keys and certificates protected by a password.

pkcs11-provider
:   The OpenSSL 3 provider (latchset) that uses PKCS#11 tokens through pkcs11: URIs.

PKI
:   Public Key Infrastructure: CAs, registration, certificates, revocation and policies.

Platform SCP03
:   NXP's use of GlobalPlatform SCP03 to protect the I2C link between a host MCU and an SE05x.

Plug & Trust
:   NXP's open middleware for the EdgeLock SE05x family.

Post-quantum cryptography
:   PQC, algorithms believed secure against quantum computers (ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS).

Primus
:   Securosys's HSM family (X-Series, E-Series, CyberVault).

Proteccio
:   Eviden's Trustway Proteccio NetHSM, a French HSM with ANSSI reinforced qualification.

Protection profile
:   A Common Criteria document defining security requirements for a product class.

PUK
:   PIN Unblocking Key, used to reset a blocked PIV PIN.

QSCD
:   Qualified Signature Creation Device under eIDAS.

Qualification
:   In France, an ANSSI recommendation of a certified product for sensitive use, at elementary, standard or reinforced level.

Quorum
:   See M-of-N.

Recovery key
:   A high-entropy secret kept offline to unlock a resource when the hardware token is unavailable.

Resident key
:   Older name of a FIDO2 discoverable credential, stored on the authenticator.

RNG
:   Random Number Generator; in cryptographic modules a DRBG seeded by a validated entropy source (SP 800-90A/B/C).

Root of trust
:   A component that is trusted by assumption and anchors the verification of others (boot ROM, TPM, root CA key).

RP2040
:   Raspberry Pi's dual Cortex-M0+ microcontroller with native USB, used by pico-keys and the companion project.

RP2350
:   Raspberry Pi's successor microcontroller with Arm TrustZone, secure boot and glitch detectors.

RSA
:   The Rivest-Shamir-Adleman public-key algorithm (RFC 8017, FIPS 186-5).

SCP03
:   GlobalPlatform Secure Channel Protocol 03, AES-based mutual authentication and secure messaging.

SCP11
:   GlobalPlatform Secure Channel Protocol 11, ECC-certificate-based secure channel supported by recent YubiKey firmware.

SE050
:   NXP EdgeLock SE050, a Common Criteria EAL6+ secure element with I2C interface and Plug & Trust middleware.

Sealing
:   Encrypting data so that a TPM releases it only when PCRs match a policy.

Secure boot
:   Verifying the signature of each boot stage before executing it.

Secure element
:   SE, a tamper-resistant chip that stores keys and performs cryptographic operations (SE050, ATECC608, OPTIGA Trust M, eSIM).

Secure messaging
:   ISO/IEC 7816-4 encryption and MAC of APDUs between host and card.

Security key
:   A personal hardware authenticator (FIDO2 and often PIV, OpenPGP, OATH), such as a YubiKey.

Security Policy
:   The public document accompanying a FIPS 140 validation describing roles, services, approved mode and physical security.

Security World
:   Entrust nShield's key management architecture where application keys are encrypted blobs under a world key, managed by card sets.

Session
:   An authenticated context between an application and a token or HSM (PKCS#11 C_OpenSession, YubiHSM 2 SCP03-derived sessions).

SHA-2
:   The SHA-224/256/384/512 hash family (FIPS 180-4).

SHA-3
:   The Keccak-based hash family and SHAKE extendable-output functions (FIPS 202).

Side-channel attack
:   Recovering secrets from physical leakage (timing, power, EM, acoustic) rather than from algorithm weaknesses.

SLH-DSA
:   Stateless Hash-Based Digital Signature Algorithm (FIPS 205).

Slot
:   In PKCS#11, a logical reader that may contain a token; in PIV, a key reference (9a, 9c...); in YubiKey OTP, one of two configurations.

Smart card
:   A chip card with a secure microcontroller and operating system, contact (ISO 7816) or contactless (ISO 14443).

SmartCard-HSM
:   CardContact's HSM applet for smart cards, USB tokens and MicroSD, also used in the Nitrokey HSM 2.

SO-PIN
:   Security Officer PIN, the administrative PIN of a PKCS#11 token used to initialize it and unblock the user PIN.

SoftHSM2
:   An open-source software implementation of a PKCS#11 token from the OpenDNSSEC project, for development and testing.

SOPS
:   Secrets OPerationS, a tool (getsops, CNCF) that encrypts the values of YAML, JSON, ENV and INI files with a per-file data key wrapped to PGP, age or KMS master keys, selected by .sops.yaml creation rules.

SPA
:   Simple Power Analysis, reading secret-dependent operations directly from a power trace.

SSH certificate
:   An OpenSSH-specific certificate signed by an SSH CA key, binding a public key to principals and validity.

SSO
:   Single Sign-On.

Supply chain attack
:   Compromise of a product before it reaches the user, through components, firmware or logistics.

SWD
:   Serial Wire Debug, Arm's two-wire debug port.

sysctl
:   The interface (command and /proc/sys tree) used to read and set kernel parameters at run time; persistent values live in /etc/sysctl.d/.

systemd-cryptenroll
:   The systemd tool that enrolls FIDO2, PKCS#11, TPM2 and recovery keys into LUKS2 keyslots.

T=1
:   The ISO/IEC 7816-3 block-oriented transmission protocol, also used over I2C by NXP SE05x.

Tamper detection
:   Sensors and mechanisms that detect physical intrusion and trigger zeroization of secrets.

Tamper evidence
:   Physical features (seals, coatings) that make intrusion visible after the fact.

TCG
:   Trusted Computing Group, the consortium publishing the TPM specifications.

TEE
:   Trusted Execution Environment, an isolated execution environment alongside a rich OS (Arm TrustZone with OP-TEE).

Tillitis TKey
:   An open-hardware FPGA-based USB security device using measured boot to derive per-application keys.

Token
:   In PKCS#11, the logical device holding objects; more generally, a portable cryptographic device.

TOTP
:   Time-based One-Time Password (RFC 6238).

Touch policy
:   A per-key setting requiring physical touch on the device for each use or within a cache window.

TPM
:   Trusted Platform Module, a standardized secure cryptoprocessor (TCG TPM 2.0 Library) for measured boot, sealing and key storage.

tpm2-tools
:   The command-line tools of the tpm2-software project built on the TSS2 libraries.

TR-31
:   ANSI X9 key block format (now ANSI X9.143) for exchanging symmetric keys with attributes in payment systems.

TRNG
:   True Random Number Generator, a hardware entropy source.

Trussed
:   A Rust framework for modular security key firmware used by Nitrokey 3 and Solo 2.

Trust boundary
:   The perimeter inside which components are trusted to protect secrets; for a certified module, the validated cryptographic boundary.

U2F
:   Universal 2nd Factor, the first FIDO protocol (CTAP1).

udev
:   The Linux device manager whose rules set permissions on device nodes such as hidraw and USB devices.

UEFI
:   Unified Extensible Firmware Interface, modern platform firmware supporting Secure Boot and TPM measurements.

USBGuard
:   A daemon and policy language that authorizes or blocks USB devices through the kernel's USB authorization interface, based on allow-list rules matching IDs, interfaces and descriptor hashes.

User presence
:   Proof that a human is physically present, typically a touch on the device.

User verification
:   Proof of who the user is on the authenticator, by PIN or biometrics (FIDO2 uv flag).

Utimaco
:   German HSM vendor (u.trust GP HSM, CryptoServer, Atalla payment HSMs).

VaultContainers
:   Securosys platform for running containers inside Primus CyberVault HSMs.

WebAuthn
:   The W3C Web Authentication API (Level 2, Level 3) that lets web applications use FIDO2 authenticators.

WireGuard
:   A kernel-based VPN protocol built on the Noise IK handshake with Curve25519 static keys; it has no hardware token support, so its private key can only be protected at rest (Chapters 20, 24).

Wrap key
:   A key used to encrypt other keys for export or backup (YubiHSM 2 wrap keys, DKEK, KEK).

X.509
:   The ITU-T certificate format profiled for the Internet by RFC 5280.

X25519
:   Elliptic-curve Diffie-Hellman over Curve25519 (RFC 7748).

XMSS
:   eXtended Merkle Signature Scheme (RFC 8391, SP 800-208), a stateful hash-based signature scheme.

Yama
:   A Linux security module that restricts ptrace scope (kernel.yama.ptrace_scope), limiting which processes may attach to others.

ykman
:   YubiKey Manager CLI, Yubico's tool to configure every YubiKey application.

Yubico OTP
:   Yubico's 44-character modhex one-time password combining a public ID and an AES-encrypted counter block.

YubiHSM 2
:   Yubico's nano-form-factor USB HSM with a capability-based object model, audit log and FIPS 140-3 Level 3 variant.

YubiKey
:   Yubico's family of multi-protocol security keys (YubiKey 5, Bio, Security Key series).

Zeroization
:   Erasing all plaintext secrets of a module, triggered by tamper detection, command or failed authentication limits.

## Sources

1. NIST, "Computer Security Resource Center Glossary", https://csrc.nist.gov/glossary , consulted 2026-12-21.
2. FIDO Alliance, "FIDO Technical Glossary", https://fidoalliance.org/specs/common-specs/fido-glossary-v2.1-ps-20191217.html , consulted 2026-12-21.
3. OASIS, "PKCS #11 Specification Version 3.1", https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/pkcs11-spec-v3.1.html , consulted 2026-12-21.
4. ISO/IEC, "ISO/IEC 7816-4", https://www.iso.org/standard/77180.html , consulted 2026-12-21.
5. Trusted Computing Group, "TPM 2.0 Library", https://trustedcomputinggroup.org/resource/tpm-library-specification/ , consulted 2026-12-21.
