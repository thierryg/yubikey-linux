# Certifications and Regulatory Frameworks

Certification is how a buyer who cannot audit silicon or firmware obtains
evidence that a cryptographic device meets stated requirements. It is also
the most misunderstood aspect of hardware security procurement. This chapter
explains the schemes that matter for HSMs, security keys, smart cards and
TPMs — FIPS 140-3, Common Criteria and its protection profiles, the French
ANSSI scheme, the European regulations (eIDAS, EUCC, CRA, NIS2), PCI PTS HSM
and FIDO certification — and how to read a certificate correctly.

> **Warning.** A certificate applies to a **specific module**: a hardware
> version, a firmware version, and an approved configuration ("mode of
> operation") described in the security policy or security target. "Vendor X
> is FIPS certified" or "the YubiKey is FIPS" is not a meaningful statement.
> Always check the exact certificate, its status (active, historical,
> revoked), and whether your deployment matches its configuration.

![Certification and regulatory landscape](diagrams/08-certification-landscape.svg)

## FIPS 140-3

### Lineage and standards

| Document | Date | Role |
|---|---|---|
| FIPS 140-1 | 1994 | First US federal standard for cryptographic modules |
| FIPS 140-2 | May 2001 | Four levels; Derived Test Requirements (DTR); Implementation Guidance (IG) |
| FIPS 140-3 | Approved 22 March 2019, effective 22 September 2019 | Points to ISO/IEC 19790:2012 and ISO/IEC 24759:2017 with US modifications |
| ISO/IEC 19790:2012 (corrected 2015) | — | Security requirements for cryptographic modules |
| ISO/IEC 24759:2017 | — | Test requirements for cryptographic modules |
| NIST SP 800-140, 140A–F | 2020 onward | CMVP-specific modifications: A documentation, B security policy, C approved security functions, D approved sensitive security parameter (SSP) generation and establishment, E approved authentication mechanisms, F approved non-invasive attack mitigation test metrics |
| FIPS 140-3 Implementation Guidance | Updated regularly | Interpretations (for example IG D.J/D.K on entropy, PQC transition guidance) |

Transition milestones: the CMVP accepted FIPS 140-3 submissions from 22
September 2020 and stopped accepting new FIPS 140-2 submissions on 21–22
September 2021 (verify exact day). **FIPS 140-2 certificates move to the
historical list on 21 September 2026**: after that date they may still be used
for existing systems under agency risk acceptance but not for new
procurement (verify CMVP guidance on historical-list use).

### Requirement areas (ISO/IEC 19790 clause 7)

| Clause | Area | Highlights |
|---|---|---|
| 7.2 | Cryptographic module specification | Module type (hardware, software, firmware, hybrid), cryptographic boundary, approved modes |
| 7.3 | Module interfaces | Data input/output, control input, status output, control output (new), power; trusted channel at Level 3+ |
| 7.4 | Roles, services and authentication | Crypto Officer, User, optional Maintenance; role-based (L2) vs identity-based (L3) vs multi-factor (L4) |
| 7.5 | Software/firmware security | Integrity test (approved MAC or signature at L2+); L3/L4 require digital signature-based integrity |
| 7.6 | Operational environment | Modifiable vs limited vs non-modifiable |
| 7.7 | Physical security | Evidence, resistance, detection/response, EFP/EFT |
| 7.8 | Non-invasive security | Mitigation of SPA/DPA/timing/EM attacks (documented at L1–L2, tested at L3–L4 per SP 800-140F) |
| 7.9 | Sensitive security parameter (SSP) management | Generation (approved RBG, SP 800-133), establishment, entry/output, storage, zeroization |
| 7.10 | Self-tests | Pre-operational (integrity, critical functions) and conditional tests (CASTs — cryptographic algorithm self-tests, pairwise consistency, continuous RNG tests) |
| 7.11 | Life-cycle assurance | Configuration management, design, FSM, testing, delivery, guidance |
| 7.12 | Mitigation of other attacks | Documented mitigation of attacks outside the scope (for example fault attacks at L1–L3) |

### Security levels

| Level | Authentication | Physical security | Other key points | Typical products |
|---|---|---|---|---|
| 1 | None required | Production-grade components | At least one approved algorithm/service; software modules on general-purpose OS | OpenSSL FIPS provider, kernel crypto API modules, GnuTLS |
| 2 | **Role-based** | **Tamper evidence** (coatings, seals, locks) | Firmware integrity by approved signature/MAC | Many USB tokens; YubiKey FIPS editions (overall level per certificate, verify) |
| 3 | **Identity-based** | **Tamper resistance + detection/response** (zeroization on cover/door opening), hard potting for single-chip/embedded; EFP or EFT | Trusted channel for plaintext CSP entry/output; non-invasive attack mitigation testing | Network/PCIe HSMs (Luna, nShield, u.trust, Proteccio), YubiHSM 2 FIPS (verify overall level), cloud HSMs |
| 4 | **Multi-factor identity-based** | **Complete envelope** with immediate zeroization on penetration from any direction; mandatory EFP | Protection against fault induction | IBM 4769, few appliances (verify) |

A certificate states an **overall level** and the level achieved in each area
(for example "Overall Level 2, Physical Security Level 3, EFP/EFS Level 3").
Read the per-area table: an "overall Level 2" token may still have Level 3
physical security.

### The validation process

| Program | Validates | Output |
|---|---|---|
| CAVP (Cryptographic Algorithm Validation Program) | Each algorithm implementation (AES-GCM, ECDSA, ML-DSA, DRBG, KDFs) via the ACVP protocol | Algorithm certificates (for example "A1234") |
| ESV (Entropy Source Validation) | Entropy source per SP 800-90B, with a public use document | ESV certificate ("E123") |
| CMVP (Cryptographic Module Validation Program) | The module per FIPS 140-3 | Module certificate (four-digit number, 4xxx/5xxx range for 140-3) |

![FIPS 140-3 validation workflow](diagrams/08-cmvp-process.svg)

Steps and lists:

1. The vendor contracts an accredited **CST laboratory** (NVLAP-accredited).
2. Algorithms are tested via ACVP (CAVP certificates); the entropy source via
   ESV.
3. The lab tests the module and writes the test report; the vendor writes the
   **public security policy** (SP 800-140B format).
4. Submission to CMVP; the module appears on the **Modules In Process (MIP)**
   list with status *Review Pending* → *In Review* → *Coordination* →
   *Finalization*. Queues have historically taken one to two years.
5. Certificate published on the CMVP validated modules list, valid 5 years
   (then historical), possibly revalidated for firmware changes (1SUB, 3SUB,
   5SUB scenarios, verify the current change scenarios in FIPS 140-3 IG).

Reading a FIPS certificate checklist:

* **Module name and version**: hardware part number and firmware version(s)
  listed? Your device's `ykman info` / HSM `hsm show` output must match.
* **Status**: Active / Historical / Revoked.
* **Tested configuration and approved mode**: some modules are only
  compliant when a "FIPS mode" flag is set (YubiKey FIPS: PIN and management
  keys must be changed from defaults to enter FIPS-approved mode; HSMs: FIPS
  policy flags set at initialization).
* **Approved algorithms** list with CAVP numbers; **non-approved but allowed**
  algorithms; services available only in non-approved mode.
* **Security policy** document: roles, services, SSP table, zeroization method.

Searching the CMVP database (no API key required):

```bash
# Open the CMVP search with a vendor keyword (results page in a browser)
xdg-open "https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search?SearchMode=Basic&Vendor=Yubico&CertificateStatus=Active&ValidationYear=0"
```

## Common Criteria

### Framework

Common Criteria (CC) is published as **ISO/IEC 15408** (parts 1–5 in the CC:2022
revision) with the evaluation methodology **ISO/IEC 18045** (CEM). Concepts:

| Concept | Meaning |
|---|---|
| TOE (Target of Evaluation) | The product and configuration evaluated |
| ST (Security Target) | Vendor document: TOE description, threats, assumptions, Security Functional Requirements (SFRs), Security Assurance Requirements (SARs) |
| PP (Protection Profile) | Implementation-independent requirements for a product type; an ST may claim conformance to a PP |
| cPP (collaborative PP) | PPs developed by international technical communities, recognized under CCRA |
| EAL | Predefined package of assurance requirements, EAL1–EAL7 |
| Augmentation ("+") | Extra SARs beyond the EAL, for example EAL4+ with ALC_DVS.2 and AVA_VAN.5 |
| ITSEF / CESTI | Evaluation laboratory (CESTI in France) |
| Certification body | National scheme: ANSSI (France), BSI (Germany), NLNCSA (Netherlands), NIAP (US) |

### Evaluation Assurance Levels

| EAL | Name | Typical use |
|---|---|---|
| EAL1 | Functionally tested | Rare |
| EAL2 | Structurally tested | Network devices (cPP-based) |
| EAL3 | Methodically tested and checked | Some software products |
| EAL4 | Methodically designed, tested and reviewed | Highest level for commercial products designed without CC in mind; HSMs, TPMs (EAL4+), smart card applications |
| EAL5 | Semiformally designed and tested | Smart card ICs, secure elements |
| EAL6 | Semiformally verified design and tested | Top smart card ICs (EAL6+) |
| EAL7 | Formally verified design and tested | Very rare (separation kernels, some data diodes) |

### AVA_VAN — vulnerability analysis

The EAL says how thoroughly the *design* was examined; **AVA_VAN** says what
attacker the product resists, as scored by the attack potential method:

| Component | Resistance to attacker with | Typical at |
|---|---|---|
| AVA_VAN.1 | Basic attack potential (public vulnerabilities survey) | EAL1 |
| AVA_VAN.2 | Basic | EAL2, EAL3 |
| AVA_VAN.3 | Enhanced-basic | EAL4 |
| AVA_VAN.4 | Moderate | EAL5 |
| AVA_VAN.5 | **High** | EAL6, EAL7, and as augmentation for smart cards and HSMs (EAL4+ AVA_VAN.5) |

For smart cards and similar devices, the JIL document "Application of
Attack Potential to Smartcards and Similar Devices" provides the rating
tables, and the evaluation includes penetration testing with side-channel and
fault-injection benches. EAL4+ with AVA_VAN.5 is therefore a strong claim for
a hardware device, while EAL4+ with AVA_VAN.3 is a moderate one.

### Protection Profiles relevant to this book

| PP | Scope | Typical TOEs |
|---|---|---|
| **BSI-CC-PP-0084-2014** "Security IC Platform Protection Profile with Augmentation Packages" (Eurosmart) | Secure microcontroller hardware + optional crypto library | Infineon, NXP, ST, Samsung secure ICs used in YubiKeys, smart cards, eSIMs, TPMs |
| **EN 419 221-5** "Protection Profiles for TSP Cryptographic Modules – Part 5: Cryptographic Module for Trust Services" (CEN, 2018) | HSM used by eIDAS trust service providers | Thales Luna 7, Entrust nShield 5 / XC, Utimaco u.trust CP5, Eviden Proteccio, Securosys Primus (verify each certificate) |
| **EN 419 241-2** "Trustworthy Systems Supporting Server Signing – Part 2: PP for QSCD for Server Signing" | Signature Activation Module (SAM) + HSM for remote qualified signatures | Remote signing appliances (Cryptomathic, Thales, Ascertia-based solutions, verify) |
| **EN 419 211** parts 1–6 "Protection profiles for secure signature creation device" | Local QSCD smart cards / tokens | Qualified signature smart cards and USB tokens (QSCD) |
| TCG PC Client Specific TPM PP (for TPM 2.0, Family 2.0) | TPM chips | Infineon SLB 96xx, ST ST33, Nuvoton NPCT (verify PP identifier and versions) |
| PP for Java Card System (Open / Closed configuration) | JavaCard platforms | Smart card OSes |
| FIDO-related | No CC PP widely used; FIDO certification instead | — |

### Mutual recognition

* **CCRA** (Common Criteria Recognition Arrangement, about 30+ nations):
  mutual recognition up to EAL2 + ALC_FLR, or cPP conformance.
* **SOG-IS MRA** (European): recognition up to EAL4 generally, and up to EAL7
  in the technical domains "Smart cards and similar devices" and "Hardware
  devices with security boxes". SOG-IS is being superseded by **EUCC** in the
  EU (see below).

### CC:2022 transition

CC:2022 (revision 1) restructured the standard into five parts and introduced
new concepts (exact conformance, direct rationale, modular PPs). Evaluations
against CC v3.1 Revision 5 were accepted during a transition period (verify
the closing date in the CCRA transition policy).

## France: ANSSI

The Agence nationale de la sécurité des systèmes d'information (ANSSI) runs
the French certification body and several schemes:

| Scheme | Basis | Effort | Meaning |
|---|---|---|---|
| **CSPN** (Certification de Sécurité de Premier Niveau, since 2008) | Black-box conformity and penetration test by an ANSSI-licensed CESTI, fixed duration (historically about 25–35 man-days, longer with crypto) | Weeks | First-level assurance, cost-effective; basis for "qualification élémentaire" |
| **Common Criteria certification** | ISO/IEC 15408 | Months | International recognition (SOG-IS, CCRA, EUCC) |
| **Qualification** | Certification + ANSSI-specific requirements (cryptographic review against ANSSI's cryptographic rules, sometimes source code analysis) + commitment of the vendor | Months | Formal recommendation of the French state for use by administrations and operators (OIV/OSE) |
| **Agrément** | For products protecting classified information (Diffusion Restreinte, etc.) | Long | Required for classified use |

Qualification levels:

| Level | Based on | Typical target |
|---|---|---|
| Élémentaire (QE) | CSPN | General use, low threat |
| Standard (QS) | CC EAL3+ (typically ALC_FLR.3, AVA_VAN.3) | Administration, OIV for standard threats |
| Renforcé (QR) | CC EAL4+ (with AVA_VAN.3 to AVA_VAN.5) plus ANSSI cryptographic evaluation | Highest commercial level; sensitive uses |

**Eviden (formerly Atos/Bull) Proteccio** netHSM is the reference example of a
French sovereign HSM: it has held CC EAL4+ certification and ANSSI
qualification at the *renforcé* level, and appears in the ANSSI catalog of
qualified products (verify the current certificate identifiers, versions and
validity dates on cyber.gouv.fr). ANSSI's **cryptographic rules** (Guide des
mécanismes cryptographiques, RGS Annex B1) determine which algorithms and key
sizes are acceptable in qualified products, and its PQC position (chapter 6)
will apply to future qualifications.

Related French frameworks: **RGS** (Référentiel Général de Sécurité) for
administrations' electronic exchanges, with RGS-qualified certificates and
signature devices; **SecNumCloud** qualification for cloud providers (relevant
when a cloud HSM is used under French sovereignty requirements).

## European Union regulations

### eIDAS and eIDAS 2.0 — QSCD

**Regulation (EU) No 910/2014 (eIDAS)** defines qualified electronic
signatures and seals, which require a **Qualified Signature/Seal Creation
Device (QSCD)**. Article 30 requires QSCD certification by designated bodies,
and Annex II lists the requirements (confidentiality of signature creation
data, only occurs once, protection against forgery, reliable protection by
the signatory against use by others). **Commission Implementing Decision (EU)
2016/650** set the standards presumed to satisfy Annex II (EN 419 211 for
local devices; EN 419 221-5 for certain cases of remote QSCD, verify the
exact mapping). The Commission publishes the **compiled list of certified
QSCDs**.

**eIDAS 2.0 — Regulation (EU) 2024/1183** (in force 20 May 2024) amends eIDAS:

* introduces the **European Digital Identity Wallet** (EUDI Wallet), which
  member states must offer (deadline around the end of 2026, verify);
  wallets rely on secure hardware (secure elements, eSIMs, or remote HSMs —
  the Wallet Secure Cryptographic Device, WSCD);
* extends trust services (electronic attestations of attributes, electronic
  archiving, electronic ledgers, remote QSCD management as a qualified
  service);
* implementing acts (2024–2025) specify certification of QSCDs and wallets
  (verify the implementing regulation numbers relevant to your product).

For hardware engineers: a **remote qualified signature** service uses an HSM
certified to EN 419 221-5 with a Signature Activation Module certified to
EN 419 241-2; a **local** qualified signature uses a smart card or token
certified to EN 419 211 and listed as QSCD.

### EUCC — European Common Criteria-based certification scheme

**Commission Implementing Regulation (EU) 2024/482** of 31 January 2024, under
the Cybersecurity Act (Regulation (EU) 2019/881), establishes EUCC, the first
EU-wide cybersecurity certification scheme. Key points:

| Aspect | EUCC rule |
|---|---|
| Applicability | From 27 February 2025 |
| Basis | ISO/IEC 15408 and 18045 (CC), with EU-specific state-of-the-art documents (ENISA/ECCG) |
| Assurance levels | **Substantial** (AVA_VAN.1–2) and **High** (AVA_VAN.3–5) |
| Certificate validity | Up to 5 years, renewable |
| Vulnerability handling | Mandatory vulnerability management and disclosure procedures for certificate holders; certificate may be suspended/withdrawn |
| Bodies | Accredited conformity assessment bodies (ITSEFs) authorized by national cybersecurity certification authorities |
| Transition | National SOG-IS-based CC certificates could be issued during a transition period ending 27 February 2026 (verify) and remain valid until expiry |
| Amendments | Implementing Regulation (EU) 2024/3144 amended EUCC (verify scope) |

EUCC certificates at level *high* with AVA_VAN.5 are the European equivalent of
"EAL4+/EAL5+ AVA_VAN.5" claims for smart cards and HSMs.

### Cyber Resilience Act (CRA)

**Regulation (EU) 2024/2847** sets horizontal cybersecurity requirements for
"products with digital elements" placed on the EU market:

| Milestone | Date |
|---|---|
| Entry into force | 10 December 2024 |
| Reporting of actively exploited vulnerabilities and severe incidents (Article 14) | 11 September 2026 |
| Conformity assessment bodies provisions | 11 June 2026 |
| Full application | 11 December 2027 |

Product categories relevant to this book (verify exact annex wording):

| Category | Examples from the annexes | Conformity route |
|---|---|---|
| Default | Most products | Self-assessment (module A) |
| Important — Class I (Annex III) | Identity management and privileged access hardware/software including authentication readers; password managers; PKI and certificate issuance software; boot managers; microprocessors / microcontrollers with security-related functionality | Harmonized standards or third-party assessment |
| Important — Class II (Annex III) | Tamper-resistant microprocessors and microcontrollers; firewalls; hypervisors | Third-party assessment |
| Critical (Annex IV) | **Hardware devices with security boxes** (HSMs), **smartcards or similar devices including secure elements**, smart meter gateways | May require a European cybersecurity certificate (EUCC) at assurance level *substantial* or higher, via delegated act |

Consequences: vendors of security keys and HSMs selling in the EU must
provide vulnerability handling, security updates for the support period
(at least five years unless the product's expected use is shorter),
SBOMs, and coordinated disclosure; non-updatable devices (YubiKey) must
address vulnerabilities through replacement programs or other means.

### NIS2

**Directive (EU) 2022/2555 (NIS2)**, to be transposed by member states by
17 October 2024, imposes risk-management measures on essential and important
entities. Article 21(2) includes:

* (h) "policies and procedures regarding the use of cryptography and, where
  appropriate, encryption";
* (j) "the use of multi-factor authentication or continuous authentication
  solutions, secured voice, video and text communications and secured
  emergency communication systems".

**Implementing Regulation (EU) 2024/2690** details these measures for digital
infrastructure and digital service providers (cryptographic key management,
algorithm choice, MFA). NIS2 does not mandate HSMs or security keys, but
auditors increasingly expect phishing-resistant MFA (FIDO2) for privileged
access and HSM-backed key management for critical PKI. National
transposition status varies (France: verify the status of the "résilience"
law transposing NIS2).

## PCI PTS HSM

The PCI Security Standards Council publishes **PIN Transaction Security (PTS)
HSM Modular Security Requirements** (version 3.0 in 2016, version 4.0 later,
verify current version). Payment HSMs used for PIN processing, key injection
and card issuance must be PCI PTS HSM approved (or FIPS 140-2/140-3 Level 3+
validated under PCI PIN rules). Requirements cover physical security (tamper
detection and response), logical security (sensitive services under dual
control, key block usage ANSI X9.143 / TR-31), device management through
the supply chain, and evaluation by PCI-recognized labs. Approvals are listed
on the PCI SSC website with expiry dates (Approval expiry and "usage only"
status after expiry). Examples: Thales payShield 10K, Utimaco Atalla AT1000,
Futurex Excrypt (verify current approvals).

## FIDO certification

The FIDO Alliance runs **functional certification** (interoperability
testing against conformance tools, mandatory for the FIDO Certified logo) and
**Authenticator Certification Levels** (security):

| Level | Intent (summary) | Typical implementation |
|---|---|---|
| L1 | Basic protection against remote, scalable attacks; vendor questionnaire and lab review | Software or firmware authenticators |
| L1+ | L1 with additional protections (for example for authenticators using an allowed restricted environment; verify current definition) | Software in hardened environments |
| L2 | Protection against remote attacks and software attacks on the OS; Restricted Operating Environment (TEE) | Platform authenticators in TEE |
| L2+ | L2 with additional assurance (verify) | — |
| L3 | Protection against basic physical hardware attacks; hardware-backed keys | Security keys with SE |
| L3+ | Protection against advanced physical attacks; typically requires a chip with CC certification at AVA_VAN.5 or equivalent | High-assurance security keys |

Other FIDO programs: **Biometric Component Certification** (FAR/FRR, presentation
attack detection), **FIDO Device Onboard**, and the **Metadata Service
(MDS)** through which relying parties obtain authenticator metadata,
certification level and status reports (including revocations or
"USER_KEY_PHYSICAL_COMPROMISE" notices).

Relying parties enforcing authenticator policy (for example "only FIDO L2+
authenticators") use the AAGUID from attestation and look it up in MDS.

## Other schemes worth knowing

| Scheme | Relevance |
|---|---|
| TCG TPM certification | TCG certifies TPM conformance and requires CC certification of the TPM against the TCG PP |
| NIAP (US) | US CC scheme with cPPs (no high-EAL hardware PPs) |
| BSI (Germany) | CC certification body; also Technical Guidelines (TR-03145 for CAs, TR-03109 for smart meter gateways with security modules) |
| UK NCSC | Commercial Product Assurance retired; CAPS for high-grade products |
| CNSSP-15 / CNSA | Algorithm requirements for US National Security Systems (chapter 6) |
| ISO/IEC 27001 / 27002 | Organizational ISMS; Annex A 8.24 "Use of cryptography" |
| WebTrust for CAs / ETSI EN 319 401/411/421 | Audits of CAs/QTSPs, including HSM usage (FIPS 140-2/140-3 Level 3 or CC EN 419 221-5 required for CA keys) |
| CA/Browser Forum Baseline Requirements | CA private keys in FIPS 140-2/140-3 Level 3 or CC EAL4+ HSMs; code-signing subscriber keys in hardware |

## Reading certification claims critically

| Claim | Questions to ask |
|---|---|
| "FIPS 140-3 certified" | Certificate number? Overall level and physical level? Firmware version matches? Approved mode configured? Status active? |
| "FIPS 140-2 Level 3" after September 2026 | The certificate is historical; is a FIPS 140-3 revalidation in process (MIP list)? |
| "Common Criteria EAL5+" | Is that the **chip** (PP-0084) or the **product**? Which AVA_VAN? Which ST and TOE version? |
| "EAL4+" for an HSM | Augmented with what? Conformant to EN 419 221-5? |
| "Qualified by ANSSI" | Which level (élémentaire / standard / renforcé)? Which version? Expiry? |
| "eIDAS compliant" | Listed as QSCD? For local or remote signature? |
| "FIDO certified" | Functional only, or a security level (L1–L3+)? Check MDS |
| "Quantum-safe" | Which algorithms, validated by CAVP? In FIPS-approved mode? Hybrid? (chapter 6) |

Real-world reminders:

* ROCA-affected Infineon libraries and EUCLEAK-affected ECDSA code were part
  of **CC-certified** products (chapter 4). Certification reduces risk; it
  does not eliminate vulnerabilities, especially new attack techniques.
* The **YubiKey FIPS** RNG issue (YSA-2019-02) concerned the *FIPS mode* of a
  validated module: certification of the mode does not guarantee correct
  behavior in every state (here, just after power-up).
* Certificates age: a five-year-old certificate reflects the state of the art
  of its evaluation date.

## Sources

1. NIST, FIPS 140-3, <https://csrc.nist.gov/pubs/fips/140-3/final>, consulted 2026-12-21.
2. NIST CMVP, "FIPS 140-3 Transition Effort" and validated modules search, <https://csrc.nist.gov/projects/cryptographic-module-validation-program>, consulted 2026-12-21.
3. NIST SP 800-140 to SP 800-140F, <https://csrc.nist.gov/publications/sp800>, consulted 2026-12-21.
4. NIST CAVP / ACVP and ESV programs, <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program>, <https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations>, consulted 2026-12-21.
5. ISO/IEC 19790:2012 and ISO/IEC 24759:2017, <https://www.iso.org/standard/52906.html>, consulted 2026-12-21.
6. Common Criteria Portal, CC:2022 and CEM:2022, certified products and PPs, <https://www.commoncriteriaportal.org/>, consulted 2026-12-21.
7. SOG-IS, "Mutual Recognition Agreement" and supporting documents, <https://www.sogis.eu/>, consulted 2026-12-21.
8. CEN, EN 419 221-5:2018 "Protection Profiles for TSP Cryptographic Modules – Part 5", <https://standards.cencenelec.eu/>, consulted 2026-12-21.
9. CEN, EN 419 241-2 and EN 419 211 series, <https://standards.cencenelec.eu/>, consulted 2026-12-21.
10. ANSSI, "Produits et services qualifiés" and "Certification CSPN", <https://cyber.gouv.fr/produits-services-qualifies>, consulted 2026-12-21.
11. ANSSI, "Guide des mécanismes cryptographiques" (RGS B1), <https://cyber.gouv.fr/publications/mecanismes-cryptographiques>, consulted 2026-12-21.
12. Regulation (EU) No 910/2014 (eIDAS), <https://eur-lex.europa.eu/eli/reg/2014/910/oj>, consulted 2026-12-21.
13. Regulation (EU) 2024/1183 (eIDAS 2.0), <https://eur-lex.europa.eu/eli/reg/2024/1183/oj>, consulted 2026-12-21.
14. Commission Implementing Decision (EU) 2016/650 (QSCD standards), <https://eur-lex.europa.eu/eli/dec_impl/2016/650/oj>, consulted 2026-12-21.
15. Commission Implementing Regulation (EU) 2024/482 (EUCC), <https://eur-lex.europa.eu/eli/reg_impl/2024/482/oj>, consulted 2026-12-21.
16. Regulation (EU) 2024/2847 (Cyber Resilience Act), <https://eur-lex.europa.eu/eli/reg/2024/2847/oj>, consulted 2026-12-21.
17. Directive (EU) 2022/2555 (NIS2), <https://eur-lex.europa.eu/eli/dir/2022/2555/oj>, consulted 2026-12-21.
18. Commission Implementing Regulation (EU) 2024/2690 (NIS2 technical measures), <https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj>, consulted 2026-12-21.
19. PCI Security Standards Council, "PTS HSM Modular Security Requirements" and approved devices list, <https://www.pcisecuritystandards.org/>, consulted 2026-12-21.
20. FIDO Alliance, "Authenticator Certification Levels", <https://fidoalliance.org/certification/authenticator-certification-levels/>, consulted 2026-12-21.
21. FIDO Alliance, Metadata Service (MDS3), <https://fidoalliance.org/metadata/>, consulted 2026-12-21.
22. ENISA, "EUCC scheme" resources, <https://certification.enisa.europa.eu/>, consulted 2026-12-21.
