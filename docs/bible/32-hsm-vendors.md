# HSM Vendors and Product Lines

This chapter is an inventory of the hardware security module market as seen
from a GNU/Linux infrastructure: who makes what, in which form factors, for which
uses, and with which positioning. It is organized in four groups: general-purpose
HSM manufacturers, payment HSMs, sovereign and European vendors, and specialists
(secure elements, datacenter adapters, compact HSMs). Cloud services built on
these products are covered in the next chapter.

> **Warning.** Product names, ownership and certification status change every
> year in this market. Every table below reflects vendor pages consulted on
> 2026-12-21. Before procurement, verify the exact model, firmware version and
> configuration on the certificate (NIST CMVP, Common Criteria portal, ANSSI
> catalog, PCI SSC list). A certificate on a product family does not mean that
> every model or firmware is certified.

## Market structure

| Segment | What is sold | Main buyers | Dominant vendors |
|---|---|---|---|
| General-purpose (GP) HSM | Network appliances, PCIe cards, USB units; PKCS#11/JCE/CNG | PKI, code signing, database TDE, DNSSEC, blockchain custody, cloud KMS back ends | Thales, Entrust, Utimaco, Securosys, Futurex, Marvell (OEM) |
| Payment HSM | Appliances with payment command sets (PIN translation, CVV, EMV, DUKPT, key blocks per ANSI X9.143/TR-31) | Banks, processors, card issuers, acquirers | Thales payShield, Utimaco (Atalla), Futurex, Eviden Crypt2pay |
| Qualified signature / eIDAS QSCD | HSMs certified to EN 419 221-5 for remote qualified signature and seal | Qualified trust service providers | Utimaco CP5, Thales Luna (CC configurations), Entrust nShield (CC), Eviden Proteccio |
| Sovereign HSM | Products qualified by a national agency (ANSSI, BSI, NATO) | Government, defense, operators of vital importance | Eviden Proteccio, Utimaco (BSI), Securosys (Swiss) |
| Mainframe crypto | Coprocessors integrated in IBM Z and Power | Banks, insurers | IBM Crypto Express |
| Embedded secure elements and TPM | Chips soldered on boards | OEMs, IoT, PCs, servers | NXP, Infineon, Microchip, STMicroelectronics |
| Compact / USB HSM | USB devices | Small CAs, labs, edge | Yubico, Nitrokey, CardContact, Thales, Entrust |

## General-purpose HSM manufacturers

### Thales (France)

Thales acquired Gemalto in 2019; Gemalto had acquired SafeNet (deal completed in 2015); the Luna
line is SafeNet's. Thales sold nCipher (nShield) to Entrust in 2019 as a
condition of the Gemalto acquisition.

| Range | Type | Use |
|---|---|---|
| Luna Network HSM 7 (A700/A750/A790 password-authenticated, S700/S750/S790 multi-factor PED; verify model list) | 1U network appliance, partitions | Enterprise PKI, TLS offload, code signing, database keys |
| Luna 8 Network HSM | Next-generation network appliance on a new Thales platform with Thales-designed crypto processor, multiple isolated HSM instances per appliance, PQC acceleration; marketed as FIPS 140-3 compliant (verify certificate) | Multi-tenant PKI, PQC migration; backward compatible through the Luna HSM Universal Client (vendor claims) |
| Luna PCIe HSM 7 | PCIe card | Embedded in servers and appliances |
| Luna USB HSM 7 | USB portable HSM | Offline root of trust (see the USB HSM chapter) |
| Luna Backup HSM 7 | USB/network backup unit | Backup of Luna partitions |
| Luna T-Series (Luna T7) | GP HSM variant for specific markets (NIST CMVP certificate 5450 covers "Luna T7"; verify scope) | Government, regional markets |
| Luna Cloud HSM on Data Protection on Demand (DPoD) | HSM as a service | Cloud PKI, SaaS key protection |
| ProtectServer 3 (PCIe and network) | Programmable HSM (Functionality Modules in C, Java) | Custom cryptographic applications, tachograph, smart-meter systems |
| payShield 10K | Payment HSM appliance | Card payment processing |
| payShield Cloud HSM | Payment HSM as a service | Payment processing in cloud |
| CipherTrust Manager | Key management (KMS), not an HSM; can use Luna as root | Centralized key lifecycle, KMIP |

Positioning: the broadest catalog, strong in PKI and payment, Luna is the
reference HSM of many cloud providers' dedicated offerings (the former Azure
Dedicated HSM used Luna 7, AWS CloudHSM Classic used Luna).

### Entrust (USA, nShield engineering in Cambridge, UK)

| Range | Type | Use |
|---|---|---|
| nShield 5c | Network appliance (FIPS 140-3 Level 3 per vendor; verify certificate) | Enterprise PKI, code signing, cloud key management |
| nShield 5s | PCIe card | Servers, appliances |
| nShield Solo XC / Connect XC | Previous generation PCIe / network | End of sale 2025-10-31 (except Common Criteria versions), end of maintenance 2027-12-31 |
| nShield Connect / Solo CC | Common Criteria (EN 419 221-5) configurations | eIDAS qualified signature and seal |
| nShield Edge | USB HSM with integrated card reader | Offline root CA, low volume |
| nShield as a Service | Dedicated nShield HSMs hosted by Entrust | Cloud-hosted HSM with customer control |
| CodeSafe | SDK to run custom code inside nShield | Protecting application logic with keys |
| KeyControl | Key management / KMS, vault | VMware, KMIP, secrets |

Key characteristics: **Security World** architecture (application keys are blobs
on host disk encrypted under the world key, administrator and operator card
sets), firmware 13.8.0 (2025-08-22) brought ML-KEM, ML-DSA and SLH-DSA validated
by NIST CAVP on nShield 5. The XC generation is being replaced by nShield 5.

### Utimaco (Germany)

Utimaco (Aachen) owns the CryptoServer heritage and acquired the Atalla
payment HSM line and ESKM from Micro Focus in November 2018.

| Range | Type | Use |
|---|---|---|
| u.trust General Purpose HSM Se-Series | PCIe and network (LAN) models (vendor names such as Se12, Se52, Se500, Se1000 differ by performance; verify) | Enterprise GP HSM, PKI, database |
| u.trust General Purpose HSM CSe-Series | Tamper-responsive, battery-backed models for high-security and harsh environments | Government, defense, critical infrastructure |
| CryptoServer CP5 | HSM certified for eIDAS remote qualified signature (QSCD, EN 419 221-5) | Qualified trust service providers, remote signing |
| u.trust Anchor | Newer platform for qualified trust services and multi-tenant isolation (verify positioning and certification) | Trust service providers |
| Atalla AT1000 | Payment HSM (Atalla heritage) | Banking, card processing |
| Utimaco Payment HSM / SecurityServer | Payment command sets on CryptoServer hardware | Payment and banking |
| Enterprise Secure Key Manager (ESKM) | KMIP key manager | Storage encryption, KMIP clients |
| GP HSM as a Service, Payment HSM as a Service | Hosted HSM services; Payment HSMaaS offered natively in the IBM Cloud catalog since 2025 | Cloud deployments |
| u.trust GP HSM Simulator | Software simulator of the GP HSM (free download after registration; verify licensing) | Development and CI |

Positioning: European general-purpose leader with German BSI and Common Criteria
heritage, strong in qualified signatures (eIDAS) and payment since Atalla.

### Securosys (Switzerland)

| Range | Type | Use |
|---|---|---|
| Primus X-Series (X2) | High-performance network HSM | Banks, PKI, blockchain custody |
| Primus E-Series (E2) | Entry/mid network HSM | Enterprise |
| Primus CyberVault X2 / E2 | Primus variants with the VaultContainers platform (Securosys-provided containers) | Integrated services inside the HSM |
| Primus HSM CyberVault Server | Model that accepts custom container images running in a separate subsystem, talking to partitions over the normal APIs (JCE) inside the HSM | Custom applications co-located with keys |
| Securosys CloudHSM | HSM as a service | Cloud |
| Transaction Security Broker (TSB), VaultCode | Policy-enforced transaction approval, custom JAR execution | Digital asset custody, multi-approval |

Positioning: Swiss vendor (originally developed for the Swiss interbank
clearing system SIC), strong in digital assets and multi-authorization workflows.
VaultContainers appeared in firmware 3.3.2.

### Futurex (USA)

| Range | Type | Use |
|---|---|---|
| Excrypt (Excrypt SSP Enterprise, Excrypt Plus; verify current model names) | GP and payment HSM appliances | Payment processing, PKI, tokenization |
| Excrypt payment HSM configurations | Payment command sets | Issuing, acquiring |
| Vectera Plus | GP HSM (verify) | Enterprise encryption |
| CryptoHub | Platform combining HSM, key management and services | Consolidated enterprise crypto |
| VirtuCrypt | Cloud HSM and key management service | Cloud payment and GP |
| KMES Series 3, Guardian Series 3 | Key management and HSM fleet management | Remote key loading, device management |

Positioning: Texas-based vendor, strong in payment and in "crypto platform"
consolidation; few public Linux developer resources.

### Crypto4A (Canada)

| Range | Type | Use |
|---|---|---|
| QxHSM | HSM platform built around the QASM cryptographic module | PQC-ready PKI, code signing, government |
| QxHSM blade enclosures | Single-module desktop, 3-module 1U and 10-module 3U blade enclosures | Density, isolation per tenant |
| QASM module | Core module, NIST CMVP certificate 5497, FIPS 140-3 Level 3, active, sunset 2031-08-18 (validated August 2026) | Includes NIST PQC algorithms per vendor |

Positioning: post-quantum first, crypto-agile firmware. Check which enclosure and
firmware the certificate covers.

### Other general-purpose and alternative vendors

| Vendor (country) | Product | Remarks |
|---|---|---|
| Nitrokey (Germany) | NetHSM | Open-source network HSM with REST API and PKCS#11 module; not FIPS/CC certified (verify) |
| Fortanix (USA) | Data Security Manager (DSM), DSM SaaS | "Software-defined HSM" based on Intel SGX enclaves, FIPS 140-2 Level 3 appliance (verify) |
| Kryptus (Brazil) | kNET HSM | Brazilian ICP-Brasil market |
| Realsec (Spain) | Cryptosec | Spanish market, CC certified models (verify) |
| Ultra Intelligence and Communications (UK) | Keyper | Historical DNSSEC and PKI HSM (verify current status) |
| Unbound / Coinbase, Sepior / Blockdaemon | MPC key management | Not HSMs: threshold cryptography replacing the single device |

## Payment HSMs

| Vendor | Product | Notes |
|---|---|---|
| Thales | payShield 10K, payShield Cloud HSM | Market leader; host command set inherited from the RG/HSM 8000 lineage |
| Utimaco | Atalla AT1000, Utimaco Payment HSM, Payment HSMaaS (IBM Cloud) | Atalla command set (the first network payment HSM vendor) |
| Futurex | Excrypt payment configurations, VirtuCrypt | Payment and remote key loading |
| Eviden | Trustway Crypt2pay | French payment HSM |
| Entrust | nShield is GP; payment use through partners (verify) | Not a payment HSM vendor in the PCI PTS HSM sense |

Payment HSMs are certified to **PCI PTS HSM** (PCI Security Standards Council)
in addition to, or instead of, FIPS 140. Their command sets are proprietary and
the PKCS#11 interface, when present, is secondary.

## Sovereign and European vendors

### Eviden / Atos (France)

Eviden was the brand of the Atos group's technology products business. Several
product pages now appear again under atos.net; check the current brand.

| Range | Type | Use |
|---|---|---|
| Trustway Proteccio NetHSM | Network HSM made in France; Common Criteria EAL4+ and ANSSI "reinforced qualification" (qualification renforcée), the highest of the three ANSSI qualification levels | French government, operators of vital importance, eIDAS, NATO SECRET and EU RESTRICTED approvals per vendor |
| Trustway Proteccio OEM | HSM board for appliance makers | Building a qualified appliance |
| Trustway Crypt2pay | Payment HSM | French banking |
| Trustway HSMaaS (PQC) | Sovereign HSM as a service based on Proteccio, with post-quantum algorithms (launched 2024-10-08) | Sovereign cloud |

Evidence (consulted 2026-12-21): ANSSI decision 2024/1778 grants the
qualification to "TRUSTWAY PROTECCIO" submitted by Bull SAS, referencing
certification report ANSSI-CC-2024/13 (2024-07-02); a later certification report
ANSSI-CC-2025/09 (2025-03-31) covers TrustWay Proteccio V194/X194. The vendor
claims Proteccio is the only HSM with ANSSI reinforced qualification; verify on
the ANSSI qualified product catalog.

### IDEMIA (France)

| Range | Type | Use |
|---|---|---|
| IDEMIA Sphere HSM | HSM built on a scalable "farm" of secure elements (each a tamper-resistant microcontroller) instead of a single cryptographic processor; capacity grows by adding secure elements; engineered and pre-configured in France; vendor claims about 50 W typical consumption and post-quantum readiness | Launched 2025-09-30 by IDEMIA Secure Transactions as the second component of the "IDEMIA Sphere" cybersecurity suite (after the Sphere Cryptographic Library); on-premises or cloud deployment |
| Sphere HSM in the cloud | Hosted variant (the author's draft calls it "Sphere HSM Cloud"; verify the commercial name) | Sovereign cloud |

No FIPS 140-3, Common Criteria or ANSSI certificate for Sphere HSM was found on
2026-12-21: verify certification status before any regulated use.

Ownership (consulted 2026-12-21): IDEMIA Group (owned by Advent International)
sold IDEMIA Smart Identity to IN Groupe (completed 2025-07-01); a sale of the
Public Security division to Amadeus was reported in the press but not confirmed
by an IDEMIA press release found by the author. **IDEMIA Secure Transactions
(payments and connectivity) remained within the group**; the author's draft
statement that IDEMIA Secure Transactions changes ownership was not confirmed.

### IBM (USA)

| Range | Type | Use |
|---|---|---|
| Crypto Express 8S (CEX8S) | PCIe coprocessor feature for IBM z16 (and LinuxONE Emperor 4), based on the IBM 4770 | Mainframe crypto: CCA, EP11 (PKCS#11), accelerator modes |
| Crypto Express 7S (CEX7S) | For z15, based on the IBM 4769 | Same |
| Crypto Express 6S (CEX6S) | For z14, based on the IBM 4768 | Same |
| IBM 4770 / 4769 PCIe Cryptographic Coprocessor | Tamper-responding PCIe HSM, FIPS 140-2 Level 4 lineage (verify per model) | IBM Z, IBM Power (4769 on Power servers; verify feature codes) |
| Hyper Protect Crypto Services | IBM Cloud key management with "keep your own key" on FIPS 140-2 Level 4 hardware | Cloud |

On Linux on IBM Z, the `zcrypt` kernel driver, `lszcrypt`, `openCryptoki` with
the EP11 and CCA tokens give PKCS#11 access to Crypto Express adapters.

## Specialists

| Vendor (country) | Products | Type | Use |
|---|---|---|---|
| Yubico (Sweden/USA) | YubiHSM 2, YubiHSM 2 FIPS | Compact USB HSM | Small CA, signing, edge |
| Nitrokey (Germany) | Nitrokey HSM 2, NetHSM | USB HSM, open network HSM | Labs, SMEs |
| CardContact (Germany) | SmartCard-HSM | Card/USB/MicroSD HSM | PKI, remote key management |
| Marvell (USA) | LiquidSecurity, LiquidSecurity 2 PCIe adapters (heritage: Cavium) | High-density datacenter HSM adapters, partitioned | Cloud providers: Google Cloud HSM uses LiquidSecurity CNL3560 models (NIST certificate 4399); also reported in other hyperscaler services (verify per provider) |
| Microchip (USA) | ATECC608A/B CryptoAuthentication, TA100, Trust Platform (TrustFLEX, TrustGO, TrustCUSTOM pre-provisioned parts) | Secure element over I2C | IoT identity, TLS client auth, accessory authentication |
| Infineon (Germany) | OPTIGA TPM (SLB 967x family), OPTIGA Trust M, OPTIGA Authenticate, SECORA/SLE secure controllers | TPM 2.0, secure elements | PCs, servers, IoT, smart cards |
| NXP (Netherlands) | EdgeLock SE050, SE051, SE052 (verify), A5000, legacy A71CH | Secure element over I2C with Plug & Trust middleware | IoT, open-hardware HSM projects |
| STMicroelectronics (France/Italy) | STSAFE-A, STSAFE-TPM | Secure element, TPM | IoT, PCs |
| Swissbit (Switzerland/Germany) | iShield Key (FIDO), secure storage, fiscal TSE | Security keys and secure flash | Authentication, fiscalization |
| Zymbit, SEALSQ (WISeKey) VaultIC | Security modules for SBCs, secure elements | Embedded | Edge devices |

## Positioning map

| Vendor | Strength | Weakness for a Linux shop |
|---|---|---|
| Thales Luna | Breadth, PKI ecosystem, cloud presence, Luna 8 PQC | Proprietary client, licensing per partition |
| Entrust nShield | Security World flexibility, CodeSafe, PQC on nShield 5 | Card set logistics, migration from XC |
| Utimaco | eIDAS QSCD, payment, simulator for developers | Product naming changes often |
| Securosys | Multi-authorization, containers inside HSM, Swiss jurisdiction | Smaller ecosystem |
| Futurex | Payment, consolidation | Less public documentation |
| Crypto4A | PQC FIPS 140-3 L3 module | Young ecosystem |
| Eviden Proteccio | ANSSI reinforced qualification, made in France | Availability outside France, documentation access |
| IBM Crypto Express | Level 4 lineage, mainframe integration | Tied to IBM Z / Power |
| Yubico / Nitrokey / CardContact | Price, open host software | Performance, HA, certification (except YubiHSM 2 FIPS) |
| Marvell | Density, partitioning | Sold mostly to OEMs and clouds |

## Global synthesis

| Vendor | Country | Main range | Specialty |
|---|---|---|---|
| Thales | France | Luna (Network, PCIe, USB, Luna 8), payShield, ProtectServer, DPoD | General purpose, payment |
| Entrust | USA (nShield R&D in UK) | nShield 5c/5s, Edge, nShield as a Service | PKI, enterprise |
| Utimaco | Germany | u.trust GP HSM Se/CSe, CryptoServer CP5, Atalla AT1000 | General purpose, eIDAS, payment |
| Securosys | Switzerland | Primus X/E, CyberVault | PKI, digital assets |
| Futurex | USA | Excrypt, CryptoHub, VirtuCrypt | General purpose, payment |
| Eviden (Atos) | France | Trustway Proteccio, Crypt2pay | Sovereign HSM (ANSSI) |
| IDEMIA | France | Sphere HSM | Distributed HSM (farm of secure elements) |
| IBM | USA | Crypto Express 8S/7S, 4770/4769 | Mainframe |
| Crypto4A | Canada | QxHSM | Post-quantum |
| Yubico | Sweden / USA | YubiHSM 2 | Compact HSM |
| Nitrokey | Germany | Nitrokey HSM 2, NetHSM | Open source, compact |
| CardContact | Germany | SmartCard-HSM | Smart-card based HSM |
| Marvell | USA | LiquidSecurity | Datacenter / cloud OEM |
| Microchip | USA | ATECC608, TA100 | IoT secure element |
| Infineon | Germany | OPTIGA TPM, OPTIGA Trust M | TPM, secure element |
| NXP | Netherlands | EdgeLock SE050/SE051 | Secure element |

## Sources

1. Thales, "Luna Network HSM", https://cpl.thalesgroup.com/encryption/hardware-security-modules/network-hsms , consulted 2026-12-21.
2. Thales, "Luna 8: Thales builds cryptographic security for the AI and PQC age" (newsroom), https://cpl.thalesgroup.com/about-us/newsroom/luna-8-thales-builds-cryptographic-security-ai-pqc-age , consulted 2026-12-21.
3. Thales, "Luna 8 Network HSM product brief", https://cpl.thalesgroup.com/sites/default/files/content/product_briefs/luna-8-network-hsm-pb.pdf , consulted 2026-12-21.
4. Thales, "payShield 10K", https://cpl.thalesgroup.com/encryption/hardware-security-modules/payment-hsms/payshield-10k , consulted 2026-12-21.
5. Entrust, "nShield HSMs", https://www.entrust.com/products/hsm , consulted 2026-12-21.
6. Entrust, "nShield XC migration", https://www.entrust.com/products/hsm/nshield-xc-migration , consulted 2026-12-21.
7. Entrust, "nShield 5 HSMs post-quantum algorithm support now CAVP certified", https://www.entrust.com/blog/2025/09/entrust-nshield-5-hsms-post-quantum-algorithm-support-now-cavp-certified , consulted 2026-12-21.
8. Utimaco, "Hardware Security Modules", https://utimaco.com/products/categories/general-purpose-solutions , consulted 2026-12-21.
9. Utimaco, "Utimaco completes acquisition of Atalla product line from Micro Focus" (2018), https://utimaco.com/news/press-releases/utimaco-completes-acquisition-atalla-product-line-micro-focus , consulted 2026-12-21.
10. Utimaco, "Utimaco's Payment HSMaaS available on IBM Cloud" (2025-04-30), https://utimaco.com/news/press-releases/utimacos-payment-hsmaas-available-ibm-cloud-facilitate-payment-transactions , consulted 2026-12-21.
11. Securosys, "Primus HSM product line" and "VaultContainers overview", https://docs.securosys.com/primus-hsm/Overview/product_line and https://docs.securosys.com/vaultcontainers/overview , consulted 2026-12-21.
12. Futurex, product catalog, https://www.futurex.com/products , consulted 2026-12-21.
13. NIST CMVP, Certificate 5497 (Crypto4A QASM), https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5497 , consulted 2026-12-21.
14. Eviden, "Trustway Proteccio NetHSM" data sheet, https://eviden.com/wp-content/uploads/2024/03/Eviden-Trustway_Proteccio_NetHSM_EN.pdf , consulted 2026-12-21.
15. ANSSI, qualification decision 2024/1778 (Trustway Proteccio), https://cyber.gouv.fr/sites/default/files/decisions-qualifications/2024_1778_np.pdf , consulted 2026-12-21.
16. ANSSI, certification report ANSSI-CC-2025/09, https://www.commoncriteriaportal.org/nfs/ccpfiles/files/epfiles/ANSSI-CC-2025_09fr.pdf , consulted 2026-12-21.
17. Eviden, "Eviden launches PQC HSMaaS" (2024-10-08), https://eviden.com/insights/press-releases/eviden-launches-pqc-hsmaas-a-eu-sovereign-post-quantum-cryptography-hardware-security-module-as-a-service/ , consulted 2026-12-21.
18. IDEMIA, "IDEMIA completes the sale of IDEMIA Smart Identity to IN Groupe" (2025-07-01), https://www.idemia.com/news/idemia-completes-sale-idemia-smart-identity-groupe-2025-07-01 , consulted 2026-12-21.
19. IDEMIA, "IDEMIA Secure Transactions enters the 1.2B hardware security module market" (2025-09-30), https://www.idemia.com/press-release/idemia-secure-transactions-enters-12b-hardware-security-module-market-revolutionary-sovereign-and-energy-efficient-solution-2025-09-30 , consulted 2026-12-21.
27. IDEMIA, "Hardware Security Module (HSM)", https://www.idemia.com/hardware-security-module-hsm , consulted 2026-12-21.
28. IDEMIA, "IDEMIA Secure Transactions turns one" (2025-02-04), https://www.idemia.com/press-release/idemia-secure-transactions-turns-one-shaping-future-payments-and-connectivity-2025-02-04 , consulted 2026-12-21.
20. IBM, "Crypto Express adapters" (IBM Z documentation), https://www.ibm.com/docs/en/linux-on-systems?topic=hardware-crypto-express-adapters , consulted 2026-12-21.
21. IBM, "Hyper Protect Crypto Services", https://www.ibm.com/products/hyper-protect-crypto , consulted 2026-12-21.
22. Google Cloud, "Cloud HSM architecture", https://cloud.google.com/docs/security/cloud-hsm-architecture , consulted 2026-12-21.
23. Microchip, "ATECC608B", https://www.microchip.com/en-us/product/atecc608b , consulted 2026-12-21.
24. Infineon, "OPTIGA Trust M", https://www.infineon.com/optiga-trust-m , consulted 2026-12-21.
25. NXP, "EdgeLock SE050", https://www.nxp.com/products/SE050 , consulted 2026-12-21.
26. Nitrokey, "NetHSM", https://www.nitrokey.com/products/nethsm , consulted 2026-12-21.
