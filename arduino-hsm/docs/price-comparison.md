# Price and feature comparison: YubiKey, Nitrokey and arduino-hsm

Revision 0.1, prices consulted on **2026-12-22**. All prices in EUR.

This document compares the open-source DIY key **arduino-hsm** (Arduino
Portenta H7 ABX00042 with its on-board NXP SE050C2 secure element) with the
commercial security keys sold by **Yubico** and **Nitrokey**. It is a factual
comparison, not a purchasing recommendation.

## Method

* Commercial prices come only from the vendors' official shops, consulted on
  2026-12-22:
  * Yubico: French/EU store, `https://www.yubico.com/fr/store/` and the
    product pages under `https://www.yubico.com/fr/product/`. Every price there
    is displayed as "EUR incl. VAT"; the product pages fetched individually
    also show the VAT amount (for example "incl. VAT of €11.60").
  * Nitrokey: `https://shop.nitrokey.com/`. The product pages do not use the
    word "VAT"; they state: *"The price we charge contains all duties and taxes
    so that you don't have to deal with the import procedure."* The prices are
    therefore treated as **taxes included**, as stated by the shop.
* When a price could not be read on the official shop page, it is marked
  **UNVERIFIED** with what was actually seen. No price is estimated.
* arduino-hsm figures are copied from `hardware/bom.json` and
  `hardware/cost-estimate.md` (same date, DigiKey FR and prusa3d.com, France
  VAT 20 %). They are **not** modified here.
* Shipping, customs and payment fees are excluded everywhere.
* Feature claims for commercial keys cite the vendor page where they were
  read. "Not stated" means the vendor page consulted does not mention the
  feature; it does not prove the feature is absent.

## 1. Yubico (French/EU store, EUR incl. VAT)

| Model | Price (EUR) | VAT | Source | Consulted |
|---|---:|---|---|---|
| YubiKey 5 NFC | 69.60 | incl. VAT (VAT €11.60) | https://www.yubico.com/fr/product/yubikey-5-nfc/ | 2026-12-22 |
| YubiKey 5C NFC | 69.60 | incl. VAT | https://www.yubico.com/fr/store/ (card links to /fr/product/yubikey-5c-nfc/) | 2026-12-22 |
| YubiKey 5 Nano | 81.60 | incl. VAT (VAT €13.60) | https://www.yubico.com/fr/product/yubikey-5-nano/ | 2026-12-22 |
| YubiKey 5C Nano | 81.60 | incl. VAT | https://www.yubico.com/fr/store/ (card links to /fr/product/yubikey-5c-nano/) | 2026-12-22 |
| YubiKey 5Ci | 102.00 | incl. VAT (VAT €17) | https://www.yubico.com/fr/product/yubikey-5ci/ | 2026-12-22 |
| YubiKey 5 NFC FIPS (140-3) | 105.60 | incl. VAT (VAT €17.60) | https://www.yubico.com/fr/product/yubikey-5-nfc-fips-140-3/ | 2026-12-22 |
| YubiKey 5 NFC FIPS (140-2) | 105.60 | incl. VAT | https://www.yubico.com/fr/store/ (card links to /fr/product/yubikey-5-nfc-fips-140-2/) | 2026-12-22 |
| Security Key NFC by Yubico | 34.80 | incl. VAT (VAT €5.80) | https://www.yubico.com/fr/product/security-key-nfc-by-yubico-black/ | 2026-12-22 |
| Security Key C NFC by Yubico | 34.80 | incl. VAT | https://www.yubico.com/fr/store/ (card links to /fr/product/security-key-c-nfc-by-yubico-black/) | 2026-12-22 |
| YubiKey Bio - FIDO Edition (USB-A) | 117.60 | incl. VAT (VAT €19.60) | https://www.yubico.com/fr/product/yubikey-bio/ | 2026-12-22 |
| YubiKey C Bio - FIDO Edition | 117.60 | incl. VAT | https://www.yubico.com/fr/store/ (card links to /fr/product/yubikey-c-bio/) | 2026-12-22 |
| YubiKey Bio - Multi-protocol Edition | **not listed** | n/a | Not in the 29 products of https://www.yubico.com/fr/store/. A web search indicated it is offered only through the "YubiKey as a Service" subscription (search snippet, not verified on a shop page). | 2026-12-22 |

For reference, the same store lists the YubiHSM 2 v2.4 at EUR 780 incl. VAT
and the YubiHSM 2 FIPS 140-3 v2.4 at EUR 1140 incl. VAT
(https://www.yubico.com/fr/store/, 2026-12-22). These are rack/USB HSMs, not
security keys, and are outside the scope of the matrix below.

## 2. Nitrokey (shop.nitrokey.com, EUR, "contains all duties and taxes")

| Model | Price (EUR) | Taxes | Source | Consulted |
|---|---:|---|---|---|
| Nitrokey 3A NFC | 60.00 | "contains all duties and taxes" | https://shop.nitrokey.com/shop/nk3an-nitrokey-3a-nfc-147 | 2026-12-22 |
| Nitrokey 3C NFC | 65.00 | "contains all duties and taxes" | https://shop.nitrokey.com/shop/nk3cn-nitrokey-3c-nfc-148 | 2026-12-22 |
| Nitrokey 3A Mini | 54.00 | "contains all duties and taxes" | https://shop.nitrokey.com/shop/nk3am-nitrokey-3a-mini-149 | 2026-12-22 |
| Nitrokey Passkey | 32.00 | "contains all duties and taxes" | https://shop.nitrokey.com/shop/nkpk-nitrokey-passkey-418 | 2026-12-22 |
| Nitrokey HSM 2 | 109.00 | "contains all duties and taxes" | https://shop.nitrokey.com/shop/nkhs2-nitrokey-hsm-2-7 | 2026-12-22 |
| Nitrokey Start | **UNVERIFIED** | n/a | https://shop.nitrokey.com/shop/nksa-nitrokey-start-6 shows no price and "This product is no longer available." The marketing page https://www.nitrokey.com/products/nitrokeys lists "€32" (not a shop page). | 2026-12-22 |
| Nitrokey Pro 2 | **UNVERIFIED (discontinued)** | n/a | https://shop.nitrokey.com/shop/nkpr2-nitrokey-pro-2-3 shows no price, "This product is no longer available" and "will not be developed further and we recommend Nitrokey 3 instead." The marketing page https://www.nitrokey.com/products/nitrokeys lists "€109" (not a shop page). | 2026-12-22 |

Note: on 2026-12-22 the Nitrokey 3A NFC, 3C NFC, 3A Mini, Passkey and HSM 2
pages displayed the price together with a "By inquiry only" label and a "This
combination does not exist" message from the variant selector, while also
showing an "Add to cart" button. Availability at the displayed price could not
be confirmed without placing an order.

## 3. arduino-hsm (from hardware/bom.json and hardware/cost-estimate.md)

Prices consulted 2026-12-22 on DigiKey FR and prusa3d.com. "Incl. VAT" is the
value shown by the supplier (France, 20 %). One unit, shipping excluded.

| Build | Excl. VAT | Incl. VAT |
|---|---:|---:|
| Variant A: Portenta H7 + tactile switch (required parts) | 104.98 | **125.98** |
| Variant B: Portenta H7 + capacitive touch module | 107.89 | **129.47** |
| Variant A + USB cable (W1) + Hammond box (E1) | 123.94 | **148.73** |
| Variant A + USB cable (W1) + 3D-printed case (E2, ~20 g PLA) | 115.38 | **138.45** |
| Variant B + USB cable (W1) + Hammond box (E1) | 126.85 | 152.22 |

The Portenta H7 (M1, EUR 125.59 incl. VAT on DigiKey FR) is about 99 % of
the electronics cost. Quantity breaks bring variant A to EUR 102.84 excl. VAT
at 10 units and EUR 101.05 at 25 units. Printer time, electricity, tools and
consumables are not counted. See `hardware/cost-estimate.md` for the per-item
sources.

## 4. Feature matrix

Legend: **Yes** = stated on the cited vendor page (or, for arduino-hsm,
implemented per `README.md`); **No** = vendor page states "No" or the product
clearly lacks it; **Not stated** = not mentioned on the page consulted.

### 4.1 Protocols

| Product | FIDO2 / U2F | OATH TOTP/HOTP | OpenPGP | PIV | Yubico OTP / chal-resp | HSM / PKCS#11 |
|---|---|---|---|---|---|---|
| YubiKey 5 NFC / 5C NFC [Y1] | Yes / Yes | Yes | Yes | Yes | Yes / Yes | PIV via PKCS#11 (no HSM) |
| YubiKey 5 Nano / 5C Nano [Y2] | Yes / Yes | Yes | Yes | Yes | Yes / Yes | PIV via PKCS#11 (no HSM) |
| YubiKey 5Ci [Y3] | Yes / Yes | Yes | Yes | Yes | Yes / Yes | PIV via PKCS#11 (no HSM) |
| YubiKey 5 NFC FIPS (140-3) [Y4] | Yes / Not stated in quoted list | Yes | Yes | Yes | Yubico OTP Yes / chal-resp not stated | PIV via PKCS#11 (no HSM) |
| Security Key (C) NFC [Y5] | Yes / Yes ("FIDO only") | No | No | No | No / No | No |
| YubiKey Bio - FIDO Edition [Y6] | Yes / Yes ("FIDO2/WebAuthn ... and FIDO U2F ... only") | No | No | No | No / No | No |
| Nitrokey 3A NFC / 3C NFC [N1][N2] | Yes / Yes | Yes (HOTP, TOTP, HOTP check) | Yes | Yes, firmware >= 1.8 [N7]; not listed on shop page | No / Not stated | PKCS#11 / OpenSC listed as interfaces |
| Nitrokey 3A Mini [N3] | Yes (FIDO2, U2F L1 cert.) | Yes (HOTP, TOTP) | Yes | Yes, firmware >= 1.8 [N7] | No / Not stated | Not stated on page |
| Nitrokey Passkey [N4] | Yes / Yes | No (page contrasts it with Nitrokey 3) | No | No | No / No | No |
| Nitrokey HSM 2 [N5][N8] | No | No | No | No | No | **Yes**: SmartCard-HSM, PKCS#11, CSP minidriver, JCE, OpenSC; DKEK backup, M-of-N |
| Nitrokey Start [N6] (discontinued) | Not stated | Not stated | Yes (OpenPGP Card 2 with ECC) | Not stated | No | PKCS#11 listed |
| Nitrokey Pro 2 [N9] (discontinued) | Not stated | Yes (3 HOTP, 15 TOTP, 1 HOTP check) | Yes (OpenPGP Card 3.4) | Not stated | No | PKCS#11 listed |
| **arduino-hsm** [A1] | Yes (CTAP 2.1, CTAP1/U2F) | Yes (YKOATH) | Yes (OpenPGP card 3.4.1) | Yes (SP 800-73-4 + Yubico extensions) | Yes / Yes (plus static password, HOTP slot) | PIV via OpenSC/PKCS#11; no dedicated HSM API |

### 4.2 Hardware, openness and certifications

| Product | NFC | Secure element | Open-source firmware / hardware | Certifications stated by vendor |
|---|---|---|---|---|
| YubiKey 5 NFC / 5C NFC [Y1] | Yes (ISO 14443-3 Type A) | Yubico hardware (chip not named on page) | No source published by vendor | FIDO2 L2; IP68; "AAL3: Yes, if FIPS isn't required" |
| YubiKey 5 Nano / 5C Nano [Y2] | No | as above | No source published by vendor | FIDO2 L2; IP68 |
| YubiKey 5Ci [Y3] | No (USB-C + Lightning) | as above | No source published by vendor | FIDO2 L2; IP68 |
| YubiKey 5 NFC FIPS (140-3) [Y4] | Yes | as above | No source published by vendor | **FIPS 140-3 Overall Level 2, Physical Security Level 3**; FIDO2 L2 |
| Security Key (C) NFC [Y5] | Yes | as above | No source published by vendor | FIDO2 L2; IP68 |
| YubiKey Bio - FIDO Edition [Y6] | No (USB-A only; C Bio = USB-C) | as above + fingerprint sensor | No source published by vendor | FIDO2 L2; IP68 |
| Nitrokey 3A NFC / 3C NFC [N1][N2] | Yes (SE050 usable via USB only, not via NFC) | NXP SE050 | Yes ("Nitrokey 3 is open source", Rust/Trussed); OSHwA listed | SE050: Common Criteria EAL 6+; FIDO cert. not stated on these pages |
| Nitrokey 3A Mini [N3] | No (USB-A only) | NXP SE050 | Yes; OSHwA listed | SE050: CC EAL 6+; FIDO2 Level 1 and U2F Level 1 |
| Nitrokey Passkey [N4] | No (USB-A only) | No SE; nRF52 with Secure Boot, TrustZone, PUF | Yes ("open source", Rust/Trussed); OSHwA listed | No security certification listed |
| Nitrokey HSM 2 [N5][N8] | No | NXP JCOP 4 (older units: JCOP 3 P60) | Hardware "open hardware"; SmartCard-HSM applet is not stated as open source | JCOP 4: CC EAL 6+ up to OS level (older JCOP 3: EAL 5+) |
| Nitrokey Start [N6] | No | Not stated | Open source per page; OSHwA listed | No security certification listed |
| Nitrokey Pro 2 [N9] | No | "Tamper-resistant smart card" (chip not named) | Open source per page; OSHwA listed | No security certification listed |
| **arduino-hsm** [A1][A2] | **No** | NXP SE050C2 on the Portenta H7 (closed NXP IoT applet; no custom JavaCard applets) | Yes: firmware MIT; Portenta H7 schematic published by Arduino | **None** for the device. The SE050 chip itself carries CC EAL 6+ (HW + JCOP) per NXP, which does **not** extend to the arduino-hsm firmware or assembly |

Remarks:

* Nitrokey 3 and arduino-hsm use the same secure-element family (NXP SE050).
  The difference is everything around it: firmware maturity, review, form
  factor, enclosure and certification.
* The FIPS row covers only the FIPS 140-3 product page that was fetched; the
  FIPS 140-2 variant is listed at the same price on the store page.

## 5. Analysis

### 5.1 Cost per key

Ratios are arduino-hsm price incl. VAT divided by the commercial price
(taxes included), one unit, shipping excluded.

| Commercial key (price) | A (125.98) | B (129.47) | A + cable + Hammond (148.73) | A + cable + 3D case (138.45) |
|---|---:|---:|---:|---:|
| Nitrokey Passkey (32.00) | 3.94x | 4.05x | 4.65x | 4.33x |
| Yubico Security Key NFC (34.80) | 3.62x | 3.72x | 4.27x | 3.98x |
| Nitrokey 3A Mini (54.00) | 2.33x | 2.40x | 2.75x | 2.56x |
| Nitrokey 3A NFC (60.00) | 2.10x | 2.16x | 2.48x | 2.31x |
| Nitrokey 3C NFC (65.00) | 1.94x | 1.99x | 2.29x | 2.13x |
| YubiKey 5 NFC (69.60) | 1.81x | 1.86x | 2.14x | 1.99x |
| YubiKey 5 Nano (81.60) | 1.54x | 1.59x | 1.82x | 1.70x |
| YubiKey 5Ci (102.00) | 1.24x | 1.27x | 1.46x | 1.36x |
| YubiKey 5 NFC FIPS 140-3 (105.60) | 1.19x | 1.23x | 1.41x | 1.31x |
| Nitrokey HSM 2 (109.00) | 1.16x | 1.19x | 1.36x | 1.27x |
| YubiKey Bio - FIDO Edition (117.60) | 1.07x | 1.10x | 1.26x | 1.18x |

At unit quantity, arduino-hsm costs between about 1.1x and 4.7x a commercial
key and is never cheaper. The cost is driven by the Portenta H7, a
general-purpose development module (dual-core STM32H747, Wi-Fi/BLE, high
density connectors) of which the key uses only a small part. Quantity breaks
(EUR 101.05 excl. VAT per unit at 25) do not change the picture.

The functional comparison that matters is with the multi-protocol keys
(YubiKey 5 series, Nitrokey 3). arduino-hsm implements the same protocol set
as a YubiKey 5 (FIDO2/U2F, OATH, OpenPGP, PIV, OTP slots) at 1.8x the price
of a YubiKey 5 NFC and 2.1x the price of a Nitrokey 3A NFC, without NFC and
without certification.

### 5.2 What the commercial price pays for

* **Certification and assurance.** FIDO2 L2 (Yubico), FIDO2 L1 (Nitrokey 3A
  Mini), FIPS 140-3 Overall Level 2 / Physical Level 3 (YubiKey 5 FIPS),
  Common Criteria EAL 6+ for the secure element (Nitrokey 3, Nitrokey HSM 2).
  These are the documents an auditor or a regulated customer asks for.
* **Form factor and robustness.** Keychain or nano size, IP68 (Yubico),
  sealed case, NFC for phones. arduino-hsm is a development board in a
  hobby enclosure (Hammond box or 3D print), USB only.
* **Tamper resistance of the whole device.** In a commercial key, secrets and
  logic live in a secure chip or a sealed design. In arduino-hsm, the SE050
  protects its own keys, but OATH seeds, OTP keys and PIN verifiers are kept
  in the STM32 flash (encrypted with SE050-derived keys), and the MCU, the
  I2C bus and the debug interfaces are physically exposed on the board.
* **Supply chain.** Vendor-controlled manufacturing and provisioning, an
  attestation certificate chain for FIDO, signed firmware updates (Nitrokey)
  or non-updatable firmware (Yubico). A DIY key relies on distributor stock
  and on whoever flashes it.
* **Support and lifecycle.** Documentation, vendor support, fleet
  management, replacement, vulnerability handling (security advisories).
* **Platform recognition.** Some services and MDM policies allow-list keys by
  FIDO AAGUID or metadata service entry; an uncertified DIY key has none.

### 5.3 When a DIY key makes sense

* **Learning.** Implementing CTAP2, CCID/ISO 7816, OpenPGP card and PIV end to
  end is one of the most complete ways to understand these protocols.
* **Auditing and transparency.** Every layer above the secure element
  (USB descriptors, APDU parsing, PIN logic, storage format) is readable,
  testable on the host (GoogleTest suites) and modifiable.
* **Research and testing.** Fuzzing host software, testing relying-party
  behavior with non-standard authenticators, reproducing protocol bugs,
  measuring timing, teaching side-channel or fault-injection concepts on a
  board you are allowed to break.
* **Custom applets.** Adding an application that no commercial key offers
  (a custom signing scheme on top of the SE050 primitives, an IoT
  provisioning flow, lab-specific credentials).
* **Lab and CI tooling.** A scriptable reference token for test benches,
  where certification is irrelevant.

### 5.4 When it does not

* **Production identity.** Primary credentials for real accounts, SSO,
  administrator access, code signing of released software.
* **Compliance-bound use.** Any environment requiring FIPS 140-3, Common
  Criteria, FIDO certification, NIST AAL3 with FIPS, eIDAS or similar.
  arduino-hsm has no certification and the SE050 chip certification does not
  transfer to the device.
* **Mobile and NFC use.** arduino-hsm has no NFC.
* **Cost-driven deployments.** A commercial key with a comparable protocol
  set is cheaper per unit.
* **Physical threat models.** Lost or stolen devices, evil-maid scenarios:
  an exposed development board offers far less resistance than a sealed,
  certified key.

A reasonable pattern is to use arduino-hsm next to a commercial key: the
commercial key for real credentials, arduino-hsm for development, tests and
study.

## 6. Sources

All consulted on **2026-12-22**.

Yubico (French/EU store, prices EUR incl. VAT):

* [Y0] Store listing: https://www.yubico.com/fr/store/
* [Y1] YubiKey 5 NFC: https://www.yubico.com/fr/product/yubikey-5-nfc/
* [Y2] YubiKey 5 Nano: https://www.yubico.com/fr/product/yubikey-5-nano/
* [Y3] YubiKey 5Ci: https://www.yubico.com/fr/product/yubikey-5ci/
* [Y4] YubiKey 5 NFC FIPS (140-3): https://www.yubico.com/fr/product/yubikey-5-nfc-fips-140-3/
* [Y5] Security Key NFC: https://www.yubico.com/fr/product/security-key-nfc-by-yubico-black/
* [Y6] YubiKey Bio - FIDO Edition: https://www.yubico.com/fr/product/yubikey-bio/
* Prices of 5C NFC, 5C Nano, 5 NFC FIPS 140-2, Security Key C NFC and C Bio
  were read on [Y0]; their feature rows assume the same protocol set as the
  sibling model whose page was fetched ([Y1], [Y2], [Y5], [Y6]).

Nitrokey (shop.nitrokey.com, prices EUR, "contains all duties and taxes"):

* [N0] Shop listing: https://shop.nitrokey.com/shop
* [N1] Nitrokey 3A NFC: https://shop.nitrokey.com/shop/nk3an-nitrokey-3a-nfc-147
* [N2] Nitrokey 3C NFC: https://shop.nitrokey.com/shop/nk3cn-nitrokey-3c-nfc-148
* [N3] Nitrokey 3A Mini: https://shop.nitrokey.com/shop/nk3am-nitrokey-3a-mini-149
* [N4] Nitrokey Passkey: https://shop.nitrokey.com/shop/nkpk-nitrokey-passkey-418
* [N5] Nitrokey HSM 2: https://shop.nitrokey.com/shop/nkhs2-nitrokey-hsm-2-7
* [N6] Nitrokey Start (no longer available): https://shop.nitrokey.com/shop/nksa-nitrokey-start-6
* [N7] Nitrokey PIV documentation (firmware >= 1.8): https://docs.nitrokey.com/nitrokeys/features/piv/index
* [N8] Nitrokey HSM FAQ (JCOP 4 CC EAL 6+, JCOP 3 EAL 5+, SmartCard-HSM): https://docs.nitrokey.com/nitrokeys/hsm/faq
* [N9] Nitrokey Pro 2 (no longer available): https://shop.nitrokey.com/shop/nkpr2-nitrokey-pro-2-3
* [N10] Product overview (marketing prices, not a shop page): https://www.nitrokey.com/products/nitrokeys

arduino-hsm (local files, prices consulted 2026-12-22 by the BOM author):

* [A1] `README.md` (functions, status "Not certified")
* [A2] `docs/research/hardware-facts.md` (SE050C2 facts, NXP CC EAL6+ HW+JCOP, closed IoT applet)
* [A3] `hardware/bom.json`, `hardware/cost-estimate.md` (DigiKey FR and prusa3d.com URLs per item)
