---
title: "Hardware Security Keys and HSMs"
subtitle: "An engineering reference: history, theory, hardware, Linux integration, vendors and cybersecurity practice"
date: "Edition 1.0 — 2026-12-21"
lang: en-US
pdf: HSM-Engineering-Reference.pdf
footer: "Hardware Security Keys and HSMs — Engineering Reference (2026-12-21)"
---

# About This Edition {.unnumbered}

This book is the reference companion of the **yubikey-linux** configurator. It
explains, from first principles to operational runbooks, the hardware that
protects keys — smart cards, security keys, Trusted Platform Modules, USB,
PCIe, network and cloud Hardware Security Modules — and how a Linux engineer
uses that hardware to secure logins, remote access, code, disks, networks,
secrets pipelines and whole fleets.

## Audience

Linux system engineers, security engineers and DevSecOps practitioners who
already know the command line and want a single, sourced document covering
both the *why* (threat models, cryptography, certifications, attacks) and the
*how* (PAM stacks, OpenSSH, GnuPG, PKCS#11, LUKS2, TPM 2.0, VPNs, CI/CD).

## How the book is organized

| Part | Chapters | Content |
|---|---|---|
| I — Foundations | 1 – 8 | History, terminology, hardware architecture, physical attacks, cryptography, post-quantum, key lifecycle, certifications |
| II — Linux integration | 10 – 24 | PC/SC and CCID, PKCS#11 and OpenSSL 3, PIV and PKI, OpenPGP card, FIDO2/WebAuthn, OTP, PAM, SSH, Git signing, LUKS2, VPN and 802.1X, DevOps and Kubernetes, TPM 2.0, system hardening and the security dashboard, DevSecOps secrets |
| III — Hardware landscape | 30 – 36 | USB HSMs, security keys, HSM vendors and product lines, cloud HSM and KMS, choosing an HSM, reference architectures, designing an open-hardware device |
| Appendices | — | Supported hardware (generated from the configurator's knowledge base), glossary, bibliography, reference links, index |

Chapter numbers follow the source file names, so a gap (9, 25–29) is
intentional: it leaves room for future chapters without renumbering the
cross-references ("see Chapter 17").

## Conventions

* `monospace` marks commands, files, options and protocol fields; shell
  listings show the prompt only when the privilege level matters.
* Callouts: **Warning** (risk of lock-out or data loss), **Security**
  (a decision with security impact), **Note** (background).
* Every chapter ends with its **Sources**: each reference carries the date it
  was consulted. Facts that drift — prices, certificate numbers, product
  availability, firmware versions — are dated in place; always re-check them
  against the vendor's current documentation before a purchase or an audit.
* When a fact could not be verified from a primary source, the text says so
  explicitly rather than guessing. In particular, no pin-out or electrical
  compatibility is given for hardware that has not been checked against its
  data sheet.

## Relation to the configurator

The procedures in Part II are implemented by the `yubikey-linux` tool
(`yubikey-linux usages` lists them; `yubikey-linux usage plan ID` shows the
exact changes before anything is applied, and every change can be reverted).
The supported-hardware appendix is generated from the same knowledge base the
tool uses to identify devices.

## License

Text and diagrams are distributed under the MIT license, like the software.
Trademarks belong to their owners; their use is descriptive only.
