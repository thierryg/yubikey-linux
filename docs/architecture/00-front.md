---
title: "yubikey-linux — Architecture"
subtitle: "Design, components, data flows and extension points of the security key configurator"
date: "Version 1.0.0 — 2026-12-21"
lang: en-US
pdf: yubikey-linux-Architecture.pdf
footer: "yubikey-linux 1.0.0 — Architecture (2026-12-21)"
---

# About This Document {.unnumbered}

This document describes the internal architecture of **yubikey-linux** 1.0.0,
a configurator for hardware security keys, smart cards, TPM chips and USB
HSMs on GNU/Linux. The tool ships a command-line interface, a Qt graphical
interface, a system-tray icon and a local HTTP API, all built on one
standard-library-only Python core located in `src/yubikey_linux/`.

## Scope

The document covers what the code of version 1.0.0 actually does:

* the layering of the package and the responsibility of every module;
* the design patterns used and why they were chosen;
* the data model (devices, capabilities, usages, plans, journal entries,
  audit findings) and the JSON data files that drive it;
* the main data flows, shown as sequence diagrams: device identification,
  hot-plug monitoring, applying a usage with rollback, an audit run, a GUI
  wizard, an API request and the installation;
* the security design of the tool itself (threat model, privilege model,
  secret handling, lock-out prevention) and its known limitations;
* the extension points (providers, usages, audit checks, languages,
  distribution families) and the test strategy.

It does not teach the underlying technologies (FIDO2, PIV, OpenPGP card,
PAM, PKCS#11...). Those are covered by the companion reference
*Hardware Security Keys and HSMs* (`docs/bible/`). End-user procedures are
in `docs/user-guide/`, and the machine-readable HTTP API specification is
`docs/api/openapi.yaml`.

## Audience

* **Contributors** who add a device provider, a usage, an audit check or a
  translation, or who fix a bug: chapters 2 to 7 and 13.
* **Packagers and administrators** who deploy the tool on a fleet:
  chapters 1, 4, 11 and 12.
* **Security reviewers** who need to know what the tool may change on a
  host and how it protects secrets: chapters 3, 6, 9 and 12.

## Reading guide

| Chapter | Content |
|---|---|
| 1. Overview | Goals, quality attributes, system context, layers, repository layout, runtime processes |
| 2. Design patterns | Every pattern used, with the classes that implement it and short excerpts |
| 3. Core services | Errors, capabilities, command runner, events, files, managed blocks, transactions, journal, settings, logging |
| 4. System integration | Distribution and desktop detection, package managers, dependency catalog, udev, services, privileges, autostart |
| 5. Devices | Device model, sysfs and HID parsing, knowledge base, identification chain, providers, advisories, inventory, hot plug, TPM |
| 6. Usages | Usage framework and the catalogue of the 29 usages, with deep dives on PAM, OpenPGP, SSH, Git, WireGuard, Ansible and hardening |
| 7. Audit | The security dashboard: model, scoring, the 54 checks |
| 8. Front ends | CLI, terminal wizard, Qt GUI (MVVM), tray |
| 9. Local API | Routes, authentication, request hardening, systemd unit |
| 10. Internationalization | Translator, language detection, catalogs |
| 11. Installation | `install.sh`, `uninstall.sh`, manifest, Docker validation bench |
| 12. Security | Threat model of the tool, privileges, secrets, residual risks |
| 13. Extending and testing | How to add components; test strategy and build targets |

## Conventions

* Module paths are relative to `src/yubikey_linux/` unless stated otherwise:
  `core/transaction.py` means `src/yubikey_linux/core/transaction.py`.
* Class diagrams use UML-like boxes: name, attributes, operations. A hollow
  arrow means inheritance, a diamond composition, a dashed arrow a
  dependency or a creation.
* In sequence diagrams solid arrows are calls or commands, dashed arrows are
  returns or events, and a full-width band names a phase.
* Callouts: **Note** adds context, **Warning** marks a behavior that can
  surprise an operator, **Security** marks a security-relevant property or
  limitation, **Limitation** marks something version 1.0.0 does not do.
* "Root plan" means a plan containing at least one change flagged
  `requires_root`; "interactive plan" means a plan containing at least one
  command change flagged `interactive` (it needs a terminal for a PIN,
  a touch or a password prompt).
* Exact identifiers (usage ids, check ids, option names, file paths) are
  written in `monospace` and are the values the code uses.
