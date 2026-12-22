# Authoring conventions — Hardware Security Keys & HSM Engineering Reference

These rules apply to every chapter under `docs/bible/`. The PDF is produced by
`python3 docs/tools/md2pdf.py bible` (see `docs/tools/md2pdf.py --help`).

## Files

* One chapter per file, named `NN-slug.md` (`NN` = two-digit order). The build
  concatenates the files listed in `docs/bible/chapters.txt`, in that order.
* Each chapter starts with exactly one level-1 heading (`# Title`) and uses
  `##` / `###` below it. Do not skip levels.
* Diagrams live in `docs/bible/diagrams/` and are prefixed with the chapter
  number (`14-ctap2-make-credential.seq`, `03-se-architecture.dot`). They are
  referenced as `![Caption](diagrams/NAME.svg)` — the build renders `.dot`
  (Graphviz) and `.seq` (see below) to SVG with the same base name.
* Index terms: one term per line in `docs/bible/index-terms.txt`. A line may
  hold aliases separated by `|` (`PKCS#11|Cryptoki`). The build links every
  term to each section whose text mentions it.

## Language and style

* US English, technical register, present tense, active voice.
* Never write a bare dollar sign in prose: pandoc reads it as TeX math. Keep
  shell variables and prompts inside fenced code blocks or inline code.
* Pipe tables only. Fenced code blocks always carry a language
  (`bash`, `c`, `python`, `text`, `ini`, `json`, `pam` is not known: use `text`).
* Callouts use blockquotes starting with a bold keyword:
  `> **Warning.** ...`, `> **Note.** ...`, `> **Security.** ...`.
* Facts that can drift (certificate numbers, prices, product availability,
  firmware versions) carry the consultation date, e.g. "(vendor data sheet,
  consulted 2026-12-21)". When a fact cannot be verified, say so explicitly
  rather than guessing ("verify against the vendor's current data sheet").
* Each chapter ends with a `## Sources` section: numbered list of the
  references used, each with title, publisher, URL and consultation date.

## Sequence diagrams (`.seq`)

```text
title: Free text
participant H "Host\nbrowser" app        # kinds: host app kernel ctrl peer
participant K "Authenticator" peer
phase : Registration
H -> K : authenticatorMakeCredential (0x01)
K -> K : wait for user presence
K --> H : attestationObject
note K : private key never leaves the SE
```

## Object / class / component diagrams (`.dot`)

Graphviz `digraph`, `rankdir=LR` or `TB`, `node [shape=record, fontname="DejaVu Sans", fontsize=10]`,
`edge [fontname="DejaVu Sans", fontsize=9]`. Use UML-like record nodes for
classes: `label="{ClassName|+attr : type\l|+method() : type\l}"`.
