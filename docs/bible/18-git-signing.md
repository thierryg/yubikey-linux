# Signing Git Commits and Tags with Hardware Keys

Git identifies authors by free-text `user.name` and `user.email` fields that
anyone can set to anything. A cryptographic signature on commits and tags is
the only thing that ties a change to a key, and a hardware token is the only
practical way to make sure that key cannot be copied from a compromised laptop
or CI runner. This chapter covers the three signature formats Git supports
(OpenPGP, SSH, X.509), how each one connects to a token, configuration at
global, per-repository and per-directory scope, how GitHub and GitLab display
verification, release signing, and the classic failures (`gpg failed to sign
the data`, missing pinentry, unknown signers).

## What a Git signature covers

A commit object is a small text document:

```text
tree 9c2f1d4e5b...
parent 1a7e0b33c2...
author Alice Martin <alice@example.org> 1766300000 +0100
committer Alice Martin <alice@example.org> 1766300000 +0100
gpgsig -----BEGIN SSH SIGNATURE-----
 U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAg...
 -----END SSH SIGNATURE-----

Fix buffer length check in parser
```

When signing, Git builds the object **without** the `gpgsig` header, passes
it to the signing program, and inserts the armored signature as a multi-line
`gpgsig` header (continuation lines start with a space). For annotated tags,
the signature is appended to the end of the tag message instead. Consequences:

* The signature covers the tree ID, parent IDs, author, committer and message.
  It covers file contents **transitively** through the tree hash, i.e. through
  SHA-1 for classic repositories. Git uses a collision-detecting SHA-1
  (`sha1collisiondetection`, since Git 2.13) which blocks the known SHAttered
  style attacks; repositories created with `--object-format=sha256` avoid SHA-1
  entirely but have limited forge support (verify current GitHub/GitLab
  support).
* Rewriting history (rebase, amend, cherry-pick, `filter-repo`) creates new
  objects: every rewritten commit must be re-signed, and with a hardware key
  that means one touch per commit.
* A signature says "the holder of this key produced this object". It does not
  say that the author field is true; forges check that the key belongs to the
  account that owns the committer e-mail address.

![Git signature back-ends and the programs they call](diagrams/18-git-signing-backends.svg)

## Choosing a format

| Format | `gpg.format` | Program | Token options | Forge support | Notes |
|---|---|---|---|---|---|
| OpenPGP | `openpgp` (default) | `gpg` | OpenPGP card SIG key (YubiKey, Nitrokey, Gnuk) | GitHub, GitLab, Gitea/Forgejo, Bitbucket | mature, web of trust optional; GnuPG stack complexity |
| SSH | `ssh` (Git 2.34+, Nov 2021) | `ssh-keygen -Y sign` | `ed25519-sk`/`ecdsa-sk` FIDO key, PIV key via agent | GitHub (2022), GitLab (15.7+), Gitea/Forgejo | simplest; same key as SSH auth possible but a separate signing key is cleaner |
| X.509 (CMS) | `x509` | `gpgsm`, `smimesign`, `gitsign` | PIV certificate via gpgsm/scdaemon; Sigstore keyless | GitHub (S/MIME, chaining to a trusted CA), GitLab (instance trust store) | fits enterprises with an existing PKI |

## OpenPGP (GnuPG) signing

### Prerequisites

The OpenPGP card holds a signing subkey (chapter 13). Check that GnuPG sees
the card and the secret-key stub:

```bash
gpg --card-status
gpg -K --keyid-format long
# sec#  ed25519/0x3AA5C34371567BD2 2025-01-10 [C]           <- '#': master key offline
# ssb>  ed25519/0x8F1C2B0D9E7A6C51 2025-01-10 [S]           <- '>': stub, key on card
# ssb>  cv25519/0x4B2E9F70A1D3C688 2025-01-10 [E]
# ssb>  ed25519/0xD60A3E2B8C1F4975 2025-01-10 [A]
```

### Configuration

```bash
git config --global user.signingkey 0x8F1C2B0D9E7A6C51!
git config --global commit.gpgsign true
git config --global tag.gpgSign true
git config --global gpg.program gpg          # gpg2 on old distributions
```

The trailing `!` forces GnuPG to use exactly that subkey instead of
selecting the newest signing-capable subkey of the certificate; omit it to let
GnuPG choose. Equivalent `~/.gitconfig`:

```ini
[user]
    name = Alice Martin
    email = alice@example.org
    signingkey = 0x8F1C2B0D9E7A6C51!
[commit]
    gpgsign = true
[tag]
    gpgSign = true
[gpg]
    program = gpg
```

`tag.gpgSign` (Git 2.23+) signs every annotated tag; `tag.forceSignAnnotated`
is an older, weaker variant. `push.gpgSign` (`true`, `false`, `if-asked`)
signs *push certificates*, an optional protocol feature that the receiving
server must enable (`receive.certNonceSeed`); most forges do not use it.

### Daily use

```bash
git commit -S -m "message"         # explicit, when commit.gpgsign is false
git commit -S0x8F1C2B0D9E7A6C51! -m "with an explicit key"
git commit --no-gpg-sign -m "WIP"  # override commit.gpgsign once
git tag -s v1.4.0 -m "Release 1.4.0"
git tag -u 0x8F1C2B0D9E7A6C51! v1.4.0 -m "Release 1.4.0"
```

With an OpenPGP card, the first signature asks for PW1 (user PIN) through
pinentry; gpg-agent caches the card's verified state until the card is
removed or the agent restarts (the OpenPGP card's *signature PIN* can be set
to "valid for one signature only" with `forcesig` in `gpg --card-edit`, in
which case every commit asks the PIN). If the card has a touch policy on the
signature key (`ykman openpgp keys set-touch sig on`), every commit also needs
a touch. A 30-commit rebase then means 30 touches: use `cached` touch policy
(15 s reuse, YubiKey-specific), or squash the branch first so that only the
final commits need a signature.

### Verifying locally

```bash
git log --show-signature -3
git verify-commit HEAD
git verify-tag v1.4.0
git log --format='%h %G? %GS %GK %s' -10
git merge --verify-signatures feature-branch   # refuse to merge unsigned/untrusted tips
```

The `%G?` placeholder:

| Code | Meaning |
|---|---|
| `G` | good signature, valid (trusted) key |
| `U` | good signature, unknown validity (key not certified in your web of trust) |
| `X` | good signature that has expired |
| `Y` | good signature made by an expired key |
| `R` | good signature made by a revoked key |
| `B` | bad signature |
| `E` | signature cannot be checked (missing public key) |
| `N` | no signature |

Local verification needs the signer's public key in your keyring; for a team,
distribute keys through a WKD (Web Key Directory) or a repository of
`.asc` files and set `gpg.minTrustLevel` (Git 2.26+) to choose which trust
level counts as acceptable for `--verify-signatures`.

## SSH signing

### Configuration

```bash
# Dedicated FIDO signing key (separate from the login key)
ssh-keygen -t ed25519-sk -O resident -O application=ssh:git-signing \
  -O verify-required -C "alice git signing yk-primary" -f ~/.ssh/id_git_sk

git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_git_sk.pub
git config --global commit.gpgsign true
git config --global tag.gpgSign true
git config --global gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers
```

`user.signingKey` may be the path of the private key, the path of the public
key (the private part is then found in ssh-agent, or next to it), or a literal
public key written as `key::ssh-ed25519 AAAA...`. With a key stored only in
an agent (gpg-agent's AUT key, a PIV key loaded with `ssh-add -s`), use the
literal form or `gpg.ssh.defaultKeyCommand = ssh-add -L` (Git takes the first
key the command prints). Prefer absolute paths if your Git version does not
expand `~` in this setting (verify with `GIT_TRACE=1`).

Signing calls:

```bash
ssh-keygen -Y sign -n git -f /home/alice/.ssh/id_git_sk.pub -U   # -U: key in agent
```

with the commit payload on standard input. The SSHSIG format (OpenSSH
`PROTOCOL.sshsig`) signs a blob containing the magic string `SSHSIG`, the
**namespace** (`git`), a reserved field, the hash algorithm (`sha512`) and
the hash of the payload. The namespace prevents a signature produced for Git
from being replayed as, say, a file signature in another context.

![Signing a commit with an SSH security key](diagrams/18-git-ssh-sign.svg)

### The allowed signers file

Verification needs to know which keys are trusted for which identities:

```text
# ~/.config/git/allowed_signers
# principals                options                    key
alice@example.org           namespaces="git"           sk-ssh-ed25519@openssh.com AAAAGnNr... alice yk-primary
alice@example.org           namespaces="git"           sk-ssh-ed25519@openssh.com AAAAGnNr... alice yk-backup
bob@example.org,bob@corp    namespaces="git",valid-after="20260101"  ssh-ed25519 AAAAC3... bob
*@corp.example              cert-authority,namespaces="git"          ssh-ed25519 AAAAC3... corp ssh ca
```

Git passes the committer e-mail as the principal. Options from
`ssh-keygen(1)` "ALLOWED SIGNERS": `namespaces=`, `valid-after=`,
`valid-before=`, `cert-authority` (accept certificates signed by this CA
whose principals match). Optional revocation list:
`gpg.ssh.revocationFile` (a KRL or a list of public keys).

Commit the file to the repository (for example `.gitsigners`) and point
`gpg.ssh.allowedSignersFile` at it per repository for a project-wide trust
list; protect it with code owners, since editing it is equivalent to
granting signing trust.

### Verifying

```bash
git log --show-signature -1
# Good "git" signature for alice@example.org with ED25519-SK key SHA256:...
git verify-commit HEAD
# Manual verification of an arbitrary file signature
ssh-keygen -Y verify -f allowed_signers -I alice@example.org -n file -s data.sig < data
```

Without `gpg.ssh.allowedSignersFile`, `git log --show-signature` reports
`error: gpg.ssh.allowedSignersFile needs to be configured and exist for ssh
signature verification` and shows `%G?` = `E`. A key that verifies but is not
listed gives `No principal matched` and `U`.

### SSH signing with PIV or an OpenPGP card

Any key that ssh-agent (or gpg-agent with `enable-ssh-support`) exposes can
sign:

```bash
ssh-add -s /usr/lib/x86_64-linux-gnu/libykcs11.so       # PIV 9a or 9c key into ssh-agent
git config --global user.signingkey "key::$(ssh-add -L | head -1)"
```

The shell expansion happens in the command above, not in Git: the stored value
is the literal public key. The same pattern works for the OpenPGP AUT key
exposed by gpg-agent; however, using the OpenPGP **SIG** key through OpenPGP
signatures is the more natural choice in that setup.

## X.509 signing

### gpgsm with a PIV card

GnuPG's `gpgsm` produces CMS (S/MIME) signatures. Since GnuPG 2.3, scdaemon
supports PIV cards (YubiKey PIV applet included), so a certificate in PIV slot
9c can sign commits (verify the PIV support level of your GnuPG version; 2.2.x
had partial support).

```bash
gpgsm --learn-card                     # import the certificates from the card
gpgsm --list-secret-keys               # note the ID or fingerprint
git config --global gpg.format x509
git config --global gpg.x509.program gpgsm
git config --global user.signingkey 0x1A2B3C4D   # gpgsm key ID or fingerprint
```

gpgsm verifies the certificate chain against its trust list
(`~/.gnupg/trustlist.txt` plus the system CAs), so the issuing CA must be
trusted locally. CRL checking goes through `dirmngr`; disable with
`gpgsm --disable-crl-checks` only for testing.

### smimesign

`smimesign` is GitHub's S/MIME signing tool that uses the operating system's
certificate store (Keychain on macOS, the certificate store on Windows). It is
primarily a macOS/Windows tool; on Linux, gpgsm is the usual X.509 path
(verify current Linux support of smimesign before relying on it).

### gitsign and Sigstore (keyless)

`gitsign` (Sigstore project) implements keyless signing: at each signature it
obtains a short-lived (about 10 minutes) X.509 certificate from the Fulcio CA
after an OIDC login (Google, GitHub, Microsoft, or a corporate IdP), signs, and
records the signature in the Rekor transparency log.

```bash
git config --local gpg.x509.program gitsign
git config --local gpg.format x509
git config --local commit.gpgsign true
git commit -m "signed with gitsign"        # opens a browser for OIDC login
gitsign verify --certificate-identity=alice@example.org \
  --certificate-oidc-issuer=https://accounts.google.com HEAD
```

Where does the hardware key come in? In the OIDC login: if the identity
provider requires a FIDO2/WebAuthn passkey (chapter 14), the signature
ultimately depends on the hardware authenticator, without any long-lived
signing key existing at all. GitHub does not mark gitsign signatures as
"Verified" (the Fulcio root is not in its trust store); verification happens
with `gitsign verify` or in CI policy (verify current forge behavior).

| Aspect | Long-lived key on a token | gitsign keyless |
|---|---|---|
| Key lifetime | years | minutes |
| Revocation | needed (revocation cert, KRL, CRL) | not needed; transparency log for audit |
| Offline signing | yes | no (needs Fulcio, Rekor, IdP) |
| Privacy | key ID only | e-mail recorded in a public log (public Sigstore instance) |
| Hardware dependency | the token signs | the token authenticates the OIDC login |

## Scope: global, per-repository, per-directory

Git reads configuration from system (`/etc/gitconfig`), global
(`~/.gitconfig` or `~/.config/git/config`) and local (`.git/config`) files,
the most specific winning. Per-repository:

```bash
cd ~/src/project
git config --local user.email alice@corp.example
git config --local user.signingkey 0x8F1C2B0D9E7A6C51!
```

Per directory tree with conditional includes (Git 2.13+):

```ini
# ~/.gitconfig
[includeIf "gitdir:~/work/"]
    path = ~/.config/git/work.inc
[includeIf "gitdir:~/oss/"]
    path = ~/.config/git/oss.inc
```

```ini
# ~/.config/git/work.inc
[user]
    email = alice@corp.example
    signingkey = /home/alice/.ssh/id_git_sk.pub
[gpg]
    format = ssh
[gpg "ssh"]
    allowedSignersFile = /home/alice/.config/git/allowed_signers
[commit]
    gpgsign = true
```

`git config --show-origin --get-all user.signingkey` reveals which file set
the active value.

## GitHub and GitLab verification

| Forge | Formats | Where to register the key | Verification rule (summary) |
|---|---|---|---|
| GitHub | GPG, SSH, S/MIME (X.509) | Settings → SSH and GPG keys; for SSH choose key type **Signing Key** (separate from authentication keys) | the signature verifies with a key on the account; for GPG the key's UID e-mail and the committer e-mail must be verified addresses of the account; S/MIME certificates must chain to a CA GitHub trusts |
| GitLab | GPG, SSH (15.7+), X.509 | User settings → GPG keys / SSH keys (usage type *Authentication & Signing* or *Signing*) | committer e-mail must match a verified e-mail of the user; X.509 chains to the instance's trust store |
| Gitea / Forgejo | GPG, SSH | user settings; SSH keys need a verification token signature | e-mail match |

GitHub's **vigilant mode** marks every unsigned commit attributed to you as
*Unverified*, which makes forged authorship visible. Both forges offer branch
protection that requires signed commits ("Require signed commits" on GitHub,
push rules "Reject unsigned commits" in GitLab Premium; verify tier
availability). Commits created through the web UI are signed by the forge's
own key (GitHub's `web-flow` key), which forges show as verified.

> **Note.** Forge verification is evaluated with the keys registered **today**.
> Deleting a key from the account can turn historical commits from
> *Verified* to *Unverified* (GitHub has introduced persistent verification
> records to mitigate this; verify current behavior). Keep expired or rotated
> keys registered, or rely on your own `allowed_signers` history.

Register the public part:

```bash
gpg --armor --export 0x3AA5C34371567BD2       # paste into GitHub/GitLab GPG keys
cat ~/.ssh/id_git_sk.pub                       # paste as a Signing Key
gh ssh-key add ~/.ssh/id_git_sk.pub --type signing --title "yk-primary git"
gh gpg-key add pubkey.asc
```

## Signing releases

A release is a signed annotated tag plus, ideally, signed artifacts:

```bash
git tag -s v1.4.0 -m "project 1.4.0"
git push origin v1.4.0

git archive --format=tar --prefix=project-1.4.0/ v1.4.0 | gzip -n > project-1.4.0.tar.gz
sha256sum project-1.4.0.tar.gz > SHA256SUMS
gpg --armor --detach-sign --local-user 0x8F1C2B0D9E7A6C51! SHA256SUMS      # SHA256SUMS.asc
# or with SSH
ssh-keygen -Y sign -n file -f ~/.ssh/id_git_sk.pub SHA256SUMS               # SHA256SUMS.sig
```

`gzip -n` omits the timestamp so the archive is reproducible from the tag.
Do not sign tarballs generated by the forge on the fly; their bytes are not
guaranteed stable. Users verify with:

```bash
git verify-tag v1.4.0
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS
ssh-keygen -Y verify -f allowed_signers -I alice@example.org -n file -s SHA256SUMS.sig < SHA256SUMS
```

Chapter 21 extends this to package signing (APT/RPM), container images
(cosign), and why fully automated CI pipelines need a network HSM or a signing
service rather than a USB key.

### Keys for a team

| Practice | Rationale |
|---|---|
| One signing key per person per token, two tokens each | loss of one token does not block work; both public keys registered |
| Separate release key (ideally on a token kept by release managers, or in an HSM) | release trust is distinct from day-to-day commit trust |
| Expiry on OpenPGP subkeys (1–2 years), extended from the offline master | limits damage; extension does not need new tokens |
| Publish keys (WKD, repository `KEYS` file, `allowed_signers`) | verifiers need a trust anchor independent of the forge |
| Require signed commits on protected branches | prevents unsigned merges |

## Troubleshooting

### Generic method

```bash
GIT_TRACE=1 git commit --allow-empty -m test     # shows the exact gpg/ssh-keygen command
echo test | gpg --clearsign                      # does gpg work outside Git?
echo test | ssh-keygen -Y sign -n git -f ~/.ssh/id_git_sk.pub
```

If the stand-alone command fails, the problem is GnuPG/OpenSSH, not Git.

### Common failures

| Message / symptom | Cause | Fix |
|---|---|---|
| `error: gpg failed to sign the data` / `fatal: failed to write commit object` | generic: run the stand-alone test to see the real error | see rows below |
| `gpg: signing failed: Inappropriate ioctl for device` | pinentry-curses has no TTY | `export GPG_TTY=$(tty)` in the shell rc; `gpg-connect-agent updatestartuptty /bye` |
| PIN prompt never appears in an IDE or GUI Git client | pinentry-tty/curses chosen; client has no terminal | `pinentry-program /usr/bin/pinentry-gnome3` (or `-qt`) in `gpg-agent.conf`, then `gpgconf --kill gpg-agent` |
| `gpg: signing failed: No secret key` | card not inserted, stubs missing, wrong `user.signingkey` | `gpg --card-status` to recreate stubs; check key ID |
| `gpg: signing failed: Card error` / `No such device` | scdaemon cannot access the card (pcscd conflict) | `gpgconf --kill scdaemon`; `disable-ccid` or `pcsc-shared` in `scdaemon.conf` (chapter 13) |
| `gpg: skipped "...": Unusable secret key` | subkey expired | extend expiry with the offline master key, re-export public key |
| Git uses `gpg` 1.x | old `gpg.program` | set `gpg.program gpg2` or the full path |
| `error: Load key "...": invalid format` (SSH) | `user.signingkey` points to an `sk` stub with old OpenSSH, or a PIV `.pub` without the key in the agent | update OpenSSH; `ssh-add -s` the module |
| `No private key found for public key` (SSH) | `.pub` given but the private key is neither next to it nor in the agent | `ssh-add` the key or point to the private stub |
| `Couldn't sign message: device not found` (SSH) | FIDO key unplugged, or hidraw permission | plug in; udev `uaccess` (chapter 14) |
| `gpg.ssh.allowedSignersFile needs to be configured` | verification without trust file | configure it |
| Forge shows *Unverified* | committer e-mail not a verified address on the account; key registered as authentication-only; S/MIME CA not trusted; gitsign | check account settings; for SSH add as Signing Key |
| IDE commits unsigned | IDE uses its own Git or ignores `commit.gpgsign`, or an IDE-specific GnuPG home | configure the IDE to use system Git; check that it did not rewrite `~/.gnupg` (chapter 13) |
| Every commit asks for touch during rebase | per-signature touch is by design | accept, use `cached` touch policy (YubiKey OpenPGP), or sign only final commits on a squash |

### Pinentry choices

| Environment | `pinentry-program` |
|---|---|
| GNOME | `/usr/bin/pinentry-gnome3` |
| KDE | `/usr/bin/pinentry-qt` |
| Terminal only / SSH session | `/usr/bin/pinentry-curses` (needs `GPG_TTY`) or `pinentry-tty` |
| Scripted (no prompt) | `allow-loopback-pinentry` + `gpg --pinentry-mode loopback` (weakens isolation; avoid for card PINs) |

## Security notes

> **Security.** A signature proves possession of a key, not code review. Pair
> signed commits with protected branches and mandatory review. Conversely, an
> attacker with access to your unlocked laptop and your plugged-in token can
> still sign; touch policies (`sig` touch on OpenPGP, `sk` keys' mandatory
> touch, `verify-required`) turn silent signing into a visible event.

* Do not reuse the SSH **authentication** key as the signing key if you can
  avoid it: different namespaces prevent cross-protocol replay, but separate
  keys give separate revocation and separate policies.
* Store the `allowed_signers` file and OpenPGP public keys in version control
  with review; whoever edits them controls trust.
* Expired OpenPGP keys keep verifying old commits (`Y`/`X` codes); revoked keys
  (`R`) should prompt an investigation of what they signed after compromise.

## Sources

1. git-config(1) — `gpg.*`, `user.signingKey`, `commit.gpgSign`, `tag.gpgSign`, Git project, https://git-scm.com/docs/git-config (consulted 2026-12-21).
2. Git 2.34 release notes (SSH signing), Git project, https://github.com/git/git/blob/master/Documentation/RelNotes/2.34.0.txt (consulted 2026-12-21).
3. git-log(1) pretty formats (`%G?`, `%GS`, `%GK`), Git project, https://git-scm.com/docs/pretty-formats (consulted 2026-12-21).
4. Pro Git, 2nd ed., §7.4 "Signing Your Work", S. Chacon and B. Straub, https://git-scm.com/book/en/v2/Git-Tools-Signing-Your-Work (consulted 2026-12-21).
5. PROTOCOL.sshsig — SSH signature format, OpenSSH portable, https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig (consulted 2026-12-21).
6. ssh-keygen(1) "ALLOWED SIGNERS", OpenBSD, https://man.openbsd.org/ssh-keygen#ALLOWED_SIGNERS (consulted 2026-12-21).
7. About commit signature verification, GitHub Docs, https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification (consulted 2026-12-21).
8. Signed commits, GitLab Docs, https://docs.gitlab.com/user/project/repository/signed_commits/ (consulted 2026-12-21).
9. gitsign — keyless Git signing with Sigstore, Sigstore project, https://github.com/sigstore/gitsign (consulted 2026-12-21).
10. smimesign, GitHub, https://github.com/github/smimesign (consulted 2026-12-21).
11. GnuPG manual — gpgsm, GnuPG, https://www.gnupg.org/documentation/manuals/gnupg/Invoking-GPGSM.html (consulted 2026-12-21).
12. Using your YubiKey with OpenPGP / Git signing, Yubico Support, https://support.yubico.com/hc/en-us/articles/360013790259 (consulted 2026-12-21).
