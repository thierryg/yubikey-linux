# DevOps, CI/CD and Kubernetes: Signing and Operator Authentication

Software supply-chain security rests on two questions: *who produced this
artifact* (signatures, provenance) and *who is allowed to change production*
(operator authentication). Hardware keys answer both for humans. For
machines — CI runners and controllers that must sign hundreds of artifacts a
day without anyone touching a button — a USB token is the wrong tool, and
this chapter explains what to use instead: signing services backed by
network HSMs or cloud KMS, Sigstore keyless signing, and HSM-backed secret
managers such as HashiCorp Vault.

Related chapters: OpenPGP cards (13), FIDO2/WebAuthn (14), SSH (17), Git
signing (18), PKCS#11 (11).

## Where hardware keys fit in a delivery pipeline

![Interactive vs automated signing architectures](diagrams/21-signing-architectures.svg)

| Stage | Actor | Recommended key holder | Why |
|---|---|---|---|
| Commit and tag signing | Developer | YubiKey (OpenPGP, SSH sk key) | Personal accountability, touch = intent |
| Release tag / release manifest | Release manager | YubiKey, offline master key | Low volume, high value |
| Package repository metadata (APT/YUM) | Release process | Card for small projects; HSM / signing service at scale | Every publish re-signs metadata |
| Container images, Helm charts, SBOMs | CI | Sigstore keyless, cloud KMS, network HSM | Volume, automation |
| Infrastructure changes (kubectl, Terraform, Ansible) | Operator | FIDO2 via IdP (OIDC + WebAuthn), SSH sk keys | Phishing-resistant admin access |
| Secret manager root of trust | Vault / OpenBao | HSM (PKCS#11 seal) or cloud KMS | Unattended restarts |

## Signing Debian packages and APT repositories

### Package-level signatures

APT **does not verify signatures inside `.deb` files**; it verifies the
repository metadata, which carries hashes of every package. Package-level
signatures exist but are rarely enforced:

| Tool | Status | Mechanism |
|---|---|---|
| `dpkg-sig` | Removed from recent Debian releases (verify for your release) | `_gpgbuilder` member added to the `ar` archive |
| `debsigs` / `debsig-verify` | Maintained | `_gpgorigin` member; verification only if a policy exists in `/etc/debsig/policies/` |
| `debsign` | Maintained | Signs `.dsc` and `.changes` for **source uploads** (clearsigned) |

```bash
# debsigs: sign with the OpenPGP card (gpg-agent prompts for PIN + touch)
debsigs --sign=origin -k 0xA1B2C3D4E5F60718 mypkg_1.0-1_amd64.deb
# Source upload signing
debsign -k0xA1B2C3D4E5F60718 mypkg_1.0-1_amd64.changes
```

### Repository signing (the part that matters)

An APT repository publishes `dists/SUITE/Release` (hashes of the `Packages`
indexes), plus either a detached `Release.gpg` or a clearsigned `InRelease`.
Signing is one or two OpenPGP signatures per suite per publish.

Manually:

```bash
cd repo/dists/stable
apt-ftparchive release . > Release
gpg --default-key 0xA1B2C3D4E5F60718 --clearsign -o InRelease Release
gpg --default-key 0xA1B2C3D4E5F60718 -abs -o Release.gpg Release
```

With **reprepro** (uses GPGME, hence gpg-agent and the card):

```text
# conf/distributions
Origin: Corp
Label: Corp internal
Codename: bookworm
Architectures: amd64 arm64 source
Components: main
SignWith: 0xA1B2C3D4E5F60718
```

```bash
reprepro -b /srv/apt includedeb bookworm mypkg_1.0-1_amd64.deb
# card asks for touch (if UIF sig is on) for each suite exported
```

With **aptly**, use the external `gpg2` provider (the `internal` provider
reads key files and cannot use a card):

```bash
aptly publish snapshot -gpg-provider=gpg2 -gpg-key=0xA1B2C3D4E5F60718 \
      -distribution=bookworm corp-2026-12-21
```

Client configuration (deb822 format, key pinned to this source only, no
global trust):

```text
# /etc/apt/sources.list.d/corp.sources
Types: deb
URIs: https://apt.corp.example/
Suites: bookworm
Components: main
Signed-By: /usr/share/keyrings/corp-archive.gpg
```

```bash
gpg --export 0xA1B2C3D4E5F60718 | sudo tee /usr/share/keyrings/corp-archive.gpg >/dev/null
```

> **Security.** Avoid `apt-key` and `/etc/apt/trusted.gpg.d/`: keys placed
> there are trusted for *every* repository. `Signed-By` scopes the key to one
> source. `apt-key` is deprecated and removed in recent APT releases.

### Key design for repository signing

* **Primary key offline** (certification only), **signing subkey on the card**.
  The primary fingerprint stays stable across subkey rotations, but
  `Signed-By` points to a public key *file*: a new subkey must reach clients
  (for example through an updated `corp-archive-keyring` package) before the
  repository is signed with it.
* Set an expiry date on the subkey; extend it with the offline primary.
* Touch policy: `cached` (15 s, YubiKey 5) avoids one touch per signature when
  reprepro signs several suites.
* For high volume, move metadata signing to a signing service or to an HSM
  exposed through a GnuPG-compatible path (e.g. a dedicated signing host with
  a smart card that is always connected — still a single point of failure).

## Signing RPM packages and YUM/DNF repositories

RPM embeds an OpenPGP signature header in each package; DNF verifies it
(`gpgcheck=1`) and optionally the repository metadata (`repo_gpgcheck=1`).

```bash
# ~/.rpmmacros
cat >> ~/.rpmmacros <<'EOF'
%_gpg_name Corp Release Signing <release@corp.example>
%_gpg_path %(echo $HOME)/.gnupg
EOF
rpmsign --addsign mypkg-1.0-1.el9.x86_64.rpm      # == rpm --addsign
rpm -qpi mypkg-1.0-1.el9.x86_64.rpm | grep Signature
rpm --import RPM-GPG-KEY-corp
rpm -K mypkg-1.0-1.el9.x86_64.rpm                 # digests signatures OK
```

`rpmsign` invokes `gpg` through the `%__gpg_sign_cmd` macro, so the card works
transparently through gpg-agent. RHEL 9+ and recent Fedora use the
Sequoia-based OpenPGP backend (`rpm-sequoia`), which rejects SHA-1-based
signatures and weak keys: use RSA 3072/4096 or Ed25519 (verify Ed25519
acceptance for the target RHEL minor release; RSA is the safe choice for
old clients).

Repository metadata:

```bash
createrepo_c /srv/yum/el9/x86_64
gpg --detach-sign --armor /srv/yum/el9/x86_64/repodata/repomd.xml
# creates repomd.xml.asc
```

```ini
# /etc/yum.repos.d/corp.repo
[corp]
name=Corp internal
baseurl=https://yum.corp.example/el9/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://yum.corp.example/RPM-GPG-KEY-corp
```

## Container images, OCI artifacts and Helm

### cosign with a PIV key (YubiKey)

cosign has hardware support behind build tags: `pivkey` (direct PIV via
libpcsclite) and `pkcs11key` (any PKCS#11 module). Sigstore publishes
binaries built with these tags (named like
`cosign-linux-pivkey-pkcs11key-amd64`; verify on the release page).

```bash
# Initialize PIV slot 9C with a new key (resets management key / PIN prompts)
cosign piv-tool generate-key --random-management-key=true
cosign piv-tool attestation              # prints the slot attestation chain
cosign public-key --sk > cosign.pub

cosign sign --sk registry.corp.example/app@sha256:4b1e...   # PIN + touch
cosign verify --key cosign.pub registry.corp.example/app@sha256:4b1e...
```

### cosign with any PKCS#11 token or HSM

```bash
MOD=/usr/lib/x86_64-linux-gnu/libykcs11.so
cosign pkcs11-tool list-tokens --module-path "$MOD"
cosign pkcs11-tool list-keys-uris --module-path "$MOD" --slot-id 0 --pin 123456
# -> pkcs11:token=YubiKey%20PIV%20%2312345678;slot-id=0;id=%02;object=Private%20key%20for%20Digital%20Signature?module-path=/usr/lib/x86_64-linux-gnu/libykcs11.so&pin-value=123456
cosign sign --key 'pkcs11:token=YubiKey%20PIV%20%2312345678;slot-id=0;id=%02?module-path=/usr/lib/x86_64-linux-gnu/libykcs11.so' \
            registry.corp.example/app@sha256:4b1e...
```

If `pin-value` is omitted, cosign prompts. The same URI form works with a
network HSM's PKCS#11 library (Thales Luna, Entrust nShield, Utimaco) or with
`yubihsm_pkcs11.so`, which is how a CI signing host can use an HSM.

### cosign with a cloud KMS

```bash
cosign generate-key-pair --kms awskms:///alias/cosign-release
cosign sign --key awskms:///alias/cosign-release registry.corp.example/app@sha256:4b1e...
# Other schemes: gcpkms://projects/P/locations/L/keyRings/R/cryptoKeys/K
#                azurekms://VAULT.vault.azure.net/KEY
#                hashivault://KEYNAME   (Vault transit engine)
```

### Sigstore keyless signing

Keyless signing removes long-lived keys entirely: the CI job proves its
**workload identity** with an OIDC token, Fulcio issues a certificate valid
for about ten minutes binding an ephemeral key to that identity, and the
signature is recorded in the **Rekor** transparency log so it remains
verifiable after the certificate expires.

![Sigstore keyless signing flow](diagrams/21-cosign-keyless.svg)

```yaml
# GitHub Actions job excerpt
permissions:
  id-token: write
  packages: write
steps:
  - uses: sigstore/cosign-installer@v3
  - run: cosign sign --yes ghcr.io/corp/app@${{ steps.build.outputs.digest }}
```

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/corp/app/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/corp/app@sha256:4b1e...
# GitLab CI: issuer https://gitlab.com, identity = project path + ref
```

Hardware keys still play a role: the **humans** who can push to the release
branch or approve the workflow authenticate with FIDO2 to the forge
(GitHub/GitLab), and the policy verifies the *workflow identity*, which is
only as trustworthy as the branch protection behind it.

Private Sigstore deployments (Fulcio + Rekor + TUF root on-premises) can keep
the Fulcio CA key in an HSM through PKCS#11 (verify the current Fulcio
`--ca` options for `pkcs11ca`).

### Blobs, SBOMs and attestations

```bash
cosign sign-blob --bundle app.tar.gz.sigstore.json app.tar.gz
cosign verify-blob --bundle app.tar.gz.sigstore.json \
   --certificate-identity release@corp.example \
   --certificate-oidc-issuer https://idp.corp.example app.tar.gz
cosign attest --predicate sbom.spdx.json --type spdxjson \
   registry.corp.example/app@sha256:4b1e...
```

### Enforcing signatures in Kubernetes

Signing is useless if nothing verifies. Admission controllers check image
signatures at deploy time:

| Controller | Policy language | Notes |
|---|---|---|
| Sigstore policy-controller | `ClusterImagePolicy` CRD | Keys, keyless identities, attestations |
| Kyverno | `verifyImages` rules | Cosign and Notation signatures |
| OPA Gatekeeper + Ratify | Rego + Ratify verifiers | Notation and cosign |
| Connaisseur | YAML | Lightweight |

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: { name: require-signed-images }
spec:
  validationFailureAction: Enforce
  rules:
    - name: verify-cosign
      match: { any: [ { resources: { kinds: [Pod] } } ] }
      verifyImages:
        - imageReferences: ["registry.corp.example/*"]
          attestors:
            - entries:
                - keys:
                    publicKeys: |-
                      -----BEGIN PUBLIC KEY-----
                      MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
                      -----END PUBLIC KEY-----
```

### Helm charts

Classic Helm provenance (`helm package --sign`) uses a Go OpenPGP library
that reads a **legacy secret keyring file** (`--keyring ~/.gnupg/secring.gpg`).
A card-resident key cannot be exported as secret material, so Helm's built-in
signing **cannot use an OpenPGP card**. Options:

* push charts to an **OCI registry** (`helm push chart.tgz oci://...`) and
  sign the chart artifact with cosign (any of the backends above);
* use a plugin that shells out to `gpg` (e.g. the community `helm-gpg`
  plugin — verify maintenance status) so gpg-agent and the card are used;
* sign the `.prov` content with a separate, software key held by the signing
  service.

Verification: `helm verify chart.tgz` / `helm install --verify` for `.prov`
files; `cosign verify` for OCI charts.

### Notation (Notary Project)

`notation` signs OCI artifacts with X.509 certificates and stores signatures
as OCI referrers. Keys are provided by **plugins** (AWS Signer, Azure Key
Vault, HashiCorp Vault; community PKCS#11 plugins exist — verify maturity).
Use it when the organization standardizes on X.509 trust policies rather than
Sigstore.

## Operator authentication

### kubectl with OIDC and WebAuthn

kubectl has no native PKCS#11 support: client certificates must be PEM data
in the kubeconfig or returned by an exec plugin, so the private key ends up in
memory or on disk. The robust pattern is **OIDC**, with the identity
provider (Keycloak, Dex in front of an IdP, Okta, Entra ID, Authentik)
requiring **WebAuthn** (FIDO2 security key, passkey) at login.

API server configuration (flags; Kubernetes also offers the structured
`AuthenticationConfiguration` file via `--authentication-config`, beta in
1.30 — verify GA status for your version):

```text
--oidc-issuer-url=https://idp.corp.example/realms/ops
--oidc-client-id=kubernetes
--oidc-username-claim=email
--oidc-groups-claim=groups
```

Client side with **kubelogin** (`kubectl oidc-login`, int128/kubelogin):

```yaml
users:
- name: alice-oidc
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: kubectl
      args:
        - oidc-login
        - get-token
        - --oidc-issuer-url=https://idp.corp.example/realms/ops
        - --oidc-client-id=kubernetes
        - --oidc-extra-scope=groups
      interactiveMode: IfAvailable
```

The browser opens, the IdP asks for the security key (touch + PIN), and
kubelogin caches the ID token until expiry (keep it short: 15–60 minutes).
RBAC binds the `groups` claim to roles. In Keycloak, configure a
"WebAuthn Passwordless" or "WebAuthn" required action and set the
authentication flow so that the ops realm cannot fall back to OTP or
password.

Related tools: **Pinniped** (federates IdPs across clusters), **Teleport**
(short-lived certificates after WebAuthn login, per-session MFA for
`kubectl exec`), cloud-provider IAM with hardware MFA.

### Ansible

Ansible reaches hosts over SSH (chapter 17), so hardware keys apply
directly. Practical points:

* **FIDO2 sk keys require one touch per new SSH connection.** Ansible opens
  many connections; enable multiplexing so the touch happens once per host:

```ini
# ansible.cfg
[ssh_connection]
ssh_args = -o ControlMaster=auto -o ControlPersist=60s
pipelining = True
```

* For large inventories, a touch per host is still impractical. Options: a
  gpg-agent SSH key with UIF `cached` (one touch per 15 s), a PIV key with
  touch policy `cached`, an sk key created with `-O no-touch-required` (the
  server must allow it with the `no-touch-required` authorized_keys option),
  or a bastion that issues short-lived SSH certificates after one WebAuthn
  login.
* **ansible-vault** passwords can be decrypted by the card on demand:

```bash
#!/bin/sh
# ~/.ansible/vault-pass.sh  (chmod 700)  — referenced by vault_password_file
exec gpg --batch --quiet --decrypt "$HOME/.ansible/vault-pass.gpg"
```

```ini
[defaults]
vault_password_file = ~/.ansible/vault-pass.sh
```

### Terraform / OpenTofu

Terraform authenticates to providers with their own credentials. Hardware
keys protect those credentials:

* **Cloud MFA with OATH on the YubiKey**: `aws-vault` supports
  `--prompt=ykman`, which reads the TOTP code from the YubiKey OATH applet
  (touch if configured) to obtain an STS session. AWS IAM also accepts FIDO2
  security keys for console sign-in (not for API/CLI MFA — verify current
  AWS support).
* **Secrets in variables / state**: encrypt with **SOPS** using a PGP
  fingerprint whose subkey is on the card, or `age-plugin-yubikey`
  recipients; decryption happens on the operator's machine.

```bash
sops --encrypt --pgp A1B2C3D4E5F60718A1B2C3D4E5F60718A1B2C3D4 secrets.yaml > secrets.enc.yaml
sops --decrypt secrets.enc.yaml    # gpg-agent -> card PIN/touch
```

* **State encryption**: OpenTofu (1.7+) encrypts state client-side with key
  providers (PBKDF2 passphrase, AWS KMS, GCP KMS, OpenBao). A cloud KMS key
  protected by IAM + hardware MFA is the usual production choice.

## Why a USB token does not fit fully automated CI

| Constraint | USB token (YubiKey, OpenPGP card) | What CI needs |
|---|---|---|
| Presence | Touch / PIN per operation by design | No human in the loop |
| Attachment | One physical USB port on one host | Ephemeral, autoscaled runners |
| Availability | No redundancy; unplug = outage | HA, multiple sites |
| Throughput | Tens of signatures per second at best (RSA 2048 much slower) | Bursty, parallel jobs |
| Access control | PIN = all-or-nothing | Per-pipeline policy, approvals, audit |
| Isolation | Anyone with root on the runner can use the unlocked token | Runner compromise should not expose signing |
| Audit | No signing log on the token | Central, tamper-evident logs |

Disabling touch and caching the PIN to make a token "work" in CI turns it
into an unaudited, unprotected software key that just happens to sit in a
USB port. Better options:

1. **Signing service**: a small internal service that receives an artifact
   digest plus the job's OIDC token, checks policy (protected branch, tag
   pattern, required reviews, provenance), signs with an HSM via PKCS#11,
   and logs. Examples: Sigstore private deployment, internally built
   services, commercial code-signing gateways.
2. **Network HSM / HSM-as-a-service** with partitions per environment and
   client certificates per signing host (Chapter 32).
3. **Cloud KMS** with IAM conditions on workload identity (no exportable
   key, CloudTrail/Audit Logs).
4. **Sigstore keyless** for public open-source projects and anywhere the
   identity of the workflow is the trust anchor.
5. **YubiHSM 2** as a low-cost middle ground: no touch, PKCS#11 through
   `yubihsm-connector` (HTTP on localhost or network), per-key capabilities
   and audit log in the device; still a single device unless you buy two and
   replicate keys with wrapped exports.

```bash
# YubiHSM 2 example: PKCS#11 config and cosign
cat > /etc/yubihsm_pkcs11.conf <<'EOF'
connector = http://127.0.0.1:12345
EOF
export YUBIHSM_PKCS11_CONF=/etc/yubihsm_pkcs11.conf
# PIN format = 4 hex digits of the auth key ID + password, e.g. 0001password
cosign sign --key 'pkcs11:token=YubiHSM;id=%00%64?module-path=/usr/lib/x86_64-linux-gnu/pkcs11/yubihsm_pkcs11.so&pin-value=0002signerpass' \
  registry.corp.example/app@sha256:4b1e...
```

> **Note.** Keep hardware keys for the human control points around CI:
> forge login, approvals, release tags, branch-protection changes, and the
> administrators of the signing service and HSM.

## HashiCorp Vault and OpenBao with an HSM

Vault encrypts its storage with a keyring protected by a **root key** (formerly
"master key"), itself protected by the **seal**. The default seal is
**Shamir**: the root key is split into unseal-key shares, and operators must
enter a quorum after every restart. **Auto-unseal** delegates protection of
the root key to an external key: cloud KMS, the Transit engine of another
Vault, or an HSM through PKCS#11.

| Seal type | Availability | Key location |
|---|---|---|
| `shamir` | Vault Community and Enterprise | Shares held by humans |
| `awskms`, `gcpckms`, `azurekeyvault`, `ocikms`, `alicloudkms`, `transit` | Community and Enterprise | Cloud KMS / other Vault |
| `pkcs11` | **Vault Enterprise** (HSM support) | HSM via PKCS#11 |
| OpenBao `pkcs11` | OpenBao (open-source fork) added a PKCS#11 seal — verify release and maturity | HSM via PKCS#11 |

![Vault auto-unseal through a PKCS#11 seal](diagrams/21-vault-pkcs11-seal.svg)

Configuration (Vault Enterprise):

```text
seal "pkcs11" {
  lib            = "/usr/safenet/lunaclient/lib/libCryptoki2_64.so"
  slot           = "0"
  # pin read from VAULT_HSM_PIN environment variable instead of the file
  key_label      = "vault-hsm-key"
  hmac_key_label = "vault-hsm-hmac-key"
  generate_key   = "true"
  # mechanism    = "0x1087"   # CKM_AES_GCM (default when supported)
}
```

```bash
export VAULT_HSM_PIN='partition-pin'
vault server -config=/etc/vault.d/vault.hcl
vault operator init -recovery-shares=5 -recovery-threshold=3
# With auto-unseal, init returns *recovery keys* (for rekey / generate-root),
# not unseal keys: they cannot decrypt the root key.
```

Points to know:

* The HSM key is an AES-256 key (and an HMAC key when the mechanism is
  CBC). `generate_key = "true"` creates them at first start if absent; in
  production pre-create them under HSM policy (non-extractable,
  `CKA_SENSITIVE`, backed up with the HSM vendor's cloning/backup procedure).
* **Losing the HSM key loses Vault.** HSM backup and HA (cluster partitions)
  are part of Vault's disaster recovery plan.
* **Seal Wrap** (Enterprise) additionally wraps selected critical secrets with
  the HSM key, a FIPS 140-relevant feature; **Managed Keys** let the PKI
  secrets engine keep CA private keys inside the HSM.
* Testing: SoftHSM2 works as the PKCS#11 library for lab setups (chapter 11);
  YubiHSM 2 has documented Vault integration (PIN = auth key ID + password).
* Migration between seals (Shamir ↔ auto-unseal, KMS ↔ HSM) uses
  `vault operator unseal -migrate` with both seal stanzas present
  (`disabled = "true"` on the old one).

Vault Community users who want hardware protection without Enterprise can
use the **transit** seal pointing to a small, separately operated Vault whose
own seal is Shamir with operators holding shares encrypted to their OpenPGP
cards (`vault operator init -pgp-keys=...`), which uses card-held keys for
the human part of the ceremony:

```bash
vault operator init -key-shares=3 -key-threshold=2 \
  -pgp-keys="alice.asc,bob.asc,carol.asc"
# each share is encrypted to one operator's OpenPGP public key
echo "<share>" | base64 -d | gpg --decrypt     # on the operator's card
```

## Pitfalls checklist

| Pitfall | Consequence | Mitigation |
|---|---|---|
| Signing key on a CI runner's disk | Runner compromise = key theft | HSM/KMS/keyless |
| Token left plugged with PIN cached and touch off | Silent signing by malware | Touch `on`/`cached`; separate signing host |
| `apt-key add` / global trusted keyring | One repo key trusted for all | `Signed-By` |
| No verification at deploy | Signatures are decorative | Admission policy, `gpgcheck=1` |
| Single signing card, no backup subkey | Repository frozen if card lost | Offline primary + documented rotation |
| Helm `--sign` with card key | Not possible | cosign on OCI charts |
| Vault HSM key not backed up | Total loss of secrets | HSM backup/cluster before production |
| Keyless policy matching any identity | Any repo can produce "valid" signatures | Exact `--certificate-identity` + issuer |

## Sources

1. Debian Wiki, "SecureApt" and "DebianRepository/Format", https://wiki.debian.org/SecureApt — consulted 2026-12-21.
2. reprepro manual, https://salsa.debian.org/brlink/reprepro — consulted 2026-12-21.
3. aptly documentation, "publish", https://www.aptly.info/doc/aptly/publish/ — consulted 2026-12-21.
4. RPM documentation, "Signatures" and rpmsign(8), https://rpm.org/docs/ — consulted 2026-12-21.
5. Sigstore documentation, "Signing with hardware tokens / PKCS#11" and "Keyless signing", https://docs.sigstore.dev/cosign/signing/overview/ — consulted 2026-12-21.
6. cosign source, PKCS#11 and PIV support (TOKENS.md / PKCS11.md), https://github.com/sigstore/cosign — consulted 2026-12-21.
7. Helm documentation, "Helm Provenance and Integrity", https://helm.sh/docs/topics/provenance/ — consulted 2026-12-21.
8. Notary Project documentation, https://notaryproject.dev/docs/ — consulted 2026-12-21.
9. Kyverno documentation, "Verify Images Rules", https://kyverno.io/docs/writing-policies/verify-images/ — consulted 2026-12-21.
10. Kubernetes documentation, "Authenticating — OpenID Connect Tokens", https://kubernetes.io/docs/reference/access-authn-authz/authentication/ — consulted 2026-12-21.
11. int128/kubelogin, https://github.com/int128/kubelogin — consulted 2026-12-21.
12. aws-vault, "USAGE.md — Using a YubiKey", https://github.com/99designs/aws-vault — consulted 2026-12-21.
13. SOPS documentation, https://getsops.io/docs/ — consulted 2026-12-21.
14. OpenTofu, "State and Plan Encryption", https://opentofu.org/docs/language/state/encryption/ — consulted 2026-12-21.
15. HashiCorp Vault documentation, "PKCS11 seal" and "Seal Wrap", https://developer.hashicorp.com/vault/docs/configuration/seal/pkcs11 — consulted 2026-12-21.
16. OpenBao documentation, seals, https://openbao.org/docs/configuration/seal/ — consulted 2026-12-21.
17. Yubico, "YubiHSM 2 PKCS#11 module" and HashiCorp Vault integration guide, https://docs.yubico.com/hardware/yubihsm-2/hsm-2-user-guide/ — consulted 2026-12-21.
