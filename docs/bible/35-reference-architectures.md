# Reference Architectures

This chapter assembles the building blocks of the book into deployable
architectures. Each architecture has a diagram, a narrative, a component table
and the main risks. They are written for a GNU/Linux estate and progress from a
single administrator to a centralized strong-authentication infrastructure.

| Architecture | Scope | Hardware | Main protocols |
|---|---|---|---|
| A: Linux administrator | One workstation, a few servers | YubiKey 5 (x2) | FIDO2, OpenPGP, PIV, PAM, SSH |
| B: DevOps engineer | Code, CI/CD, infrastructure as code, cloud | YubiKey 5 (x2) | SSH `sk-` keys, Git signing, WebAuthn to IdP, cloud CLI |
| C: Small PKI | Internal CA, TLS, VPN, admin certificates | HSM (or YubiKey for a lab root) | X.509, PKCS#11, PIV |
| D: Centralized strong authentication | Organization | YubiKeys, HSM, RADIUS, IdP | PAM, SSH FIDO2, PIV PKI, 802.1X EAP-TLS, WebAuthn, OIDC |

## Architecture A: Linux administrator

![Architecture A: Linux administrator](diagrams/35-arch-a-linux-admin.svg)

The administrator owns two YubiKeys enrolled identically. Each application of
the key serves one purpose:

| Need | Key application | Linux integration | Configuration summary |
|---|---|---|---|
| Local login and `sudo` | FIDO2 (U2F mode) | pam-u2f | `auth required pam_u2f.so cue` in `/etc/pam.d/sudo`; mappings in `/etc/Yubico/u2f_keys` (root-owned) |
| SSH to servers | FIDO2 resident `ed25519-sk` key | OpenSSH 8.2+ | `ssh-keygen -t ed25519-sk -O resident -O verify-required` |
| Email and file signing/encryption | OpenPGP | GnuPG `scdaemon` | Primary key offline, subkeys on both tokens |
| Web consoles (Proxmox, GitLab, IdP) | FIDO2 WebAuthn | Browser | Register both keys |
| VPN / Wi-Fi certificate | PIV slot 9a | OpenSC / `libykcs11.so`, NetworkManager | Certificate from the internal CA (architecture C) |
| Disk unlock | FIDO2 hmac-secret | `systemd-cryptenroll --fido2-device=auto` | Keep the passphrase or a recovery key |

Narrative: the workstation is the only place where the key is used; servers see
only public keys (`authorized_keys`), certificates or WebAuthn credentials. The
compromise of a server does not reveal any secret usable elsewhere. Compromise of
the workstation lets malware *use* the key while it is plugged and touched, but
not *copy* it: touch and PIN policies limit the window.

| Risk | Mitigation |
|---|---|
| Loss of the key | Second key enrolled everywhere; recovery key for LUKS |
| Malware triggering operations | `verify-required` (PIN) on SSH keys, OpenPGP touch policy `on` or `cached`, short gpg-agent cache |
| Lockout of `sudo` through misconfigured PAM | Keep a root shell open while testing; `nouserok` during rollout only |
| PIV default credentials | Change PIN, PUK and management key (`ykman piv access change-management-key --protect`) |

## Architecture B: DevOps engineer

![Architecture B: DevOps engineer](diagrams/35-arch-b-devops.svg)

The engineer's YubiKey anchors three chains of trust:

1. **Code provenance.** Commits and tags are signed with an SSH `sk-` key or
   an OpenPGP subkey on the token (`git config gpg.format ssh`,
   `user.signingkey`, `commit.gpgsign true`). GitLab or GitHub verify signatures
   and branch rules can require them.
2. **Infrastructure access.** Ansible runs over SSH with the FIDO2 key through
   `ssh-agent`; Proxmox VE, Kubernetes API (OIDC) and the GitLab web UI use
   WebAuthn through the identity provider.
3. **Cloud access.** Terraform and cloud CLIs obtain short-lived credentials
   through the IdP (OIDC/SAML) with a WebAuthn second factor; no long-lived
   access keys on disk.

| Component | Role | Hardware-backed element |
|---|---|---|
| Engineer workstation | Runs git, ansible, terraform, kubectl | YubiKey (FIDO2, OpenPGP) |
| Identity provider (Keycloak, Authentik, Entra ID, Okta...) | SSO, MFA policy | WebAuthn credential on YubiKey |
| GitLab | Source, CI/CD, signature verification | Signing keys of engineers; CI signing in an HSM |
| CI runners | Build and sign artifacts | Signing key in HSM or cloud KMS, never on the runner disk |
| Kubernetes | Workloads | OIDC login; secrets encryption with KMS plugin |
| Proxmox VE / PBS | Virtualization, backup | WebAuthn/TOTP for UI, SSH keys for shell |

| Risk | Mitigation |
|---|---|
| CI signing key exfiltrated from runner | HSM or KMS-based signing (Sigstore with KMS, PKCS#11 signing service), protected branches |
| SSH agent forwarding abuse | Avoid `ForwardAgent`; use `ProxyJump`; FIDO2 keys require touch per use |
| Token theft with long-lived cloud keys | Short-lived OIDC credentials, no static keys |
| Unsigned commits merged | Push rules requiring verified signatures |

## Architecture C: PKI with hardware-protected CA keys

![Architecture C: PKI](diagrams/35-arch-c-pki.svg)

A two-tier PKI: an offline root CA whose key lives in an HSM (or, for a lab, a
YubiKey PIV slot or Nitrokey HSM 2), and an online issuing CA whose key lives in a
network or USB HSM attached to the CA server. The issuing CA delivers:

| Certificate profile | Consumer | Key location |
|---|---|---|
| TLS server | Web servers, reverse proxies, Proxmox, GitLab | Server disk or TPM; ACME automation |
| IPsec / WireGuard-adjacent VPN gateway | strongSwan, libreswan | Gateway disk or TPM |
| VPN client | Laptops | YubiKey PIV slot 9a |
| Administrator SSH / PIV login | Admin YubiKeys | PIV slot 9a; SSH via PKCS#11 or SSH certificates |
| 802.1X EAP-TLS | Laptops, network devices | PIV slot or TPM |
| Code signing | CI signing service | HSM |

> **Warning.** A YubiKey PIV slot is acceptable to hold the root key of a lab or
> small internal PKI. It is **not** a production CA HSM: no audit log, no M-of-N
> activation, no certified backup, limited key operations rate, and an on-card
> key cannot be backed up. For a production CA use a dedicated HSM with
> wrapped backup on a second device, quorum activation and a documented key
> ceremony.

| Decision | Lab | Production |
|---|---|---|
| Root CA key storage | YubiKey PIV or Nitrokey HSM 2 | Certified HSM (USB or network) kept offline, plus backup HSM |
| Issuing CA key | SoftHSM2 or YubiHSM 2 | Network HSM cluster or YubiHSM 2 FIPS pair |
| Activation | PIN | M-of-N (quorum) |
| Backup | Encrypted export or none | Wrapped backup under split key, stored in two sites |
| Revocation | CRL by hand | CRL + OCSP responder with its own HSM-protected key |
| Software | OpenSSL with pkcs11-provider, step-ca | EJBCA, Dogtag/FreeIPA, AD CS, step-ca with HSM |

## Architecture D: Centralized strong-authentication infrastructure

![Architecture D: centralized strong authentication](diagrams/35-arch-d-central.svg)

At organization scale, the YubiKey becomes one credential managed by central
services:

| Service | Function | Hardware link |
|---|---|---|
| Identity provider (Keycloak / FreeIPA / Entra ID) | Directory, SSO (OIDC, SAML), WebAuthn registration, policies | FIDO2 credentials on YubiKeys |
| PKI (architecture C) | PIV certificates, server certificates, 802.1X certificates | CA keys in HSM; user keys in PIV |
| PAM on servers | Local login, `sudo` with pam-u2f or pam_sss with smart card (PIV) | YubiKey FIDO2 or PIV |
| SSH | FIDO2 `sk-` keys, or SSH certificates issued by an SSH CA in an HSM | SSH CA key in HSM |
| FreeRADIUS | 802.1X EAP-TLS for wired/Wi-Fi, VPN authentication | Client certificates in PIV or TPM |
| VPN (strongSwan, OpenVPN, WireGuard + IdP) | Remote access | PIV certificate or IdP WebAuthn |
| Proxmox VE / Proxmox Backup Server | Virtualization admin | WebAuthn via realm, TOTP fallback |
| GitLab | Code, signed commits | WebAuthn + signing keys |
| Logging / SIEM | Audit of authentications and HSM operations | HSM audit logs forwarded |

Operational processes are as important as the components: enrollment (identity
proofing, issuing two keys), revocation (lost key: revoke PIV certificate, remove
FIDO2 credential from IdP and `authorized_keys`), periodic re-attestation
(verify YubiKey attestation certificates at enrollment), and break-glass
accounts stored in a sealed envelope or an HSM-protected vault.

## Top-10 usage priorities

The author's priority order for introducing hardware keys in a Linux
organization, from highest value and lowest effort downward:

| Priority | Use | Application | Effort | Value |
|---|---|---|---|---|
| 1 | WebAuthn on the identity provider and critical web consoles | FIDO2 | Low | Very high (phishing resistance) |
| 2 | SSH with FIDO2 `sk-` keys | FIDO2 | Low | Very high |
| 3 | `sudo` and local login with pam-u2f | FIDO2/U2F | Low | High |
| 4 | Git commit and tag signing | SSH sk or OpenPGP | Low | High (supply chain) |
| 5 | Password manager unlock (KeePassXC chal-resp, Bitwarden WebAuthn) | OTP/FIDO2 | Low | High |
| 6 | LUKS unlock with systemd-cryptenroll | FIDO2 | Medium | Medium |
| 7 | OpenPGP for email, `pass`, package signing in small projects | OpenPGP | Medium | Medium |
| 8 | VPN and 802.1X with PIV certificates | PIV | High (needs PKI) | High |
| 9 | Internal PKI with HSM-protected CA | HSM | High | High |
| 10 | TOTP codes on the key for legacy services | OATH | Low | Low to medium |

## Sources

1. Yubico, "pam-u2f", https://developers.yubico.com/pam-u2f/ , consulted 2026-12-21.
2. OpenSSH, "OpenSSH 8.2 release notes (FIDO/U2F support)", https://www.openssh.com/txt/release-8.2 , consulted 2026-12-21.
3. Git, "git-config: gpg.format", https://git-scm.com/docs/git-config , consulted 2026-12-21.
4. GitLab, "Signed commits", https://docs.gitlab.com/user/project/repository/signed_commits/ , consulted 2026-12-21.
5. systemd, "systemd-cryptenroll(1)", https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html , consulted 2026-12-21.
6. FreeRADIUS, "EAP-TLS", https://www.freeradius.org/documentation/ , consulted 2026-12-21.
7. Proxmox, "Proxmox VE two-factor authentication", https://pve.proxmox.com/wiki/User_Management , consulted 2026-12-21.
8. FreeIPA, "Smart card authentication", https://www.freeipa.org/page/V4/Smart_Cards , consulted 2026-12-21.
9. Yubico, "PIV attestation", https://developers.yubico.com/PIV/Introduction/PIV_attestation.html , consulted 2026-12-21.
10. Keyfactor, "EJBCA HSM integration", https://docs.keyfactor.com/ejbca/latest/hardware-security-modules-hsm , consulted 2026-12-21.
11. Sigstore, "Cosign KMS support", https://docs.sigstore.dev/cosign/key_management/overview/ , consulted 2026-12-21.
