# Choosing an HSM

Choosing an HSM is a requirements exercise, not a brand preference. The same
organization may legitimately run a qualified network HSM for its production CA,
a cloud HSM for its SaaS, a YubiHSM 2 for an edge signing service and SoftHSM2 in
CI. This chapter gives the selection criteria, a decision tree, the author's
shortlist for a GNU/Linux infrastructure and a reference lab design built on
SoftHSM2.

## Selection criteria

| Criterion | What to verify | Questions to ask the vendor | Red flags |
|---|---|---|---|
| Certification | FIPS 140-2 / 140-3 level and certificate number; Common Criteria protection profile (EN 419 221-5 for eIDAS) and EAL; PCI PTS HSM for payment | Which exact model, firmware and configuration is on the certificate? When does it sunset? | "FIPS compliant" or "designed to meet" instead of a certificate number; certificate in the historical list |
| National qualification | ANSSI qualification level (elementary, standard, reinforced), BSI approval, NATO / EU classified approvals | Is the qualification current, for which version? | Qualification of a previous hardware generation only |
| Interfaces | PKCS#11 version (2.40, 3.0, 3.1), OpenSSL 3 provider, JCE, CNG/KSP, KMIP, REST | Is the PKCS#11 module available for my distribution and architecture (x86_64, aarch64)? Are vendor extensions required? | Only Windows clients; PKCS#11 2.20 only; closed REST API without schema |
| Cryptography | RSA sizes, ECC curves (NIST, Brainpool, secp256k1), EdDSA (Ed25519, Ed448), AES modes (GCM, KW, KWP), HMAC, KDFs (SP 800-108, HKDF) | Which mechanisms are available in FIPS approved mode? | Algorithms available only in non-approved mode |
| Post-quantum | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/XMSS (SP 800-208) for firmware signing | CAVP certificates for PQC? Firmware upgrade path? Hybrid certificates? | Roadmap slides only |
| Connectivity | USB, PCIe, Ethernet (1/10 GbE, bonding), serial console | Network ports separation (admin vs client)? | Single shared port for admin and clients |
| Performance | RSA-2048 / ECDSA P-256 signatures per second, AES throughput, key generation time | Numbers in FIPS mode, with my key sizes? | Figures only in non-FIPS mode |
| High availability | Clustering, active-active load balancing, key replication, client-side HA groups | How are keys replicated, and is replication itself certified? | Manual export/import as the only HA mechanism |
| Administration | CLI, REST API, web UI, remote administration, quorum (M-of-N) | Can routine operations be scripted without disabling quorum? | Web UI only |
| Virtualization | Partitions, multi-tenancy, per-partition roles and quotas | Are partitions cryptographically isolated, and certified as such? | "Virtual HSM" that is only a label |
| Backup / restore | Wrapped backup, backup HSM, cloning, Security World files, M-of-N backup keys | Can a backup be restored to a newer model or firmware? | Backup only to proprietary media sold separately |
| Compatibility | Linux distributions, Windows, VMware, Kubernetes (operators, CSI/KMS plugins), Java versions | Is there a supported container image or Helm chart for the client? | Kernel driver required on the client for a network HSM |
| Operations | SNMP, syslog, audit log export, Prometheus metrics, health endpoints | Can audit logs be signed and forwarded? | No remote log export |
| Lifecycle and supply chain | End-of-sale, end-of-support dates, firmware update cadence, secure delivery (tamper-evident bags, serials) | What is the announced lifetime of this generation? | Product launched more than 8 years ago with no successor plan |
| Cost | Hardware, partitions licenses, support, client licenses, PED/card sets, training | Are client connections licensed per host? | Per-application licensing hidden in the quote |

> **Warning.** Certification must be verified for the **exact model + firmware
> + configuration** actually used. A family-level marketing claim says nothing
> about the box in the rack. Read the Security Policy: it lists the approved mode
> settings, and many deployments silently run in non-approved mode.

## Decision tree

![HSM selection decision tree](diagrams/34-hsm-decision-tree.svg)

The tree is deliberately coarse: it selects a *class* of solution. Within a
class, score candidates against the criteria table with weights that reflect the
organization's priorities.

### Weighted scoring template

| Criterion | Weight (1-5) | Candidate A score (0-5) | Candidate B score (0-5) |
|---|---|---|---|
| Certification matching the requirement | 5 | | |
| Linux PKCS#11 / OpenSSL 3 support | 5 | | |
| HA and backup | 4 | | |
| PQC roadmap with CAVP evidence | 3 | | |
| Administration automation (CLI/REST) | 3 | | |
| Total cost over 5 years | 4 | | |
| Vendor lifecycle and support in my region | 3 | | |

## Shortlist for a GNU/Linux infrastructure

For an infrastructure built on Linux with PKI, SSH, GitLab, Proxmox, VPN,
disk encryption and software signing, the author retains five solutions to study
in priority:

| Rank | Solution | Why | Watch out for |
|---|---|---|---|
| 1 | Eviden Trustway Proteccio | French sovereign HSM with ANSSI reinforced qualification, eIDAS uses | Availability, documentation access, price |
| 2 | Utimaco u.trust GP HSM | Professional GP HSM, CC and BSI heritage, free simulator for development | Product naming, licensing of features |
| 3 | Thales Luna (7 or 8) | Proven general-purpose HSM, very wide integration catalog, Luna 8 PQC | Proprietary client, partition licensing, Luna 8 certificate status (verify) |
| 4 | Entrust nShield 5 | PKI and DevSecOps integrations, Security World flexibility, PQC validated on firmware 13.8 | Card-set logistics, XC end of sale |
| 5 | Yubico YubiHSM 2 (FIPS) | Compact HSM for experimenting with a full HSM architecture at low complexity; FIPS 140-3 L3 model available | Performance, no native HA |

Plus **SoftHSM2** as a software PKCS#11 simulator for development and testing,
before connecting an application to a physical HSM. SoftHSM2 is not an HSM: keys
are files on disk encrypted under a PIN-derived key, with no physical or
isolation guarantee.

## Lab design with SoftHSM2

The goal of the lab is to develop and test every integration (PKI, OpenSSL, SSH,
DNSSEC, secrets management) against the PKCS#11 API, then swap the module path
for a real HSM without changing application code.

![SoftHSM2 PKCS#11 lab](diagrams/34-softhsm-lab.svg)

### Components

| Component | Role in the lab | Package (Debian / Fedora) |
|---|---|---|
| SoftHSM2 | PKCS#11 token in software | `softhsm2` / `softhsm` |
| OpenSC `pkcs11-tool` | Generic PKCS#11 CLI | `opensc` |
| p11-kit | Module registry, proxy, `pkcs11:` URI handling, remoting (`p11-kit server`) | `p11-kit` |
| pkcs11-provider | OpenSSL 3 provider for PKCS#11 keys | `pkcs11-provider` |
| OpenSSL 3 | CA operations, TLS tests | `openssl` |
| EJBCA Community or Dogtag PKI | Full PKI with HSM-backed CA keys | container image / `dogtag-pki` |
| FreeIPA | Identity + Dogtag CA + certmonger (can use an HSM token for the CA; verify current support) | `freeipa-server` |
| HashiCorp Vault / OpenBao | Secrets; PKCS#11 seal is a Vault Enterprise feature; verify OpenBao support | vendor packages |
| OpenDNSSEC / Knot DNS | DNSSEC signing with PKCS#11 | `opendnssec`, `knot` |

### Bootstrap

```bash
# per-user SoftHSM2 configuration (avoid /var/lib/softhsm permissions in a lab)
mkdir -p ~/.softhsm/tokens
cat > ~/.softhsm/softhsm2.conf <<'EOF'
directories.tokendir = /home/lab/.softhsm/tokens
objectstore.backend = file
log.level = INFO
EOF
export SOFTHSM2_CONF=~/.softhsm/softhsm2.conf

softhsm2-util --init-token --free --label lab-ca --so-pin 87654321 --pin 123456
MOD=/usr/lib/softhsm/libsofthsm2.so     # Fedora: /usr/lib64/pkcs11/libsofthsm2.so
pkcs11-tool --module "$MOD" --token-label lab-ca --login --pin 123456 \
  --keypairgen --key-type EC:secp384r1 --id 01 --label root
```

### OpenSSL 3 with pkcs11-provider

```ini
# /etc/ssl/openssl-pkcs11.cnf
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so
pkcs11-module-path = /usr/lib/softhsm/libsofthsm2.so
pkcs11-module-token-pin = file:/home/lab/.softhsm/pin.txt
activate = 1
```

```bash
export OPENSSL_CONF=/etc/ssl/openssl-pkcs11.cnf
KEY='pkcs11:token=lab-ca;object=root;type=private'
openssl req -x509 -new -key "$KEY" -subj "/CN=Lab Root CA" -days 3650 \
  -sha384 -out root.pem
openssl x509 -in root.pem -noout -text | head -20
```

### SSH through PKCS#11

```bash
ssh-keygen -D /usr/lib/softhsm/libsofthsm2.so     # print public keys
ssh -I /usr/lib/softhsm/libsofthsm2.so admin@server
```

### Swapping to real hardware

| Lab module | Replacement | Change in configuration |
|---|---|---|
| `libsofthsm2.so` | `yubihsm_pkcs11.so` | Module path + PIN format `KEYID` + password |
| `libsofthsm2.so` | `opensc-pkcs11.so` (Nitrokey HSM 2) | Module path, slot by token label |
| `libsofthsm2.so` | `libCryptoki2_64.so` (Luna) | Module path, Luna client configuration, partition label |
| `libsofthsm2.so` | `libcknfast.so` (nShield) | Module path, `cknfastrc`, OCS or softcard |
| `libsofthsm2.so` | Cloud HSM client module | Module path, cluster configuration |

Use `pkcs11:` URIs (RFC 7512) with `token=` labels in every configuration so that
the swap only changes the module path.

### Lab test matrix

| Test | Command | Expected |
|---|---|---|
| Token visible | `pkcs11-tool --module MOD -L` | Slot with label `lab-ca` |
| Key non-extractable | `pkcs11-tool ... --read-object --type privkey --id 01` | Failure (`CKR_ATTRIBUTE_SENSITIVE`) |
| Signature | `openssl dgst -sha384 -sign "$KEY" file` | Signature verifies with the public key |
| Wrong PIN counter | Login with a wrong PIN | Counter decreases; token locks after limit (SoftHSM2 does not lock by default: note the difference with hardware) |
| Application swap | Change module path to hardware | Same commands succeed |

## Sources

1. NIST, "FIPS 140-3, Security Requirements for Cryptographic Modules" (2019), https://csrc.nist.gov/pubs/fips/140-3/final , consulted 2026-12-21.
2. NIST CMVP, "Validated modules search", https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search , consulted 2026-12-21.
3. ANSSI, "Produits et services qualifiés", https://cyber.gouv.fr/produits-services-qualifies , consulted 2026-12-21.
4. CEN, "EN 419 221-5 Protection profiles for TSP cryptographic modules - Part 5", https://www.cencenelec.eu/ , consulted 2026-12-21.
5. OpenDNSSEC project, "SoftHSM", https://www.softhsm.org/ and https://github.com/opendnssec/SoftHSMv2 , consulted 2026-12-21.
6. Latchset, "pkcs11-provider", https://github.com/latchset/pkcs11-provider , consulted 2026-12-21.
7. p11-glue, "p11-kit", https://p11-glue.github.io/p11-glue/p11-kit.html , consulted 2026-12-21.
8. IETF, RFC 7512 "The PKCS #11 URI Scheme" (2015), https://www.rfc-editor.org/rfc/rfc7512 , consulted 2026-12-21.
9. Keyfactor, "EJBCA Community", https://www.ejbca.org/ , consulted 2026-12-21.
10. Dogtag PKI, https://www.dogtagpki.org/ , consulted 2026-12-21.
11. HashiCorp, "Vault PKCS#11 seal", https://developer.hashicorp.com/vault/docs/configuration/seal/pkcs11 , consulted 2026-12-21.
12. Utimaco, "u.trust GP HSM Simulator", https://utimaco.com/ , consulted 2026-12-21.
