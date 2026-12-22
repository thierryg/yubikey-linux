# Cloud HSM and Key Management Services

Cloud providers sell hardware-backed key protection in two shapes: a **key
management service** (KMS), multi-tenant, where the provider operates the HSM
fleet and exposes keys through a REST API; and a **cloud HSM**, single-tenant,
where the customer receives a dedicated HSM partition or cluster and talks to it
with PKCS#11, JCE or CNG exactly as with an on-premises device. Between the two
sit hybrid models (bring your own key, hold your own key, external key managers).

The first rule of this chapter: **distinguish the manufacturer from the service
provider.** AWS, Microsoft, Google and Oracle do not manufacture HSMs; they buy
modules (Marvell LiquidSecurity, Thales Luna, Thales payShield, IBM Crypto
Express...) and wrap them in a service. The FIPS certificate that matters is the
one of the module *as operated by the provider*, often under the provider's name.

## Service models

![Cloud key protection models](diagrams/33-cloud-tenancy.svg)

| Model | Who administers the HSM | Who holds key-use authority | API | Example services |
|---|---|---|---|---|
| Multi-tenant KMS | Provider | Provider IAM (customer policies) | Provider REST/SDK | AWS KMS, Azure Key Vault Premium, Google Cloud KMS with HSM protection level, OCI Vault, IBM Key Protect |
| Single-tenant managed HSM pool | Provider (hardware), customer (security domain) | Customer (security domain / quorum) | Provider REST | Azure Key Vault Managed HSM, Google Single-tenant Cloud HSM |
| Dedicated cloud HSM (cluster) | Provider (hardware, patching, HA), customer (crypto officers, users) | Customer | PKCS#11, JCE, CNG/KSP, OpenSSL | AWS CloudHSM, Azure Cloud HSM, OCI Dedicated KMS, IBM Cloud HSM, Thales Luna Cloud HSM (DPoD), Entrust nShield as a Service |
| Bare dedicated appliance in provider datacenter | Customer (full) | Customer | Vendor native | Azure Dedicated HSM (retiring), Azure Payment HSM |
| Keep/hold your own key (external) | Customer, outside the cloud | Customer | Provider calls customer's key manager | AWS KMS External Key Store (XKS), Google Cloud EKM, Azure Managed HSM + partners (verify), OCI External KMS |

## Key ownership vocabulary

| Term | Meaning | Who can technically use the key |
|---|---|---|
| Provider-managed key | Provider creates and rotates the key | Provider |
| CMK / customer-managed key | Key lives in provider KMS, customer controls policy and lifecycle | Provider infrastructure, on customer authorization |
| BYOK (bring your own key) | Customer generates key on its own HSM and imports it wrapped into the cloud KMS/HSM | Provider infrastructure after import |
| HYOK / KYOK / XKS / EKM (hold or keep your own key) | Key never leaves customer-controlled HSM; cloud calls out for every wrap/unwrap | Customer HSM; cloud must reach it for each operation |
| Dedicated HSM | Customer owns credentials of a single-tenant HSM | Customer applications |

> **Security.** BYOK protects the *origin* of the key, not its *use*: once
> imported, the provider's service performs operations with it. Only HYOK-style
> designs, or dedicated HSMs used directly by customer applications, keep use
> authority with the customer, at a cost in latency and availability.

## Provider by provider

### Amazon Web Services

| Service | Model | Hardware / certification (consulted 2026-12-21) | Interfaces |
|---|---|---|---|
| AWS CloudHSM, `hsm2m.medium` | Dedicated cluster, single-tenant | FIPS 140-3 Level 3, NIST certificate 4703; launched 2024-08-20; also FIPS or non-FIPS cluster mode; PCI DSS, PCI PIN, SOC 2 | PKCS#11, OpenSSL (Client SDK 5), JCE, KSP/CNG, CloudHSM CLI |
| AWS CloudHSM, `hsm1.medium` | Dedicated cluster | FIPS 140-2 Level 3, certificate 4218, moved to the CMVP historical list on 2026-01-04; AWS recommends migrating to hsm2m.medium | Same |
| AWS KMS | Multi-tenant | Provider HSMs validated under FIPS 140 (check the KMS compliance page for the current certificate) | REST API, SDKs, integrations with most AWS services |
| AWS KMS custom key store (CloudHSM key store) | KMS front end on customer's CloudHSM cluster | Cluster certification as above | KMS API |
| AWS KMS External Key Store (XKS) | HYOK | Customer's external HSM via an XKS proxy | KMS API |
| AWS Payment Cryptography | Managed payment HSM | PCI PTS HSM backed (verify) | REST |

A cluster holds only one HSM type. CloudHSM HA is a cluster of HSMs in several
availability zones with automatic key synchronization.

### Microsoft Azure

| Service | Model | Hardware / certification (consulted 2026-12-21) | Interfaces |
|---|---|---|---|
| Azure Key Vault Standard | Multi-tenant, software-protected keys | Not HSM | REST |
| Azure Key Vault Premium | Multi-tenant, HSM-protected keys | FIPS 140 validated HSMs (check current level on Microsoft Learn) | REST |
| Azure Key Vault Managed HSM | Single-tenant HSM pool, customer security domain with quorum | FIPS 140 Level 3 validated (Marvell LiquidSecurity according to Microsoft documentation; verify) | Key Vault REST, integration with Azure services (customer-managed keys) |
| Azure Cloud HSM | Dedicated, single-tenant cluster of three nodes, customer-specific security domain | FIPS 140-3 Level 3 per Microsoft; GA announced 2025-03-24 | PKCS#11, OpenSSL, JCE (SDK and tools on GitHub); IaaS only, not for Azure services needing customer-managed keys |
| Azure Dedicated HSM | Bare Thales Luna 7 appliance | Retiring (see below) | Luna client |
| Azure Payment HSM | Bare Thales payShield 10K | PCI PTS HSM | payShield host commands |

#### Retirement of Azure Dedicated HSM

| Milestone | Date / fact (consulted 2026-12-21) |
|---|---|
| Announcement | August 2025 (Azure update AZ499214) |
| New customers | No new onboarding, effective at announcement |
| Transition plan expected | By 2026-07-31 |
| End of support and retirement | 2028-07-31 |
| Successor | Azure Cloud HSM (or Managed HSM / Key Vault depending on use case) |
| Key migration | Not possible: existing key material cannot be migrated from Dedicated HSM to Cloud HSM or Managed HSM because of Thales Luna restrictions; create new keys and update applications |

> **Warning.** "Cannot migrate keys" means every certificate issued from a CA key
> in Dedicated HSM must be re-issued under a new key, and every data key wrapped
> by such a key must be re-wrapped. Plan PKI re-keying ceremonies early.

### Google Cloud

| Service | Model | Hardware / certification (consulted 2026-12-21) | Interfaces |
|---|---|---|---|
| Cloud KMS (SOFTWARE level) | Multi-tenant | Software | REST, gRPC |
| Cloud HSM (HSM protection level of Cloud KMS) | Multi-tenant | Marvell LiquidSecurity CNL3560-NFBE-2.0-G and -3.0-G, firmware 3.4 builds 09 and 10, FIPS 140-2 Level 3, certificate 4399 | Cloud KMS API; PKCS#11 library for Cloud KMS (`libkmsp11`) |
| Single-tenant Cloud HSM | Dedicated partition set | Same Marvell models, firmware 3.4 build 10 (blog of February 2026), FedRAMP, DISA IL5, PCI DSS | Cloud KMS API |
| Cloud External Key Manager (EKM) | HYOK | Partner key managers (Thales, Fortanix, Futurex, Entrust and others; verify partner list) | Cloud KMS API |

Google documentation states FIPS 140-2 Level 3 for Cloud HSM; FIPS 140-2
certificates are moving to the historical list, so check the certificate status
at purchase.

### Oracle Cloud Infrastructure

| Service | Model | Certification | Interfaces |
|---|---|---|---|
| OCI Vault (virtual vault, virtual private vault) | Multi-tenant or isolated partition managed by Oracle | FIPS 140-2 Level 3 HSMs | OCI API, integrated with OCI services |
| OCI Dedicated KMS | Single-tenant HSM partitions in a cluster, added in groups of three; customer claims ownership by signing partition CSRs and changing the pre-crypto officer credentials | FIPS 140-2 Level 3; 99.9 percent availability SLA | PKCS#11, JCE, CNG/KSP; not integrated with OCI services |
| OCI External KMS | HYOK | Customer's external key manager | OCI API |

An Oracle blog gave a price of 1.75 USD per HSM partition per hour for Dedicated
KMS; treat it as indicative and verify current pricing.

### IBM Cloud

| Service | Model | Certification | Interfaces |
|---|---|---|---|
| Key Protect | Multi-tenant KMS | FIPS 140-2 Level 3 HSMs (verify) | REST |
| Hyper Protect Crypto Services | Dedicated "keep your own key": customer loads master keys and assigns administrators | Built on IBM Crypto Express, FIPS 140-2 Level 4 hardware | REST, PKCS#11 (EP11 over gRPC: GREP11) |
| IBM Cloud HSM | Dedicated HSM | FIPS 140-2 Level 3, single-tenant; support documentation refers to the Gemalto (now Thales) portal | Luna client |
| Utimaco Payment HSM as a Service on IBM Cloud | Managed payment HSM in the IBM Cloud catalog (2025) | PCI DSS, PCI PIN, PCI P2PE per Utimaco | Payment host commands |

> **Note.** The author's draft states that IBM uses Utimaco for its new cloud
> HSM service. Public sources found on 2026-12-21 confirm only the Utimaco
> **payment** HSM service on IBM Cloud; the general-purpose IBM Cloud HSM page
> still points to Thales/Gemalto support. Verify with IBM before relying on it.

### HSM vendors' own cloud services

| Vendor service | Underlying HSM | Model |
|---|---|---|
| Thales Luna Cloud HSM (Data Protection on Demand) | Luna | Partition as a service, PKCS#11 via Luna client |
| Thales payShield Cloud HSM | payShield 10K | Payment HSM as a service |
| Entrust nShield as a Service | nShield 5c / Connect | Dedicated HSM hosted by Entrust |
| Utimaco GP HSM as a Service, Payment HSMaaS | u.trust GP HSM, payment HSM | Dedicated or managed |
| Securosys CloudHSM | Primus | Partition as a service |
| Eviden Trustway HSMaaS (PQC) | Proteccio | Sovereign EU service with PQC |
| Futurex VirtuCrypt | Excrypt / CryptoHub | GP and payment HSM as a service |
| Fortanix DSM SaaS | Fortanix (SGX-based) | KMS + HSM functions |

## Comparison

| Criterion | AWS CloudHSM | Azure Cloud HSM | Azure Managed HSM | Google Cloud HSM | OCI Dedicated KMS | IBM HPCS |
|---|---|---|---|---|---|---|
| Tenancy | Single | Single | Single (pool) | Multi (single-tenant option) | Single (partitions) | Single |
| FIPS level (provider claim) | 140-3 L3 (hsm2m) | 140-3 L3 | 140 L3 (verify version) | 140-2 L3 | 140-2 L3 | 140-2 L4 |
| Hardware vendor | Not stated by AWS (verify) | Verify | Marvell (per Microsoft; verify) | Marvell LiquidSecurity | Not stated (verify) | IBM Crypto Express |
| PKCS#11 | Yes | Yes | No (REST) | Via `libkmsp11` | Yes | Yes (GREP11) |
| OpenSSL | Yes | Yes | Via REST engines | Via PKCS#11 | Via PKCS#11 | Via PKCS#11 |
| Integration with provider services | Via KMS custom key store | No (IaaS only) | Yes | Yes | No | Yes |
| HA | Multi-AZ cluster | 3-node cluster | Pool | Managed | Partitions by 3 | Crypto units across zones |
| Customer crypto-officer control | Yes | Yes | Security domain quorum | No | Yes | Master key ceremony |

## Choosing between KMS and cloud HSM

| Question | If yes | If no |
|---|---|---|
| Do cloud-native services (storage, databases) need to use the key? | KMS / Managed HSM (CMK) | Dedicated HSM possible |
| Does the application speak PKCS#11, JCE or CNG (PKI, code signing, database TDE)? | Dedicated cloud HSM | KMS SDK |
| Must the provider be technically unable to use the key? | HYOK / external key manager or on-premises HSM | KMS acceptable |
| Is a national qualification required (ANSSI, BSI)? | Sovereign HSMaaS (for example Eviden Trustway HSMaaS) or on-premises qualified HSM | Hyperscaler services |
| Is multi-cloud portability required? | Vendor HSMaaS (Luna DPoD, nShield aaS) or on-premises | Provider-native |

## Linux integration notes

* All dedicated services ship a client package (RPM/DEB) that installs a
  PKCS#11 module and a daemon or configuration file pointing to the cluster.
  Treat the client credentials file as a secret: it often contains the crypto
  user password.
* OpenSSL 3 integrates through the `pkcs11-provider` (generic) or the vendor's
  provider/engine. Test with `openssl pkey -provider pkcs11 -in "pkcs11:object=..." -pubout`.
* Latency is milliseconds per operation over the network; batch operations and
  session pooling matter for TLS offload.
* Network access: these HSMs sit in the customer's virtual network; firewall
  rules and private endpoints are part of the security boundary.

## Sources

1. Microsoft, "Retirement: Azure Dedicated HSM" (AZ499214), https://mc.merill.net/message/AZ499214 , consulted 2026-12-21.
2. Microsoft Learn, "Azure Dedicated HSM migration guide", https://learn.microsoft.com/azure/dedicated-hsm/migration-guide , consulted 2026-12-21.
3. Microsoft Learn, "What is Azure Cloud HSM?", https://learn.microsoft.com/azure/cloud-hsm/overview , consulted 2026-12-21.
4. Microsoft, "Microsoft Azure Cloud HSM is now generally available" (2025-03-24), https://techcommunity.microsoft.com/blog/azureinfrastructureblog/microsoft-azure-cloud-hsm-is-now-in-public-preview/4396081 , consulted 2026-12-21.
5. Microsoft Learn, "Azure Key Vault Managed HSM overview", https://learn.microsoft.com/azure/key-vault/managed-hsm/overview , consulted 2026-12-21.
6. AWS, "AWS CloudHSM launches new hsm2m.medium instance type" (2024-08-20), https://aws.amazon.com/about-aws/whats-new/2024/08/aws-cloudhsm-hsm2m-medium-instance-type , consulted 2026-12-21.
7. AWS, "Compliance validation for AWS CloudHSM", https://docs.aws.amazon.com/cloudhsm/latest/userguide/fips-validation.html , consulted 2026-12-21.
8. AWS, "HSM types in AWS CloudHSM", https://docs.aws.amazon.com/cloudhsm/latest/userguide/hsm-types.html , consulted 2026-12-21.
9. AWS, "AWS KMS External Key Store", https://docs.aws.amazon.com/kms/latest/developerguide/keystore-external.html , consulted 2026-12-21.
10. Google Cloud, "Cloud HSM architecture", https://cloud.google.com/docs/security/cloud-hsm-architecture , consulted 2026-12-21.
11. Google Cloud, "Introducing single-tenant Cloud HSM", https://cloud.google.com/blog/products/identity-security/introducing-single-tenant-cloud-hsm-for-more-data-encryption-control , consulted 2026-12-21.
12. Google Cloud, "Cloud External Key Manager", https://cloud.google.com/kms/docs/ekm , consulted 2026-12-21.
13. Oracle, "Dedicated KMS" documentation, https://docs.oracle.com/iaas/Content/KeyManagement/Tasks/dedicated_kms.htm , consulted 2026-12-21.
14. Oracle, "Dedicated KMS: owning keys in HSM partitions in the cloud" (blog), https://blogs.oracle.com/cloud-infrastructure/post/dedicated-kms-owning-keys-hsm-partitions-cloud , consulted 2026-12-21.
15. IBM, "Hyper Protect Crypto Services", https://www.ibm.com/products/hyper-protect-crypto , consulted 2026-12-21.
16. IBM, "Cloud HSM pricing" page, https://www.ibm.com/cloud/hardware-security-module , consulted 2026-12-21.
17. Utimaco, "Utimaco's Payment HSMaaS available on IBM Cloud", https://utimaco.com/news/press-releases/utimacos-payment-hsmaas-available-ibm-cloud-facilitate-payment-transactions , consulted 2026-12-21.
18. Thales, "Luna Cloud HSM services (DPoD)", https://cpl.thalesgroup.com/encryption/data-protection-on-demand , consulted 2026-12-21.
19. Eviden, "Eviden launches PQC HSMaaS" (2024-10-08), https://eviden.com/insights/press-releases/eviden-launches-pqc-hsmaas-a-eu-sovereign-post-quantum-cryptography-hardware-security-module-as-a-service/ , consulted 2026-12-21.
