// SPDX-License-Identifier: MIT
/**
 * @file piv_x509.h
 * @brief Compact X.509 v3 DER builder for PIV attestation (RFC 5280).
 *
 * The PIV applet produces two kinds of certificates:
 *  - the self-signed attestation CA of slot F9, created at first boot;
 *  - attestation certificates (Yubico ATTEST extension, INS F9) for keys
 *    generated on the device, signed by the F9 key.
 *
 * Everything is written straight into a caller-provided ByteWriter, so no
 * heap and no intermediate copy of the TBSCertificate is needed: the TBS is
 * hashed in place and the signature is appended behind it.
 *
 * Supported signers: ECDSA P-256 / P-384 with SHA-256 (ecdsa-with-SHA256,
 * RFC 5758), RSA PKCS#1 v1.5 with SHA-256 (RFC 4055) and Ed25519
 * (RFC 8410). Supported subject keys: RSA, P-256, P-384, Ed25519, X25519.
 */
#pragma once

#include "../common/bytes.h"
#include "../common/status.h"
#include "../se/secure_element.h"

namespace ahsm {
namespace piv {

/** Fields of a certificate, all pre-encoded except the subject key. */
struct CertificateTemplate {
    /** Serial number INTEGER content (big-endian, must be positive). */
    ByteView serial;
    /** Complete DER Name of the issuer (SEQUENCE). */
    ByteView issuer;
    /** Complete DER Name of the subject (SEQUENCE). */
    ByteView subject;
    /** Complete DER Validity (SEQUENCE of two times). */
    ByteView validity;
    /** Subject public key. */
    const PublicKey* subjectKey = nullptr;
    /** Concatenated DER Extension elements; empty for no extensions. */
    ByteView extensions;
};

/**
 * Write SubjectPublicKeyInfo for @p pub.
 * @return NotSupported for key types without an encoding here,
 *         BufferTooSmall when @p w overflows.
 */
Status writeSubjectPublicKeyInfo(ByteWriter& w, const PublicKey& pub);

/** Write a Name holding one commonName (UTF8String) attribute. */
Status writeCommonNameName(ByteWriter& w, ByteView cnUtf8);

/**
 * Write one Extension: SEQUENCE { extnID, [critical TRUE], extnValue }.
 * @param oid      OBJECT IDENTIFIER content bytes (without tag/length).
 * @param extnValue content of the extnValue OCTET STRING.
 */
Status writeExtension(ByteWriter& w, ByteView oid, bool critical, ByteView extnValue);

/**
 * Build and sign a certificate into @p out using the key pair @p signer.
 * @return NotSupported when the signer key type cannot sign certificates,
 *         CryptoError / IoError from the secure element, BufferTooSmall.
 */
Status buildCertificate(ISecureElement& se, ObjectId signer, const CertificateTemplate& t, ByteWriter& out);

/**
 * Locate the subject Name and the Validity of a DER certificate (views
 * into @p cert including tag and length).
 * @return InvalidArgument when the certificate is malformed.
 */
Status certificateSubjectAndValidity(ByteView cert, ByteView& subject, ByteView& validity);

/** OID content bytes of the Yubico PIV attestation extensions (1.3.6.1.4.1.41482.3.x). */
extern const uint8_t kOidYubicoFirmware[10];  ///< .3.3: 3 raw bytes.
extern const uint8_t kOidYubicoSerial[10];    ///< .3.7: DER INTEGER.
extern const uint8_t kOidYubicoPolicy[10];    ///< .3.8: pin policy, touch policy.
extern const uint8_t kOidYubicoFormFactor[10];///< .3.9: 1 byte.
/** OID content of basicConstraints (2.5.29.19). */
extern const uint8_t kOidBasicConstraints[3];

}  // namespace piv
}  // namespace ahsm
