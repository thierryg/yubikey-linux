// SPDX-License-Identifier: MIT
/**
 * @file attestation.h
 * @brief U2F attestation key and its self-signed X.509 certificate.
 *
 * U2F REGISTER responses must carry an attestation certificate (FIDO U2F
 * Raw Message Formats §4.3). The device has no vendor batch certificate, so
 * at first boot it generates a P-256 key in the SE (oid::kFidoAttestation)
 * and a self-signed X.509 v3 certificate (RFC 5280) for it:
 *
 *   subject = issuer = CN=arduino-hsm U2F attestation, OU=Authenticator Attestation,
 *                      O=arduino-hsm
 *   validity 2020-01-01 .. 9999-12-31, serial = 16 random bytes
 *   extensions: basicConstraints CA:FALSE, FIDO U2F transports (usb,
 *   1.3.6.1.4.1.45724.2.1.1), FIDO AAGUID (1.3.6.1.4.1.45724.1.1.4)
 *   signature ecdsa-with-SHA256
 *
 * The certificate is public and stored in clear ("u2f/attcert"); it
 * survives authenticatorReset (like a vendor certificate would). Relying
 * parties that require a trusted vendor attestation will reject it; the
 * common deployments (OpenSSH, pam_u2f, browsers with attestation "none")
 * accept it.
 */
#pragma once

#include "../se/secure_element.h"
#include "../storage/storage.h"

namespace ahsm {
namespace fido {

class Attestation {
public:
    static const size_t kMaxCertificate = 640;

    Attestation(ISecureElement& se, IStorage& storage);

    /** Load the certificate, or create key and certificate on first boot. */
    Status begin();

    /** DER certificate (valid after begin()). */
    ByteView certificate() const { return ByteView(cert_, certLen_); }

    /** ECDSA-SHA256 (DER) with the attestation key over @p message. */
    Status sign(ByteView message, uint8_t* sig, size_t& sigLen);

    /** Delete key and certificate (used by tests and full device wipes). */
    Status erase();

private:
    Status create();

    ISecureElement& se_;
    IStorage& storage_;
    uint8_t cert_[kMaxCertificate];
    size_t certLen_;
};

/**
 * Build a self-signed certificate for the P-256 key @p key (see file
 * comment). @p len is in/out.
 */
Status buildSelfSignedCertificate(ISecureElement& se, ObjectId key, ByteView serial, uint8_t* out, size_t& len);

}  // namespace fido
}  // namespace ahsm
