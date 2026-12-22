// SPDX-License-Identifier: MIT
#include "attestation.h"

#include "../common/tlv.h"
#include "../crypto/hash.h"
#include "../device/identity.h"

namespace ahsm {
namespace fido {

namespace {

const char kCertKey[] = "u2f/attcert";

const uint8_t kOidEcdsaSha256[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
const uint8_t kOidEcPublicKey[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01};
const uint8_t kOidPrime256v1[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
const uint8_t kOidCommonName[] = {0x55, 0x04, 0x03};
const uint8_t kOidOrganization[] = {0x55, 0x04, 0x0A};
const uint8_t kOidOrgUnit[] = {0x55, 0x04, 0x0B};
const uint8_t kOidBasicConstraints[] = {0x55, 0x1D, 0x13};
const uint8_t kOidFidoTransports[] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xE5, 0x1C, 0x02, 0x01, 0x01};
const uint8_t kOidFidoAaguid[] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xE5, 0x1C, 0x01, 0x01, 0x04};

void putRdn(TlvWriter& t, ByteView oid, const char* value) {
    size_t set = t.begin(0x31);
    size_t seq = t.begin(0x30);
    t.put(0x06, oid);
    t.put(0x0C, ByteView::fromString(value));  // UTF8String
    t.end(seq);
    t.end(set);
}

void putName(TlvWriter& t) {
    size_t name = t.begin(0x30);
    putRdn(t, ByteView(kOidOrganization), "arduino-hsm");
    putRdn(t, ByteView(kOidOrgUnit), "Authenticator Attestation");
    putRdn(t, ByteView(kOidCommonName), "arduino-hsm U2F attestation");
    t.end(name);
}

void putAlgorithm(TlvWriter& t) {
    size_t alg = t.begin(0x30);
    t.put(0x06, ByteView(kOidEcdsaSha256));
    t.end(alg);
}

}  // namespace

Status buildSelfSignedCertificate(ISecureElement& se, ObjectId key, ByteView serial, uint8_t* out, size_t& len) {
    PublicKey pub;
    AHSM_TRY(se.publicKey(key, pub));
    if (pub.type != KeyType::EcP256 || pub.keyLen != 65) return Status::InvalidArgument;

    // TBSCertificate, written at the start of the output buffer.
    ByteWriter w(out, len);
    TlvWriter t(w);
    size_t tbs = t.begin(0x30);
    {
        size_t v = t.begin(0xA0);
        uint8_t two = 2;
        t.put(0x02, ByteView(&two, 1));
        t.end(v);
    }
    t.put(0x02, serial);
    putAlgorithm(t);
    putName(t);
    {
        size_t validity = t.begin(0x30);
        t.put(0x17, ByteView::fromString("200101000000Z"));    // UTCTime
        t.put(0x18, ByteView::fromString("99991231235959Z"));  // GeneralizedTime: no expiry
        t.end(validity);
    }
    putName(t);
    {
        size_t spki = t.begin(0x30);
        size_t alg = t.begin(0x30);
        t.put(0x06, ByteView(kOidEcPublicKey));
        t.put(0x06, ByteView(kOidPrime256v1));
        t.end(alg);
        uint8_t bits[66];
        bits[0] = 0;
        memcpy(bits + 1, pub.key, 65);
        t.put(0x03, ByteView(bits, sizeof bits));
        t.end(spki);
    }
    {
        size_t ext3 = t.begin(0xA3);
        size_t exts = t.begin(0x30);
        // basicConstraints: CA FALSE (empty SEQUENCE).
        size_t e1 = t.begin(0x30);
        t.put(0x06, ByteView(kOidBasicConstraints));
        static const uint8_t kEmptySeq[] = {0x30, 0x00};
        t.put(0x04, ByteView(kEmptySeq));
        t.end(e1);
        // FIDO U2F transports: BIT STRING, usb = bit 2.
        size_t e2 = t.begin(0x30);
        t.put(0x06, ByteView(kOidFidoTransports));
        static const uint8_t kUsb[] = {0x03, 0x02, 0x05, 0x20};
        t.put(0x04, ByteView(kUsb));
        t.end(e2);
        // FIDO AAGUID: OCTET STRING { OCTET STRING aaguid }.
        size_t e3 = t.begin(0x30);
        t.put(0x06, ByteView(kOidFidoAaguid));
        uint8_t inner[18];
        inner[0] = 0x04;
        inner[1] = 16;
        memcpy(inner + 2, kAaguid, 16);
        t.put(0x04, ByteView(inner, sizeof inner));
        t.end(e3);
        t.end(exts);
        t.end(ext3);
    }
    if (!t.end(tbs) || !w.ok()) return Status::BufferTooSmall;
    size_t tbsLen = w.size();

    uint8_t digest[32];
    Sha256::hash(ByteView(out, tbsLen), digest);
    uint8_t sig[80];
    sig[0] = 0;  // BIT STRING unused-bits byte.
    size_t sigLen = sizeof sig - 1;
    AHSM_TRY(se.ecdsaSign(key, ByteView(digest, 32), SigFormat::Der, sig + 1, sigLen));

    // Certificate ::= SEQUENCE { tbs, algorithm, signature }. Build the
    // header in front: move the TBS right to make room.
    uint8_t tail[128];
    ByteWriter tw(tail, sizeof tail);
    TlvWriter tt(tw);
    putAlgorithm(tt);
    tt.put(0x03, ByteView(sig, sigLen + 1));
    if (!tw.ok()) return Status::BufferTooSmall;
    size_t bodyLen = tbsLen + tw.size();
    size_t hdr = TlvWriter::headerSize(0x30, bodyLen);
    if (hdr + bodyLen > len) return Status::BufferTooSmall;
    memmove(out + hdr, out, tbsLen);
    ByteWriter hw(out, hdr);
    TlvWriter::writeTag(hw, 0x30);
    TlvWriter::writeLength(hw, bodyLen);
    if (!hw.ok() || hw.size() != hdr) return Status::InvalidState;
    memcpy(out + hdr + tbsLen, tail, tw.size());
    len = hdr + bodyLen;
    return Status::Ok;
}

const size_t Attestation::kMaxCertificate;

Attestation::Attestation(ISecureElement& se, IStorage& storage)
    : se_(se), storage_(storage), cert_(), certLen_(0) {}

Status Attestation::begin() {
    size_t len = 0;
    Status s = storage_.get(kCertKey, cert_, sizeof cert_, len);
    if (s == Status::Ok && se_.exists(oid::kFidoAttestation)) {
        certLen_ = len;
        return Status::Ok;
    }
    if (s != Status::Ok && s != Status::NotFound) return s;
    return create();
}

Status Attestation::create() {
    certLen_ = 0;
    AHSM_TRY(se_.generate(oid::kFidoAttestation, KeyType::EcP256));
    uint8_t serial[16];
    AHSM_TRY(se_.random(serial, sizeof serial));
    serial[0] = static_cast<uint8_t>((serial[0] & 0x3F) | 0x40);  // Positive, minimal, non-zero.
    size_t len = sizeof cert_;
    AHSM_TRY(buildSelfSignedCertificate(se_, oid::kFidoAttestation, ByteView(serial, 16), cert_, len));
    AHSM_TRY(storage_.put(kCertKey, ByteView(cert_, len)));
    certLen_ = len;
    return Status::Ok;
}

Status Attestation::sign(ByteView message, uint8_t* sig, size_t& sigLen) {
    uint8_t digest[32];
    Sha256::hash(message, digest);
    return se_.ecdsaSign(oid::kFidoAttestation, ByteView(digest, 32), SigFormat::Der, sig, sigLen);
}

Status Attestation::erase() {
    certLen_ = 0;
    Status s = storage_.remove(kCertKey);
    if (se_.exists(oid::kFidoAttestation)) se_.erase(oid::kFidoAttestation);
    return s == Status::NotFound ? Status::Ok : s;
}

}  // namespace fido
}  // namespace ahsm
