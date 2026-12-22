// SPDX-License-Identifier: MIT
#include "piv_x509.h"

#include "../common/secure.h"
#include "../common/tlv.h"
#include "../crypto/asn1.h"
#include "../crypto/hash.h"

namespace ahsm {
namespace piv {

const uint8_t kOidYubicoFirmware[10] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xC4, 0x0A, 0x03, 0x03};
const uint8_t kOidYubicoSerial[10] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xC4, 0x0A, 0x03, 0x07};
const uint8_t kOidYubicoPolicy[10] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xC4, 0x0A, 0x03, 0x08};
const uint8_t kOidYubicoFormFactor[10] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xC4, 0x0A, 0x03, 0x09};
const uint8_t kOidBasicConstraints[3] = {0x55, 0x1D, 0x13};

namespace {

const uint8_t kOidRsaEncryption[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
const uint8_t kOidSha256WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};
const uint8_t kOidEcPublicKey[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01};
const uint8_t kOidP256[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
const uint8_t kOidP384[] = {0x2B, 0x81, 0x04, 0x00, 0x22};
const uint8_t kOidEcdsaSha256[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
const uint8_t kOidEd25519[] = {0x2B, 0x65, 0x70};
const uint8_t kOidX25519[] = {0x2B, 0x65, 0x6E};
const uint8_t kOidCommonName[] = {0x55, 0x04, 0x03};

/** INTEGER with the minimal positive encoding of big-endian @p v. */
bool putUnsignedInteger(ByteWriter& w, ByteView v) {
    size_t i = 0;
    while (i + 1 < v.size() && v[i] == 0) ++i;
    ByteView trimmed = v.sub(i);
    bool pad = trimmed.empty() || (trimmed[0] & 0x80) != 0;
    if (!TlvWriter::writeTag(w, 0x02) || !TlvWriter::writeLength(w, trimmed.size() + (pad ? 1 : 0))) return false;
    if (pad && !w.u8(0)) return false;
    return w.bytes(trimmed);
}

/** AlgorithmIdentifier of the signature produced by a @p signer key. */
Status writeSignatureAlgorithm(ByteWriter& w, KeyType signer) {
    TlvWriter tw(w);
    size_t m = tw.begin(0x30);
    if (isRsa(signer)) {
        tw.put(0x06, ByteView(kOidSha256WithRsa));
        tw.put(0x05, ByteView());
    } else if (signer == KeyType::EcP256 || signer == KeyType::EcP384) {
        tw.put(0x06, ByteView(kOidEcdsaSha256));
    } else if (signer == KeyType::Ed25519) {
        tw.put(0x06, ByteView(kOidEd25519));
    } else {
        return Status::NotSupported;
    }
    tw.end(m);
    return w.status();
}

/** Cursor over DER elements with single-byte tags. */
class DerCursor {
public:
    explicit DerCursor(ByteView v) : v_(v), pos_(0) {}
    /** Read the next element; @p whole includes the tag and length. */
    bool next(uint8_t& tag, ByteView& whole, ByteView& value) {
        ByteReader r(v_.sub(pos_));
        tag = r.u8();
        if ((tag & 0x1F) == 0x1F) return false;
        uint8_t l = r.u8();
        size_t len;
        if (l < 0x80) {
            len = l;
        } else if (l == 0x81) {
            len = r.u8();
        } else if (l == 0x82) {
            len = r.u16();
        } else {
            return false;
        }
        value = r.bytes(len);
        if (!r.ok()) return false;
        whole = v_.sub(pos_, r.position());
        pos_ += r.position();
        return true;
    }

private:
    ByteView v_;
    size_t pos_;
};

}  // namespace

Status writeSubjectPublicKeyInfo(ByteWriter& w, const PublicKey& pub) {
    TlvWriter tw(w);
    size_t spki = tw.begin(0x30);
    size_t alg = tw.begin(0x30);
    if (isRsa(pub.type)) {
        tw.put(0x06, ByteView(kOidRsaEncryption));
        tw.put(0x05, ByteView());
    } else if (pub.type == KeyType::EcP256 || pub.type == KeyType::EcP384) {
        tw.put(0x06, ByteView(kOidEcPublicKey));
        tw.put(0x06, pub.type == KeyType::EcP256 ? ByteView(kOidP256) : ByteView(kOidP384));
    } else if (pub.type == KeyType::Ed25519) {
        tw.put(0x06, ByteView(kOidEd25519));
    } else if (pub.type == KeyType::X25519) {
        tw.put(0x06, ByteView(kOidX25519));
    } else {
        return Status::NotSupported;
    }
    tw.end(alg);
    size_t bits = tw.begin(0x03);
    w.u8(0);  // No unused bits.
    if (isRsa(pub.type)) {
        size_t seq = tw.begin(0x30);
        putUnsignedInteger(w, pub.keyView());
        putUnsignedInteger(w, pub.exponentView());
        tw.end(seq);
    } else {
        w.bytes(pub.keyView());
    }
    tw.end(bits);
    tw.end(spki);
    return w.status();
}

Status writeCommonNameName(ByteWriter& w, ByteView cnUtf8) {
    TlvWriter tw(w);
    size_t name = tw.begin(0x30);
    size_t rdn = tw.begin(0x31);
    size_t atv = tw.begin(0x30);
    tw.put(0x06, ByteView(kOidCommonName));
    tw.put(0x0C, cnUtf8);
    tw.end(atv);
    tw.end(rdn);
    tw.end(name);
    return w.status();
}

Status writeExtension(ByteWriter& w, ByteView oid, bool critical, ByteView extnValue) {
    TlvWriter tw(w);
    size_t ext = tw.begin(0x30);
    tw.put(0x06, oid);
    if (critical) {
        tw.putU8(0x01, 0xFF);
    }
    tw.put(0x04, extnValue);
    tw.end(ext);
    return w.status();
}

Status buildCertificate(ISecureElement& se, ObjectId signer, const CertificateTemplate& t, ByteWriter& out) {
    if (t.subjectKey == nullptr || t.serial.empty() || (t.serial[0] & 0x80) != 0) {
        return Status::InvalidArgument;
    }
    KeyType signerType = se.typeOf(signer);
    if (!isRsa(signerType) && signerType != KeyType::EcP256 && signerType != KeyType::EcP384 &&
        signerType != KeyType::Ed25519) {
        return Status::NotSupported;
    }

    TlvWriter tw(out);
    size_t cert = tw.begin(0x30);
    size_t tbsStart = out.size();
    size_t tbs = tw.begin(0x30);
    size_t ver = tw.begin(0xA0);
    tw.putU8(0x02, 2);  // v3
    tw.end(ver);
    tw.put(0x02, t.serial);
    AHSM_TRY(writeSignatureAlgorithm(out, signerType));
    out.bytes(t.issuer);
    out.bytes(t.validity);
    out.bytes(t.subject);
    AHSM_TRY(writeSubjectPublicKeyInfo(out, *t.subjectKey));
    if (!t.extensions.empty()) {
        size_t a3 = tw.begin(0xA3);
        size_t seq = tw.begin(0x30);
        out.bytes(t.extensions);
        tw.end(seq);
        tw.end(a3);
    }
    if (!tw.end(tbs) || !out.ok()) return Status::BufferTooSmall;
    ByteView tbsView(out.data() + tbsStart, out.size() - tbsStart);

    // Signature over the TBSCertificate, appended as a BIT STRING.
    static uint8_t sig[kMaxRsaBytes];
    size_t sigLen = sizeof sig;
    Status s;
    if (signerType == KeyType::Ed25519) {
        s = se.ed25519Sign(signer, tbsView, sig);
        sigLen = 64;
    } else {
        uint8_t digest[32];
        Sha256::hash(tbsView, digest);
        if (isRsa(signerType)) {
            static uint8_t em[kMaxRsaBytes];
            size_t k = keySizeBytes(signerType);
            uint8_t payload[19 + 32];
            ByteView prefix = digestInfoPrefix(HashAlg::Sha256);
            memcpy(payload, prefix.data(), prefix.size());
            memcpy(payload + prefix.size(), digest, 32);
            s = pkcs1Type1Pad(ByteView(payload, prefix.size() + 32), em, k);
            if (ok(s)) s = se.rsaPrivate(signer, ByteView(em, k), sig, sigLen);
            secureZero(em, k);
        } else {
            s = se.ecdsaSign(signer, ByteView(digest, 32), SigFormat::Der, sig, sigLen);
        }
    }
    if (!ok(s)) return s;
    AHSM_TRY(writeSignatureAlgorithm(out, signerType));
    size_t bits = tw.begin(0x03);
    out.u8(0);
    out.bytes(sig, sigLen);
    tw.end(bits);
    if (!tw.end(cert) || !out.ok()) return Status::BufferTooSmall;
    return Status::Ok;
}

Status certificateSubjectAndValidity(ByteView cert, ByteView& subject, ByteView& validity) {
    uint8_t tag;
    ByteView whole, value;
    DerCursor top(cert);
    if (!top.next(tag, whole, value) || tag != 0x30) return Status::InvalidArgument;
    DerCursor c(value);
    if (!c.next(tag, whole, value) || tag != 0x30) return Status::InvalidArgument;
    DerCursor tbs(value);
    if (!tbs.next(tag, whole, value)) return Status::InvalidArgument;
    if (tag == 0xA0 && !tbs.next(tag, whole, value)) return Status::InvalidArgument;  // Optional version.
    if (tag != 0x02) return Status::InvalidArgument;                                    // serialNumber
    if (!tbs.next(tag, whole, value) || tag != 0x30) return Status::InvalidArgument;   // signature
    if (!tbs.next(tag, whole, value) || tag != 0x30) return Status::InvalidArgument;   // issuer
    if (!tbs.next(tag, validity, value) || tag != 0x30) return Status::InvalidArgument;
    if (!tbs.next(tag, subject, value) || tag != 0x30) return Status::InvalidArgument;
    return Status::Ok;
}

}  // namespace piv
}  // namespace ahsm
