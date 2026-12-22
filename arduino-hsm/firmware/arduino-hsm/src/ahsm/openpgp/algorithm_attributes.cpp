// SPDX-License-Identifier: MIT
/**
 * @file algorithm_attributes.cpp
 * @brief OpenPGP card algorithm attributes (see algorithm_attributes.h).
 */
#include "algorithm_attributes.h"

namespace ahsm {
namespace openpgp {

namespace {

// DER content octets of the curve OIDs (RFC 6637, RFC 5639, GnuPG).
const uint8_t kOidP256[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
const uint8_t kOidP384[] = {0x2B, 0x81, 0x04, 0x00, 0x22};
const uint8_t kOidP521[] = {0x2B, 0x81, 0x04, 0x00, 0x23};
const uint8_t kOidSecp256k1[] = {0x2B, 0x81, 0x04, 0x00, 0x0A};
const uint8_t kOidBp256[] = {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07};
const uint8_t kOidBp384[] = {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B};
const uint8_t kOidBp512[] = {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D};
const uint8_t kOidEd25519[] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01};
const uint8_t kOidCv25519[] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01};

struct CurveEntry {
    KeyType type;
    ByteView oid;
};

const CurveEntry kCurves[] = {
    {KeyType::EcP256, ByteView(kOidP256)},
    {KeyType::EcP384, ByteView(kOidP384)},
    {KeyType::EcP521, ByteView(kOidP521)},
    {KeyType::EcSecp256k1, ByteView(kOidSecp256k1)},
    {KeyType::EcBrainpoolP256r1, ByteView(kOidBp256)},
    {KeyType::EcBrainpoolP384r1, ByteView(kOidBp384)},
    {KeyType::EcBrainpoolP512r1, ByteView(kOidBp512)},
    {KeyType::Ed25519, ByteView(kOidEd25519)},
    {KeyType::X25519, ByteView(kOidCv25519)},
};

}  // namespace

ByteView curveOid(KeyType t) {
    for (const CurveEntry& c : kCurves) {
        if (c.type == t) return c.oid;
    }
    return ByteView();
}

KeyType curveFromOid(ByteView oid) {
    for (const CurveEntry& c : kCurves) {
        if (c.oid == oid) return c.type;
    }
    return KeyType::None;
}

bool slotAccepts(KeySlot slot, KeyType t) {
    if (t == KeyType::Rsa2048 || t == KeyType::Rsa3072 || t == KeyType::Rsa4096) return true;
    if (isWeierstrass(t)) return true;
    if (t == KeyType::Ed25519) return slot != KeySlot::Dec;
    if (t == KeyType::X25519) return slot == KeySlot::Dec;
    return false;
}

Status parseAttributes(ByteView attr, KeySlot slot, KeyType& type) {
    type = KeyType::None;
    if (attr.empty() || attr.size() > kMaxAttrLen) return Status::InvalidArgument;
    const uint8_t alg = attr[0];
    if (alg == kAlgRsa) {
        if (attr.size() != 5 && attr.size() != 6) return Status::InvalidArgument;
        const uint16_t bits = loadBe16(attr.data() + 1);
        const uint16_t eBits = loadBe16(attr.data() + 3);
        if (eBits < 17 || eBits > 32) return Status::InvalidArgument;
        if (attr.size() == 6 && attr[5] > 3) return Status::InvalidArgument;
        switch (bits) {
            case 2048: type = KeyType::Rsa2048; break;
            case 3072: type = KeyType::Rsa3072; break;
            case 4096: type = KeyType::Rsa4096; break;
            default: return Status::NotSupported;
        }
        return Status::Ok;
    }
    if (alg != kAlgEcdh && alg != kAlgEcdsa && alg != kAlgEddsa) return Status::InvalidArgument;
    ByteView oid = attr.sub(1);
    if (!oid.empty() && oid[oid.size() - 1] == 0xFF) oid = oid.sub(0, oid.size() - 1);
    if (oid.empty()) return Status::InvalidArgument;
    KeyType t = curveFromOid(oid);
    if (t == KeyType::None) return Status::NotSupported;
    bool valid = false;
    if (alg == kAlgEcdh) {
        valid = slot == KeySlot::Dec && (isWeierstrass(t) || t == KeyType::X25519);
    } else if (alg == kAlgEcdsa) {
        valid = slot != KeySlot::Dec && isWeierstrass(t);
    } else {  // EdDSA
        valid = slot != KeySlot::Dec && t == KeyType::Ed25519;
    }
    if (!valid) return Status::InvalidArgument;
    type = t;
    return Status::Ok;
}

Status encodeAttributes(KeyType t, KeySlot slot, AlgorithmAttributes& out) {
    out = AlgorithmAttributes();
    if (!slotAccepts(slot, t)) return Status::InvalidArgument;
    ByteWriter w(out.data, sizeof out.data);
    if (isRsa(t)) {
        w.u8(kAlgRsa);
        w.u16(static_cast<uint16_t>(keySizeBytes(t) * 8));
        w.u16(0x0020);  // Exponent field size in bits (65537 fits).
        w.u8(0x00);     // Import format: standard (e, p, q).
    } else {
        uint8_t alg = kAlgEcdsa;
        if (t == KeyType::Ed25519) {
            alg = kAlgEddsa;
        } else if (slot == KeySlot::Dec) {
            alg = kAlgEcdh;
        }
        w.u8(alg);
        w.bytes(curveOid(t));
    }
    if (!w.ok()) return Status::BufferTooSmall;
    out.len = w.size();
    return Status::Ok;
}

}  // namespace openpgp
}  // namespace ahsm
