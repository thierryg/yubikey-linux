// SPDX-License-Identifier: MIT
#include "cose.h"

namespace ahsm {
namespace fido {

Status writeCoseKey(CborWriter& w, const PublicKey& pub, int64_t alg) {
    if (pub.type == KeyType::EcP256 && pub.keyLen == 65 && pub.key[0] == 0x04) {
        w.map(5);
        w.uint(1);
        w.uint(2);  // kty: EC2
        w.uint(3);
        w.integer(alg);
        w.integer(-1);
        w.uint(1);  // crv: P-256
        w.integer(-2);
        w.bytes(ByteView(pub.key + 1, 32));
        w.integer(-3);
        w.bytes(ByteView(pub.key + 33, 32));
    } else if (pub.type == KeyType::Ed25519 && pub.keyLen == 32) {
        w.map(4);
        w.uint(1);
        w.uint(1);  // kty: OKP
        w.uint(3);
        w.integer(alg);
        w.integer(-1);
        w.uint(6);  // crv: Ed25519
        w.integer(-2);
        w.bytes(pub.keyView());
    } else {
        return Status::InvalidArgument;
    }
    return w.ok() ? Status::Ok : Status::BufferTooSmall;
}

Status parseCoseP256(const CborItem& key, uint8_t point[65]) {
    if (key.type != CborType::Map) return Status::InvalidArgument;
    CborItem kty, crv, x, y;
    int64_t v = 0;
    if (cborMapGet(key, 1, kty) != Status::Ok || !kty.toInt(v) || v != 2) return Status::InvalidArgument;
    if (cborMapGet(key, -1, crv) != Status::Ok || !crv.toInt(v) || v != 1) return Status::InvalidArgument;
    if (cborMapGet(key, -2, x) != Status::Ok || x.type != CborType::Bytes || x.data.size() != 32) {
        return Status::InvalidArgument;
    }
    if (cborMapGet(key, -3, y) != Status::Ok || y.type != CborType::Bytes || y.data.size() != 32) {
        return Status::InvalidArgument;
    }
    point[0] = 0x04;
    memcpy(point + 1, x.data.data(), 32);
    memcpy(point + 33, y.data.data(), 32);
    return Status::Ok;
}

}  // namespace fido
}  // namespace ahsm
