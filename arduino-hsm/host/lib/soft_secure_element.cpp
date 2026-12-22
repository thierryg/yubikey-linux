// SPDX-License-Identifier: MIT
/**
 * @file soft_secure_element.cpp
 * @brief OpenSSL 3 implementation of ISecureElement (tests, simulator).
 *
 * Only the EVP / OSSL_PARAM APIs of OpenSSL 3.0 are used (no deprecated
 * EC_KEY / RSA low-level calls).
 *
 * Determinism: when Options::seed is non-zero, random() and the generation
 * of EC, Edwards/Montgomery and HMAC keys draw from a SHA-256 counter DRBG
 * seeded with the seed, so a test run is reproducible. RSA key generation
 * and the ECDSA per-signature nonce always use the OpenSSL RNG (prime
 * search cannot be fed from our DRBG through the public EVP API).
 *
 * Fault injection: every ISecureElement method except supports() consumes
 * one pending fault from failNext(); a faulted call returns IoError
 * (false / KeyType::None for exists() / typeOf()) without side effects.
 */
#include "soft_secure_element.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cstring>
#include <fstream>

#include "ahsm/crypto/asn1.h"
#include "ahsm/crypto/hash.h"

namespace ahsm {
namespace host {

namespace {

// ---- RAII wrappers ------------------------------------------------------------

struct PkeyFree {
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
struct CtxFree {
    void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); }
};
struct MdCtxFree {
    void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); }
};
struct BnFree {
    void operator()(BIGNUM* p) const { BN_clear_free(p); }
};
struct BnCtxFree {
    void operator()(BN_CTX* p) const { BN_CTX_free(p); }
};
struct GroupFree {
    void operator()(EC_GROUP* p) const { EC_GROUP_free(p); }
};
struct PointFree {
    void operator()(EC_POINT* p) const { EC_POINT_free(p); }
};
struct ParamBldFree {
    void operator()(OSSL_PARAM_BLD* p) const { OSSL_PARAM_BLD_free(p); }
};
struct ParamFree {
    void operator()(OSSL_PARAM* p) const { OSSL_PARAM_free(p); }
};

using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;
using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, CtxFree>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxFree>;
using BnPtr = std::unique_ptr<BIGNUM, BnFree>;
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxFree>;
using GroupPtr = std::unique_ptr<EC_GROUP, GroupFree>;
using PointPtr = std::unique_ptr<EC_POINT, PointFree>;
using ParamBldPtr = std::unique_ptr<OSSL_PARAM_BLD, ParamBldFree>;
using ParamPtr = std::unique_ptr<OSSL_PARAM, ParamFree>;

BnPtr bnFrom(ByteView v) { return BnPtr(BN_bin2bn(v.data(), static_cast<int>(v.size()), nullptr)); }

// ---- Curve tables ----------------------------------------------------------------

int curveNid(KeyType t) {
    switch (t) {
        case KeyType::EcP256: return NID_X9_62_prime256v1;
        case KeyType::EcP384: return NID_secp384r1;
        case KeyType::EcP521: return NID_secp521r1;
        case KeyType::EcSecp256k1: return NID_secp256k1;
        case KeyType::EcBrainpoolP256r1: return NID_brainpoolP256r1;
        case KeyType::EcBrainpoolP384r1: return NID_brainpoolP384r1;
        case KeyType::EcBrainpoolP512r1: return NID_brainpoolP512r1;
        default: return NID_undef;
    }
}

const char* groupName(KeyType t) {
    int nid = curveNid(t);
    return nid == NID_undef ? nullptr : OBJ_nid2sn(nid);
}

/** Build an EC key pair from a private scalar (computes the public point). */
PkeyPtr ecFromPrivate(KeyType t, ByteView scalar) {
    GroupPtr group(EC_GROUP_new_by_curve_name(curveNid(t)));
    BnCtxPtr bnctx(BN_CTX_new());
    if (!group || !bnctx || scalar.empty() || scalar.size() > keySizeBytes(t)) return PkeyPtr();
    BnPtr d = bnFrom(scalar);
    const BIGNUM* order = EC_GROUP_get0_order(group.get());
    if (!d || BN_is_zero(d.get()) || BN_cmp(d.get(), order) >= 0) return PkeyPtr();
    PointPtr q(EC_POINT_new(group.get()));
    if (!q || EC_POINT_mul(group.get(), q.get(), d.get(), nullptr, nullptr, bnctx.get()) != 1) return PkeyPtr();
    uint8_t pub[kMaxEcPointBytes];
    size_t pubLen = EC_POINT_point2oct(group.get(), q.get(), POINT_CONVERSION_UNCOMPRESSED, pub, sizeof pub,
                                       bnctx.get());
    if (pubLen == 0) return PkeyPtr();

    ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld || OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, groupName(t), 0) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, d.get()) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, pub, pubLen) != 1) {
        return PkeyPtr();
    }
    ParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    CtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* pkey = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &pkey, EVP_PKEY_KEYPAIR, params.get()) != 1) {
        return PkeyPtr();
    }
    return PkeyPtr(pkey);
}

/** Build an EC public key from 04 || X || Y; the point is checked on the curve. */
PkeyPtr ecFromPublic(KeyType t, ByteView point) {
    if (!isWeierstrass(t) || point.size() != 1 + 2 * keySizeBytes(t) || point[0] != 0x04) return PkeyPtr();
    GroupPtr group(EC_GROUP_new_by_curve_name(curveNid(t)));
    PointPtr q(group ? EC_POINT_new(group.get()) : nullptr);
    if (!q || EC_POINT_oct2point(group.get(), q.get(), point.data(), point.size(), nullptr) != 1 ||
        EC_POINT_is_on_curve(group.get(), q.get(), nullptr) != 1) {
        return PkeyPtr();
    }
    ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld || OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, groupName(t), 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) != 1) {
        return PkeyPtr();
    }
    ParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    CtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* pkey = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &pkey, EVP_PKEY_PUBLIC_KEY, params.get()) != 1) {
        return PkeyPtr();
    }
    return PkeyPtr(pkey);
}

/** Build an RSA public key from n and e. */
PkeyPtr rsaFromPublic(ByteView n, ByteView e) {
    BnPtr bn = bnFrom(n), be = bnFrom(e);
    ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bn || !be || !bld || OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, bn.get()) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, be.get()) != 1) {
        return PkeyPtr();
    }
    ParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    CtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
    EVP_PKEY* pkey = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &pkey, EVP_PKEY_PUBLIC_KEY, params.get()) != 1) {
        return PkeyPtr();
    }
    return PkeyPtr(pkey);
}

/** Build a raw-key EdDSA / X25519 key. */
PkeyPtr rawPrivate(KeyType t, ByteView scalar) {
    if (scalar.size() != 32) return PkeyPtr();
    int id = t == KeyType::Ed25519 ? EVP_PKEY_ED25519 : EVP_PKEY_X25519;
    return PkeyPtr(EVP_PKEY_new_raw_private_key(id, nullptr, scalar.data(), scalar.size()));
}

PkeyPtr rawPublic(KeyType t, ByteView pub) {
    if (pub.size() != 32) return PkeyPtr();
    int id = t == KeyType::Ed25519 ? EVP_PKEY_ED25519 : EVP_PKEY_X25519;
    return PkeyPtr(EVP_PKEY_new_raw_public_key(id, nullptr, pub.data(), pub.size()));
}

/** Peer public key for ECDH, encoded like PublicKey::key. */
PkeyPtr peerKey(KeyType t, ByteView pub) {
    if (t == KeyType::X25519) return rawPublic(t, pub);
    return ecFromPublic(t, pub);
}

bool deriveShared(EVP_PKEY* own, EVP_PKEY* peer, std::vector<uint8_t>& out) {
    CtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr));
    size_t len = 0;
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), peer) != 1 ||
        EVP_PKEY_derive(ctx.get(), nullptr, &len) != 1) {
        return false;
    }
    out.resize(len);
    if (EVP_PKEY_derive(ctx.get(), out.data(), &len) != 1) return false;
    out.resize(len);
    return true;
}

/** Fill a PublicKey from an EVP key of type @p t. */
Status exportPublic(KeyType t, EVP_PKEY* pkey, PublicKey& out) {
    out = PublicKey();
    out.type = t;
    if (isWeierstrass(t)) {
        // Read the affine coordinates: the encoded PUB_KEY parameter may be
        // compressed depending on the OpenSSL version and key origin.
        BIGNUM* x = nullptr;
        BIGNUM* y = nullptr;
        if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &x) != 1 ||
            EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &y) != 1) {
            BN_free(x);
            BN_free(y);
            return Status::CryptoError;
        }
        BnPtr bx(x), by(y);
        const int n = static_cast<int>(keySizeBytes(t));
        out.key[0] = 0x04;
        if (BN_bn2binpad(x, out.key + 1, n) != n || BN_bn2binpad(y, out.key + 1 + n, n) != n) {
            return Status::CryptoError;
        }
        out.keyLen = 1 + 2 * static_cast<size_t>(n);
        return Status::Ok;
    }
    if (t == KeyType::Ed25519 || t == KeyType::X25519) {
        size_t len = sizeof out.key;
        if (EVP_PKEY_get_raw_public_key(pkey, out.key, &len) != 1) return Status::CryptoError;
        out.keyLen = len;
        return Status::Ok;
    }
    if (isRsa(t)) {
        BIGNUM* n = nullptr;
        BIGNUM* e = nullptr;
        if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n) != 1 ||
            EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e) != 1) {
            BN_free(n);
            BN_free(e);
            return Status::CryptoError;
        }
        BnPtr bn(n), be(e);
        if (static_cast<size_t>(BN_num_bytes(n)) > sizeof out.key ||
            static_cast<size_t>(BN_num_bytes(e)) > sizeof out.exponent) {
            return Status::CryptoError;
        }
        out.keyLen = static_cast<size_t>(BN_bn2bin(n, out.key));
        out.exponentLen = static_cast<size_t>(BN_bn2bin(e, out.exponent));
        return Status::Ok;
    }
    return Status::NotSupported;
}

/** Construct a full RSA private key from e, p, q (CRT parts computed). */
PkeyPtr rsaFromFactors(const BIGNUM* e, const BIGNUM* p, const BIGNUM* q, BIGNUM* dpOut, BIGNUM* dqOut,
                       BIGNUM* qinvOut) {
    BnCtxPtr ctx(BN_CTX_new());
    BnPtr n(BN_new()), d(BN_new()), p1(BN_new()), q1(BN_new()), phi(BN_new()), dp(BN_new()), dq(BN_new()),
        qinv(BN_new());
    if (!ctx || !n || !d || !p1 || !q1 || !phi || !dp || !dq || !qinv) return PkeyPtr();
    if (BN_mul(n.get(), p, q, ctx.get()) != 1 || BN_sub(p1.get(), p, BN_value_one()) != 1 ||
        BN_sub(q1.get(), q, BN_value_one()) != 1 || BN_mul(phi.get(), p1.get(), q1.get(), ctx.get()) != 1 ||
        BN_mod_inverse(d.get(), e, phi.get(), ctx.get()) == nullptr ||
        BN_mod(dp.get(), d.get(), p1.get(), ctx.get()) != 1 || BN_mod(dq.get(), d.get(), q1.get(), ctx.get()) != 1 ||
        BN_mod_inverse(qinv.get(), q, p, ctx.get()) == nullptr) {
        return PkeyPtr();
    }
    if (dpOut) BN_copy(dpOut, dp.get());
    if (dqOut) BN_copy(dqOut, dq.get());
    if (qinvOut) BN_copy(qinvOut, qinv.get());
    ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld || OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, n.get()) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, e) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_D, d.get()) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_FACTOR1, p) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_FACTOR2, q) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_EXPONENT1, dp.get()) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_EXPONENT2, dq.get()) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_COEFFICIENT1, qinv.get()) != 1) {
        return PkeyPtr();
    }
    ParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    CtxPtr pctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
    EVP_PKEY* pkey = nullptr;
    if (!params || !pctx || EVP_PKEY_fromdata_init(pctx.get()) != 1 ||
        EVP_PKEY_fromdata(pctx.get(), &pkey, EVP_PKEY_KEYPAIR, params.get()) != 1) {
        return PkeyPtr();
    }
    return PkeyPtr(pkey);
}

size_t rsaModulusBytes(EVP_PKEY* pkey) { return static_cast<size_t>(EVP_PKEY_get_size(pkey)); }

void putU32(std::ostream& o, uint32_t v) {
    uint8_t b[4];
    storeBe32(b, v);
    o.write(reinterpret_cast<const char*>(b), 4);
}

bool getU32(std::istream& in, uint32_t& v) {
    uint8_t b[4];
    if (!in.read(reinterpret_cast<char*>(b), 4)) return false;
    v = loadBe32(b);
    return true;
}

const char kFileMagic[8] = {'A', 'H', 'S', 'M', 'S', 'E', '0', '1'};

}  // namespace

// ---- Object ---------------------------------------------------------------------------

struct SoftSecureElement::Object {
    KeyType type = KeyType::None;
    bool counter = false;
    uint32_t value = 0;
    PkeyPtr pkey;
    std::vector<uint8_t> secret;

    ~Object() {
        if (!secret.empty()) OPENSSL_cleanse(secret.data(), secret.size());
    }
};

SoftSecureElement::SoftSecureElement() : SoftSecureElement(Options()) {}

SoftSecureElement::SoftSecureElement(const Options& options) : options_(options), rngState_(0), failNext_(0) {}

SoftSecureElement::~SoftSecureElement() = default;

bool SoftSecureElement::injectFault() {
    if (failNext_ > 0) {
        --failNext_;
        return true;
    }
    return false;
}

SoftSecureElement::Object* SoftSecureElement::find(ObjectId id) {
    auto it = objects_.find(id);
    return it == objects_.end() ? nullptr : it->second.get();
}

size_t SoftSecureElement::objectCount() const { return objects_.size(); }

namespace {

/**
 * SHA-256 counter DRBG: block_i = SHA-256("ahsm-soft-se" || seed || i).
 * Test-only determinism; not a vetted DRBG construction.
 */
void drbgFill(uint64_t seed, uint64_t& counter, uint8_t* out, size_t n) {
    while (n > 0) {
        uint8_t in[12 + 16];
        memcpy(in, "ahsm-soft-se", 12);
        storeBe64(in + 12, seed);
        storeBe64(in + 20, counter++);
        uint8_t block[32];
        Sha256::hash(ByteView(in, sizeof in), block);
        size_t take = n < sizeof block ? n : sizeof block;
        memcpy(out, block, take);
        out += take;
        n -= take;
    }
}

}  // namespace

/** Internal randomness (no fault injection). */
static bool fillRandom(const SoftSecureElement::Options& o, uint64_t& state, uint8_t* out, size_t n) {
    if (n == 0) return true;
    if (o.seed != 0) {
        drbgFill(o.seed, state, out, n);
        return true;
    }
    return RAND_bytes(out, static_cast<int>(n)) == 1;
}

Status SoftSecureElement::begin() { return injectFault() ? Status::IoError : Status::Ok; }

bool SoftSecureElement::supports(KeyType t) const {
    switch (t) {
        case KeyType::EcP256:
        case KeyType::EcP384:
        case KeyType::EcP521:
        case KeyType::HmacKey:
            return true;
        case KeyType::EcSecp256k1: return options_.secp256k1;
        case KeyType::EcBrainpoolP256r1:
        case KeyType::EcBrainpoolP384r1:
        case KeyType::EcBrainpoolP512r1: return options_.brainpool;
        case KeyType::Ed25519: return options_.ed25519;
        case KeyType::X25519: return options_.x25519;
        case KeyType::Rsa1024:
        case KeyType::Rsa2048:
        case KeyType::Rsa3072: return options_.rsa;
        case KeyType::Rsa4096: return options_.rsa && options_.rsa4096;
        case KeyType::None: break;
    }
    return false;
}

Status SoftSecureElement::random(uint8_t* out, size_t n) {
    if (injectFault()) return Status::IoError;
    if (n != 0 && out == nullptr) return Status::InvalidArgument;
    return fillRandom(options_, rngState_, out, n) ? Status::Ok : Status::IoError;
}

Status SoftSecureElement::uniqueId(uint8_t* out, size_t& len) {
    if (injectFault()) return Status::IoError;
    if (len < options_.uniqueId.size()) return Status::BufferTooSmall;
    if (!options_.uniqueId.empty()) memcpy(out, options_.uniqueId.data(), options_.uniqueId.size());
    len = options_.uniqueId.size();
    return Status::Ok;
}

bool SoftSecureElement::exists(ObjectId id) {
    if (injectFault()) return false;
    return find(id) != nullptr;
}

Status SoftSecureElement::erase(ObjectId id) {
    if (injectFault()) return Status::IoError;
    auto it = objects_.find(id);
    if (it == objects_.end()) return Status::NotFound;
    objects_.erase(it);
    return Status::Ok;
}

Status SoftSecureElement::generate(ObjectId id, KeyType t) {
    if (injectFault()) return Status::IoError;
    if (!supports(t)) return Status::NotSupported;
    if (find(id) == nullptr && objects_.size() >= options_.maxObjects) return Status::NoSpace;

    std::unique_ptr<Object> obj(new Object());
    obj->type = t;
    if (t == KeyType::HmacKey) {
        obj->secret.resize(32);
        if (!fillRandom(options_, rngState_, obj->secret.data(), 32)) return Status::IoError;
    } else if (isWeierstrass(t)) {
        // Rejection sampling of a scalar in [1, n-1] from the (seeded) RNG.
        GroupPtr group(EC_GROUP_new_by_curve_name(curveNid(t)));
        if (!group) return Status::CryptoError;
        const int orderBits = EC_GROUP_order_bits(group.get());
        const size_t n = keySizeBytes(t);
        uint8_t scalar[66];
        for (int attempt = 0; attempt < 64 && !obj->pkey; ++attempt) {
            if (!fillRandom(options_, rngState_, scalar, n)) return Status::IoError;
            int extra = static_cast<int>(n * 8) - orderBits;
            if (extra > 0) scalar[0] = static_cast<uint8_t>(scalar[0] & (0xFF >> extra));
            obj->pkey = ecFromPrivate(t, ByteView(scalar, n));
        }
        OPENSSL_cleanse(scalar, sizeof scalar);
        if (!obj->pkey) return Status::CryptoError;
    } else if (t == KeyType::Ed25519 || t == KeyType::X25519) {
        uint8_t seed[32];
        if (!fillRandom(options_, rngState_, seed, sizeof seed)) return Status::IoError;
        obj->pkey = rawPrivate(t, ByteView(seed, sizeof seed));
        OPENSSL_cleanse(seed, sizeof seed);
        if (!obj->pkey) return Status::CryptoError;
    } else if (isRsa(t)) {
        // RSA uses the OpenSSL RNG even when seeded (see the file comment).
        CtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
        EVP_PKEY* pkey = nullptr;
        if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 ||
            EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), static_cast<int>(keySizeBytes(t) * 8)) != 1 ||
            EVP_PKEY_keygen(ctx.get(), &pkey) != 1) {
            return Status::CryptoError;
        }
        obj->pkey.reset(pkey);
    } else {
        return Status::NotSupported;
    }
    objects_[id] = std::move(obj);
    return Status::Ok;
}

Status SoftSecureElement::importPrivate(ObjectId id, const PrivateKeyMaterial& m) {
    if (injectFault()) return Status::IoError;
    const KeyType t = m.type;
    if (!supports(t)) return Status::NotSupported;
    if (find(id) == nullptr && objects_.size() >= options_.maxObjects) return Status::NoSpace;

    std::unique_ptr<Object> obj(new Object());
    obj->type = t;
    if (t == KeyType::HmacKey) {
        if (m.scalar.empty() || m.scalar.size() > 256) return Status::InvalidArgument;
        obj->secret.assign(m.scalar.begin(), m.scalar.end());
    } else if (isWeierstrass(t)) {
        obj->pkey = ecFromPrivate(t, m.scalar);
    } else if (t == KeyType::Ed25519 || t == KeyType::X25519) {
        obj->pkey = rawPrivate(t, m.scalar);
    } else if (isRsa(t)) {
        if (m.p.empty() || m.q.empty()) return Status::InvalidArgument;
        static const uint8_t kF4[] = {0x01, 0x00, 0x01};
        BnPtr e = bnFrom(m.e.empty() ? ByteView(kF4) : m.e);
        BnPtr p = bnFrom(m.p), q = bnFrom(m.q);
        BnPtr dp(BN_new()), dq(BN_new()), qinv(BN_new());
        if (!e || !p || !q || !dp || !dq || !qinv || BN_is_zero(p.get()) || BN_is_zero(q.get())) {
            return Status::InvalidArgument;
        }
        obj->pkey = rsaFromFactors(e.get(), p.get(), q.get(), dp.get(), dq.get(), qinv.get());
        if (!obj->pkey) return Status::InvalidArgument;
        // Optional CRT parts must agree with the computed ones (catches a
        // wrong exponent assumption in the e-absent PIV form).
        struct {
            ByteView given;
            const BIGNUM* computed;
        } checks[] = {{m.dp, dp.get()}, {m.dq, dq.get()}, {m.qinv, qinv.get()}};
        for (const auto& c : checks) {
            if (c.given.empty()) continue;
            BnPtr g = bnFrom(c.given);
            if (!g || BN_cmp(g.get(), c.computed) != 0) return Status::InvalidArgument;
        }
        if (rsaModulusBytes(obj->pkey.get()) != keySizeBytes(t)) return Status::InvalidArgument;
    } else {
        return Status::NotSupported;
    }
    if (t != KeyType::HmacKey && !obj->pkey) return Status::InvalidArgument;
    objects_[id] = std::move(obj);
    return Status::Ok;
}

Status SoftSecureElement::importSecret(ObjectId id, ByteView secret) {
    if (injectFault()) return Status::IoError;
    if (secret.empty() || secret.size() > 256) return Status::InvalidArgument;
    if (find(id) == nullptr && objects_.size() >= options_.maxObjects) return Status::NoSpace;
    std::unique_ptr<Object> obj(new Object());
    obj->type = KeyType::HmacKey;
    obj->secret.assign(secret.begin(), secret.end());
    objects_[id] = std::move(obj);
    return Status::Ok;
}

Status SoftSecureElement::publicKey(ObjectId id, PublicKey& out) {
    if (injectFault()) return Status::IoError;
    Object* o = find(id);
    if (o == nullptr) return Status::NotFound;
    if (!o->pkey) return Status::InvalidArgument;  // Secret or counter.
    return exportPublic(o->type, o->pkey.get(), out);
}

KeyType SoftSecureElement::typeOf(ObjectId id) {
    if (injectFault()) return KeyType::None;
    Object* o = find(id);
    return o == nullptr ? KeyType::None : o->type;
}

Status SoftSecureElement::ecdsaSign(ObjectId id, ByteView digest, SigFormat fmt, uint8_t* sig, size_t& sigLen) {
    if (injectFault()) return Status::IoError;
    Object* o = find(id);
    if (o == nullptr) return Status::NotFound;
    if (!isWeierstrass(o->type)) return Status::InvalidArgument;
    if (digest.empty() || digest.size() > 64) return Status::InvalidArgument;
    CtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, o->pkey.get(), nullptr));
    uint8_t der[160];
    size_t derLen = sizeof der;
    if (!ctx || EVP_PKEY_sign_init(ctx.get()) != 1 ||
        EVP_PKEY_sign(ctx.get(), der, &derLen, digest.data(), digest.size()) != 1) {
        return Status::CryptoError;
    }
    if (fmt == SigFormat::Der) {
        if (sigLen < derLen) return Status::BufferTooSmall;
        memcpy(sig, der, derLen);
        sigLen = derLen;
        return Status::Ok;
    }
    const size_t n = keySizeBytes(o->type);
    if (sigLen < 2 * n) return Status::BufferTooSmall;
    AHSM_TRY(ecdsaDerToRaw(ByteView(der, derLen), n, sig));
    sigLen = 2 * n;
    return Status::Ok;
}

Status SoftSecureElement::ed25519Sign(ObjectId id, ByteView message, uint8_t sig[64]) {
    if (injectFault()) return Status::IoError;
    Object* o = find(id);
    if (o == nullptr) return Status::NotFound;
    if (o->type != KeyType::Ed25519) return Status::InvalidArgument;
    MdCtxPtr md(EVP_MD_CTX_new());
    size_t len = 64;
    static const uint8_t kEmpty = 0;
    if (!md || EVP_DigestSignInit(md.get(), nullptr, nullptr, nullptr, o->pkey.get()) != 1 ||
        EVP_DigestSign(md.get(), sig, &len, message.empty() ? &kEmpty : message.data(), message.size()) != 1 ||
        len != 64) {
        return Status::CryptoError;
    }
    return Status::Ok;
}

Status SoftSecureElement::rsaPrivate(ObjectId id, ByteView in, uint8_t* out, size_t& outLen) {
    if (injectFault()) return Status::IoError;
    Object* o = find(id);
    if (o == nullptr) return Status::NotFound;
    if (!isRsa(o->type)) return Status::InvalidArgument;
    const size_t k = rsaModulusBytes(o->pkey.get());
    if (in.size() != k) return Status::InvalidArgument;
    if (outLen < k) return Status::BufferTooSmall;
    CtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, o->pkey.get(), nullptr));
    size_t len = outLen;
    if (!ctx || EVP_PKEY_decrypt_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_NO_PADDING) != 1) {
        return Status::CryptoError;
    }
    if (EVP_PKEY_decrypt(ctx.get(), out, &len, in.data(), in.size()) != 1) {
        return Status::InvalidArgument;  // Typically: input >= modulus.
    }
    outLen = len;
    return Status::Ok;
}

Status SoftSecureElement::ecdh(ObjectId id, ByteView peerPublic, uint8_t* secret, size_t& len) {
    if (injectFault()) return Status::IoError;
    Object* o = find(id);
    if (o == nullptr) return Status::NotFound;
    if (!isWeierstrass(o->type) && o->type != KeyType::X25519) return Status::InvalidArgument;
    PkeyPtr peer = peerKey(o->type, peerPublic);
    if (!peer) return Status::InvalidArgument;
    std::vector<uint8_t> shared;
    if (!deriveShared(o->pkey.get(), peer.get(), shared)) return Status::CryptoError;
    if (len < shared.size()) {
        OPENSSL_cleanse(shared.data(), shared.size());
        return Status::BufferTooSmall;
    }
    memcpy(secret, shared.data(), shared.size());
    len = shared.size();
    OPENSSL_cleanse(shared.data(), shared.size());
    return Status::Ok;
}

Status SoftSecureElement::hmacSha256(ObjectId id, ByteView data, uint8_t mac[32]) {
    if (injectFault()) return Status::IoError;
    Object* o = find(id);
    if (o == nullptr) return Status::NotFound;
    if (o->type != KeyType::HmacKey) return Status::InvalidArgument;
    unsigned int len = 32;
    static const uint8_t kEmpty = 0;
    if (HMAC(EVP_sha256(), o->secret.data(), static_cast<int>(o->secret.size()),
             data.empty() ? &kEmpty : data.data(), data.size(), mac, &len) == nullptr ||
        len != 32) {
        return Status::CryptoError;
    }
    return Status::Ok;
}

Status SoftSecureElement::counterIncrement(ObjectId id, uint32_t& value) {
    if (injectFault()) return Status::IoError;
    Object* o = find(id);
    if (o == nullptr) {
        if (objects_.size() >= options_.maxObjects) return Status::NoSpace;
        std::unique_ptr<Object> obj(new Object());
        obj->counter = true;
        o = obj.get();
        objects_[id] = std::move(obj);
    }
    if (!o->counter) return Status::InvalidArgument;
    if (o->value == 0xFFFFFFFFu) return Status::InvalidState;
    value = ++o->value;
    return Status::Ok;
}

Status SoftSecureElement::wipeAll() {
    if (injectFault()) return Status::IoError;
    objects_.clear();
    return Status::Ok;
}

// ---- Persistence ---------------------------------------------------------------------------
//
// File layout (big-endian):  "AHSMSE01" | rngState u64 | count u32 |
//   count x { id u32 | type u8 | counter u8 | value u32 | len u32 | data }
// data is the DER private key (i2d_PrivateKey) or the raw HMAC secret.
// The file holds private keys IN CLEAR: simulator use only.

Status SoftSecureElement::saveTo(const std::string& path) const {
    std::ofstream o(path, std::ios::binary | std::ios::trunc);
    if (!o) return Status::IoError;
    o.write(kFileMagic, sizeof kFileMagic);
    uint8_t b8[8];
    storeBe64(b8, rngState_);
    o.write(reinterpret_cast<const char*>(b8), 8);
    putU32(o, static_cast<uint32_t>(objects_.size()));
    for (const auto& kv : objects_) {
        const Object& obj = *kv.second;
        std::vector<uint8_t> data;
        if (obj.pkey) {
            int n = i2d_PrivateKey(obj.pkey.get(), nullptr);
            if (n <= 0) return Status::CryptoError;
            data.resize(static_cast<size_t>(n));
            unsigned char* p = data.data();
            if (i2d_PrivateKey(obj.pkey.get(), &p) != n) return Status::CryptoError;
        } else {
            data = obj.secret;
        }
        putU32(o, kv.first);
        o.put(static_cast<char>(obj.type));
        o.put(static_cast<char>(obj.counter ? 1 : 0));
        putU32(o, obj.value);
        putU32(o, static_cast<uint32_t>(data.size()));
        o.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        if (!data.empty()) OPENSSL_cleanse(data.data(), data.size());
    }
    return o ? Status::Ok : Status::IoError;
}

Status SoftSecureElement::loadFrom(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return Status::NotFound;
    char magic[sizeof kFileMagic];
    uint8_t b8[8];
    uint32_t count = 0;
    if (!in.read(magic, sizeof magic) || memcmp(magic, kFileMagic, sizeof magic) != 0 ||
        !in.read(reinterpret_cast<char*>(b8), 8) || !getU32(in, count)) {
        return Status::Corrupted;
    }
    uint64_t rng = 0;
    for (int i = 0; i < 8; ++i) rng = (rng << 8) | b8[i];
    std::map<ObjectId, std::unique_ptr<Object>> loaded;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t id = 0, value = 0, len = 0;
        char type = 0, counter = 0;
        if (!getU32(in, id) || !in.get(type) || !in.get(counter) || !getU32(in, value) || !getU32(in, len) ||
            len > (1u << 20)) {
            return Status::Corrupted;
        }
        std::vector<uint8_t> data(len);
        if (len != 0 && !in.read(reinterpret_cast<char*>(data.data()), len)) return Status::Corrupted;
        std::unique_ptr<Object> obj(new Object());
        obj->type = static_cast<KeyType>(static_cast<uint8_t>(type));
        obj->counter = counter != 0;
        obj->value = value;
        if (obj->counter || obj->type == KeyType::HmacKey) {
            obj->secret = data;
        } else {
            const unsigned char* p = data.data();
            obj->pkey.reset(d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(data.size())));
            if (!obj->pkey) return Status::Corrupted;
        }
        if (!data.empty()) OPENSSL_cleanse(data.data(), data.size());
        loaded[id] = std::move(obj);
    }
    objects_ = std::move(loaded);
    rngState_ = rng;
    return Status::Ok;
}

// ---- Free helpers ------------------------------------------------------------------------------

namespace {

PkeyPtr publicFrom(const PublicKey& pub) {
    if (isWeierstrass(pub.type)) return ecFromPublic(pub.type, pub.keyView());
    if (pub.type == KeyType::Ed25519 || pub.type == KeyType::X25519) return rawPublic(pub.type, pub.keyView());
    if (isRsa(pub.type)) return rsaFromPublic(pub.keyView(), pub.exponentView());
    return PkeyPtr();
}

}  // namespace

bool verifyEcdsa(const PublicKey& pub, ByteView digest, ByteView derSignature) {
    if (!isWeierstrass(pub.type)) return false;
    PkeyPtr key = publicFrom(pub);
    if (!key) return false;
    CtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr));
    return ctx && EVP_PKEY_verify_init(ctx.get()) == 1 &&
           EVP_PKEY_verify(ctx.get(), derSignature.data(), derSignature.size(), digest.data(), digest.size()) == 1;
}

bool verifyEd25519(const PublicKey& pub, ByteView message, ByteView signature) {
    if (pub.type != KeyType::Ed25519 || signature.size() != 64) return false;
    PkeyPtr key = publicFrom(pub);
    MdCtxPtr md(EVP_MD_CTX_new());
    static const uint8_t kEmpty = 0;
    return key && md && EVP_DigestVerifyInit(md.get(), nullptr, nullptr, nullptr, key.get()) == 1 &&
           EVP_DigestVerify(md.get(), signature.data(), signature.size(), message.empty() ? &kEmpty : message.data(),
                            message.size()) == 1;
}

bool rsaPublic(const PublicKey& pub, ByteView in, std::vector<uint8_t>& out) {
    if (!isRsa(pub.type)) return false;
    PkeyPtr key = publicFrom(pub);
    if (!key) return false;
    CtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr));
    size_t len = 0;
    if (!ctx || EVP_PKEY_encrypt_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_NO_PADDING) != 1 ||
        EVP_PKEY_encrypt(ctx.get(), nullptr, &len, in.data(), in.size()) != 1) {
        return false;
    }
    out.resize(len);
    if (EVP_PKEY_encrypt(ctx.get(), out.data(), &len, in.data(), in.size()) != 1) return false;
    out.resize(len);
    return true;
}

bool makeEcKeyPair(KeyType t, std::vector<uint8_t>& priv, std::vector<uint8_t>& pubUncompressed) {
    if (t == KeyType::X25519 || t == KeyType::Ed25519) {
        int id = t == KeyType::X25519 ? EVP_PKEY_X25519 : EVP_PKEY_ED25519;
        CtxPtr ctx(EVP_PKEY_CTX_new_id(id, nullptr));
        EVP_PKEY* raw = nullptr;
        if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 || EVP_PKEY_keygen(ctx.get(), &raw) != 1) return false;
        PkeyPtr key(raw);
        size_t n = 32;
        priv.resize(32);
        pubUncompressed.resize(32);
        if (EVP_PKEY_get_raw_private_key(key.get(), priv.data(), &n) != 1) return false;
        n = 32;
        return EVP_PKEY_get_raw_public_key(key.get(), pubUncompressed.data(), &n) == 1;
    }
    if (!isWeierstrass(t)) return false;
    CtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* raw = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_group_name(ctx.get(), groupName(t)) != 1 || EVP_PKEY_keygen(ctx.get(), &raw) != 1) {
        return false;
    }
    PkeyPtr key(raw);
    BIGNUM* d = nullptr;
    if (EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_PRIV_KEY, &d) != 1) return false;
    BnPtr bd(d);
    priv.resize(keySizeBytes(t));
    if (BN_bn2binpad(d, priv.data(), static_cast<int>(priv.size())) < 0) return false;
    PublicKey pub;
    if (!ok(exportPublic(t, key.get(), pub))) return false;
    pubUncompressed.assign(pub.key, pub.key + pub.keyLen);
    return true;
}

bool ecdhRaw(KeyType t, ByteView priv, ByteView peerPub, std::vector<uint8_t>& secret) {
    PkeyPtr own = t == KeyType::X25519 ? rawPrivate(t, priv) : ecFromPrivate(t, priv);
    if (!own) return false;
    PkeyPtr peer = peerKey(t, peerPub);
    if (!peer) return false;
    return deriveShared(own.get(), peer.get(), secret);
}

}  // namespace host
}  // namespace ahsm
