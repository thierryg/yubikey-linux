// SPDX-License-Identifier: MIT
/**
 * @file test_fido_util.h
 * @brief Test-side helpers for the FIDO suites: an independent (std-based)
 *        CBOR model, a fixture wiring a FidoAuthenticator to the TestEnv,
 *        and the platform side of the PIN/UV auth protocols.
 *
 * The CBOR model here is deliberately independent of fido/cbor.h, so the
 * device encoder and decoder are checked against a second implementation.
 */
#pragma once

#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "ahsm/crypto/cipher.h"
#include "ahsm/crypto/hash.h"
#include "ahsm/crypto/hmac.h"
#include "ahsm/fido/cbor.h"
#include "ahsm/fido/fido.h"
#include "fakes.h"

namespace ahsm {
namespace test {

using Bytes = std::vector<uint8_t>;

// ---- Independent CBOR model ---------------------------------------------------------

struct CV {
    enum Type { UInt, NInt, ByteStr, TextStr, Arr, MapT, Bool, Null } type = Null;
    uint64_t u = 0;  ///< UInt value, or n for NInt (-1 - n).
    Bytes bytes;
    std::string text;
    std::vector<CV> arr;
    std::vector<std::pair<CV, CV>> map;
    bool b = false;

    static CV i(int64_t v) {
        CV c;
        if (v >= 0) {
            c.type = UInt;
            c.u = static_cast<uint64_t>(v);
        } else {
            c.type = NInt;
            c.u = static_cast<uint64_t>(-(v + 1));
        }
        return c;
    }
    static CV by(const Bytes& v) {
        CV c;
        c.type = ByteStr;
        c.bytes = v;
        return c;
    }
    static CV t(const std::string& s) {
        CV c;
        c.type = TextStr;
        c.text = s;
        return c;
    }
    static CV boolean(bool v) {
        CV c;
        c.type = Bool;
        c.b = v;
        return c;
    }
    static CV array(std::vector<CV> items) {
        CV c;
        c.type = Arr;
        c.arr = std::move(items);
        return c;
    }
    static CV object(std::vector<std::pair<CV, CV>> items) {
        CV c;
        c.type = MapT;
        c.map = std::move(items);
        return c;
    }

    bool isInt() const { return type == UInt || type == NInt; }
    int64_t asInt() const { return type == UInt ? static_cast<int64_t>(u) : -1 - static_cast<int64_t>(u); }

    const CV* get(int64_t key) const {
        for (const auto& kv : map)
            if (kv.first.isInt() && kv.first.asInt() == key) return &kv.second;
        return nullptr;
    }
    const CV* get(const std::string& key) const {
        for (const auto& kv : map)
            if (kv.first.type == TextStr && kv.first.text == key) return &kv.second;
        return nullptr;
    }
    bool has(int64_t key) const { return get(key) != nullptr; }
    bool has(const std::string& key) const { return get(key) != nullptr; }
};

inline void cborHead(Bytes& out, uint8_t major, uint64_t v) {
    uint8_t mt = static_cast<uint8_t>(major << 5);
    if (v < 24) {
        out.push_back(static_cast<uint8_t>(mt | v));
    } else if (v <= 0xFF) {
        out.push_back(mt | 24);
        out.push_back(static_cast<uint8_t>(v));
    } else if (v <= 0xFFFF) {
        out.push_back(mt | 25);
        for (int s = 8; s >= 0; s -= 8) out.push_back(static_cast<uint8_t>(v >> s));
    } else if (v <= 0xFFFFFFFFull) {
        out.push_back(mt | 26);
        for (int s = 24; s >= 0; s -= 8) out.push_back(static_cast<uint8_t>(v >> s));
    } else {
        out.push_back(mt | 27);
        for (int s = 56; s >= 0; s -= 8) out.push_back(static_cast<uint8_t>(v >> s));
    }
}

/** Encode with map keys sorted canonically (length first, then bytes). */
inline Bytes encode(const CV& v) {
    Bytes out;
    switch (v.type) {
        case CV::UInt:
            cborHead(out, 0, v.u);
            break;
        case CV::NInt:
            cborHead(out, 1, v.u);
            break;
        case CV::ByteStr:
            cborHead(out, 2, v.bytes.size());
            out.insert(out.end(), v.bytes.begin(), v.bytes.end());
            break;
        case CV::TextStr:
            cborHead(out, 3, v.text.size());
            out.insert(out.end(), v.text.begin(), v.text.end());
            break;
        case CV::Arr:
            cborHead(out, 4, v.arr.size());
            for (const auto& e : v.arr) {
                Bytes b = encode(e);
                out.insert(out.end(), b.begin(), b.end());
            }
            break;
        case CV::MapT: {
            std::vector<std::pair<Bytes, Bytes>> kvs;
            for (const auto& kv : v.map) kvs.emplace_back(encode(kv.first), encode(kv.second));
            std::sort(kvs.begin(), kvs.end(), [](const std::pair<Bytes, Bytes>& a, const std::pair<Bytes, Bytes>& b) {
                if (a.first.size() != b.first.size()) return a.first.size() < b.first.size();
                return a.first < b.first;
            });
            cborHead(out, 5, kvs.size());
            for (const auto& kv : kvs) {
                out.insert(out.end(), kv.first.begin(), kv.first.end());
                out.insert(out.end(), kv.second.begin(), kv.second.end());
            }
            break;
        }
        case CV::Bool:
            out.push_back(v.b ? 0xF5 : 0xF4);
            break;
        case CV::Null:
            out.push_back(0xF6);
            break;
    }
    return out;
}

/** Strict decoder (definite lengths only). @return false on malformed input. */
inline bool decodeAt(const Bytes& in, size_t& pos, CV& out, int depth = 0) {
    if (depth > 16 || pos >= in.size()) return false;
    uint8_t ib = in[pos++];
    uint8_t major = ib >> 5, ai = ib & 31;
    uint64_t arg = 0;
    if (major == 7) {
        if (ai == 20 || ai == 21) {
            out = CV::boolean(ai == 21);
            return true;
        }
        if (ai == 22) {
            out = CV();
            return true;
        }
        return false;
    }
    if (ai < 24) {
        arg = ai;
    } else if (ai <= 27) {
        size_t n = size_t(1) << (ai - 24);
        if (pos + n > in.size()) return false;
        for (size_t k = 0; k < n; ++k) arg = (arg << 8) | in[pos++];
    } else {
        return false;
    }
    switch (major) {
        case 0:
            out = CV();
            out.type = CV::UInt;
            out.u = arg;
            return true;
        case 1:
            out = CV();
            out.type = CV::NInt;
            out.u = arg;
            return true;
        case 2:
        case 3:
            if (arg > in.size() - pos) return false;
            if (major == 2) {
                out = CV::by(Bytes(in.begin() + static_cast<long>(pos), in.begin() + static_cast<long>(pos + arg)));
            } else {
                out = CV::t(std::string(in.begin() + static_cast<long>(pos), in.begin() + static_cast<long>(pos + arg)));
            }
            pos += arg;
            return true;
        case 4: {
            out = CV::array({});
            for (uint64_t k = 0; k < arg; ++k) {
                CV e;
                if (!decodeAt(in, pos, e, depth + 1)) return false;
                out.arr.push_back(e);
            }
            return true;
        }
        case 5: {
            out = CV::object({});
            for (uint64_t k = 0; k < arg; ++k) {
                CV key, val;
                if (!decodeAt(in, pos, key, depth + 1) || !decodeAt(in, pos, val, depth + 1)) return false;
                out.map.emplace_back(key, val);
            }
            return true;
        }
        default:
            return false;
    }
}

inline bool decode(const Bytes& in, CV& out) {
    size_t pos = 0;
    return decodeAt(in, pos, out) && pos == in.size();
}

inline Bytes sha256(const Bytes& data) {
    Bytes out(32);
    Sha256::hash(view(data), out.data());
    return out;
}
inline Bytes sha256(const std::string& s) { return sha256(Bytes(s.begin(), s.end())); }
inline Bytes concat(Bytes a, const Bytes& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

// ---- Parsed authenticator data -------------------------------------------------------

struct AuthData {
    Bytes rpIdHash;
    uint8_t flags = 0;
    uint32_t counter = 0;
    Bytes aaguid;
    Bytes credId;
    CV coseKey;
    CV extensions;
    bool hasExtensions = false;
};

inline bool parseAuthData(const Bytes& a, AuthData& out) {
    if (a.size() < 37) return false;
    out.rpIdHash.assign(a.begin(), a.begin() + 32);
    out.flags = a[32];
    out.counter = loadBe32(&a[33]);
    size_t pos = 37;
    if (out.flags & 0x40) {
        if (a.size() < pos + 18) return false;
        out.aaguid.assign(a.begin() + static_cast<long>(pos), a.begin() + static_cast<long>(pos + 16));
        pos += 16;
        size_t len = loadBe16(&a[pos]);
        pos += 2;
        if (a.size() < pos + len) return false;
        out.credId.assign(a.begin() + static_cast<long>(pos), a.begin() + static_cast<long>(pos + len));
        pos += len;
        if (!decodeAt(a, pos, out.coseKey)) return false;
    }
    if (out.flags & 0x80) {
        if (!decodeAt(a, pos, out.extensions)) return false;
        out.hasExtensions = true;
    }
    return pos == a.size();
}

/** PublicKey from a COSE_Key (EC2 P-256 or OKP Ed25519). */
inline PublicKey publicFromCose(const CV& k) {
    PublicKey pub;
    if (k.get(1) && k.get(1)->asInt() == 2) {
        pub.type = KeyType::EcP256;
        pub.key[0] = 4;
        memcpy(pub.key + 1, k.get(-2)->bytes.data(), 32);
        memcpy(pub.key + 33, k.get(-3)->bytes.data(), 32);
        pub.keyLen = 65;
    } else if (k.get(1) && k.get(1)->asInt() == 1) {
        pub.type = KeyType::Ed25519;
        memcpy(pub.key, k.get(-2)->bytes.data(), 32);
        pub.keyLen = 32;
    }
    return pub;
}

/** Verify a credential signature (ES256 DER or Ed25519) over @p message. */
inline bool verifySignature(const PublicKey& pub, const Bytes& message, const Bytes& sig) {
    if (pub.type == KeyType::Ed25519) return host::verifyEd25519(pub, view(message), view(sig));
    Bytes digest = sha256(message);
    return host::verifyEcdsa(pub, view(digest), view(sig));
}

// ---- Fixture ---------------------------------------------------------------------------

/** Observer that counts ticks and can cancel. */
class CountingObserver : public IWaitObserver {
public:
    bool onWaitTick() override {
        ++ticks;
        return !cancel;
    }
    int ticks = 0;
    bool cancel = false;
};

struct CtapResponse {
    uint8_t status = 0xFF;
    CV body;
    Bytes raw;
};

class FidoFixture : public ::testing::Test {
public:
    /** Public entry for helpers (PinPlatform) that are not test bodies. */
    CtapResponse ctapCall(uint8_t command, const CV& params) { return ctap(command, params); }

protected:
    FidoFixture() : touch(env.presence, env.clock, &env.indicator) {}

    void SetUp() override { boot(); }

    /** (Re)create the authenticator: simulates a power cycle (state persists). */
    void boot() {
        fido.reset();
        fido.reset(new fido::FidoAuthenticator(env.se, env.sealed, touch, env.clock, identity, &env.indicator));
        ASSERT_EQ(fido->begin(), Status::Ok);
    }

    CtapResponse ctapRaw(const Bytes& request) {
        CtapResponse r;
        std::vector<uint8_t> out(fido::kMaxMessageSize);
        size_t n = fido->handleCbor(view(request), out.data(), out.size(), observer);
        EXPECT_GE(n, 1u);
        if (n == 0) return r;
        r.status = out[0];
        r.raw.assign(out.begin() + 1, out.begin() + static_cast<long>(n));
        if (n > 1) {
            EXPECT_TRUE(decode(r.raw, r.body)) << "undecodable response";
            fido::CborItem item;
            EXPECT_EQ(fido::cborDecode(view(r.raw), item), Status::Ok);
            EXPECT_TRUE(fido::cborIsCanonical(item)) << "response not canonical";
        }
        return r;
    }

    CtapResponse ctap(uint8_t command, const CV& params) {
        Bytes req = {command};
        Bytes p = encode(params);
        req.insert(req.end(), p.begin(), p.end());
        return ctapRaw(req);
    }
    CtapResponse ctap(uint8_t command) { return ctapRaw(Bytes{command}); }

    /** U2F request → response (data || SW). */
    Bytes u2f(const Bytes& apdu) {
        Bytes out(4096);
        size_t n = fido->handleMsg(view(apdu), out.data(), out.size(), observer);
        out.resize(n);
        return out;
    }

    // ---- Request builders -------------------------------------------------

    static CV rp(const std::string& id) { return CV::object({{CV::t("id"), CV::t(id)}, {CV::t("name"), CV::t(id)}}); }
    static CV user(const Bytes& id, const std::string& name = "alice", const std::string& display = "Alice") {
        std::vector<std::pair<CV, CV>> m = {{CV::t("id"), CV::by(id)}};
        if (!name.empty()) m.push_back({CV::t("name"), CV::t(name)});
        if (!display.empty()) m.push_back({CV::t("displayName"), CV::t(display)});
        return CV::object(m);
    }
    static CV algs(std::vector<int64_t> list) {
        std::vector<CV> a;
        for (int64_t alg : list) {
            a.push_back(CV::object({{CV::t("alg"), CV::i(alg)}, {CV::t("type"), CV::t("public-key")}}));
        }
        return CV::array(a);
    }
    static CV descriptor(const Bytes& id) {
        return CV::object({{CV::t("id"), CV::by(id)}, {CV::t("type"), CV::t("public-key")}});
    }

    struct McOptions {
        std::string rpId = "example.com";
        Bytes userId = Bytes{1, 2, 3, 4};
        std::string userName = "alice";
        std::string displayName = "Alice";
        std::vector<int64_t> algs = {-7};
        bool rk = false;
        bool hasUp = false;
        bool up = true;
        std::vector<Bytes> exclude;
        std::vector<std::pair<CV, CV>> extensions;
        Bytes pinUvAuthParam;
        bool hasPinUvAuthParam = false;
        int protocol = 2;
    };

    CV mcParams(const McOptions& o, const Bytes& cdh) {
        std::vector<std::pair<CV, CV>> m = {
            {CV::i(1), CV::by(cdh)},
            {CV::i(2), rp(o.rpId)},
            {CV::i(3), user(o.userId, o.userName, o.displayName)},
            {CV::i(4), algs(o.algs)},
        };
        if (!o.exclude.empty()) {
            std::vector<CV> ex;
            for (const auto& id : o.exclude) ex.push_back(descriptor(id));
            m.push_back({CV::i(5), CV::array(ex)});
        }
        if (!o.extensions.empty()) m.push_back({CV::i(6), CV::object(o.extensions)});
        std::vector<std::pair<CV, CV>> opts;
        if (o.rk) opts.push_back({CV::t("rk"), CV::boolean(true)});
        if (o.hasUp) opts.push_back({CV::t("up"), CV::boolean(o.up)});
        if (!opts.empty()) m.push_back({CV::i(7), CV::object(opts)});
        if (o.hasPinUvAuthParam) {
            m.push_back({CV::i(8), CV::by(o.pinUvAuthParam)});
            m.push_back({CV::i(9), CV::i(o.protocol)});
        }
        return CV::object(m);
    }

    /** Result of a successful makeCredential. */
    struct Made {
        uint8_t status = 0xFF;
        CtapResponse resp;
        AuthData auth;
        Bytes authData;
        Bytes credId;
        PublicKey pub;
        Bytes cdh;
    };

    Made makeCredential(const McOptions& o) {
        Made m;
        m.cdh = sha256("clientData-" + std::to_string(++nonce_));
        m.resp = ctap(fido::cmd::kMakeCredential, mcParams(o, m.cdh));
        m.status = m.resp.status;
        if (m.status != 0) return m;
        EXPECT_TRUE(m.resp.body.get(2) != nullptr);
        m.authData = m.resp.body.get(2)->bytes;
        EXPECT_TRUE(parseAuthData(m.authData, m.auth));
        m.credId = m.auth.credId;
        m.pub = publicFromCose(m.auth.coseKey);
        // Packed self attestation: verify with the credential key itself.
        EXPECT_EQ(m.resp.body.get(1)->text, "packed");
        const CV* att = m.resp.body.get(3);
        EXPECT_TRUE(att != nullptr && att->has("sig"));
        if (att != nullptr && att->has("sig")) {
            EXPECT_FALSE(att->has("x5c"));
            EXPECT_TRUE(verifySignature(m.pub, concat(m.authData, m.cdh), att->get("sig")->bytes))
                << "bad self-attestation signature";
        }
        return m;
    }

    struct GaOptions {
        std::string rpId = "example.com";
        std::vector<Bytes> allow;
        bool hasUp = false;
        bool up = true;
        std::vector<std::pair<CV, CV>> extensions;
        Bytes pinUvAuthParam;
        bool hasPinUvAuthParam = false;
        int protocol = 2;
        Bytes cdh;
    };

    CV gaParams(const GaOptions& o) {
        std::vector<std::pair<CV, CV>> m = {{CV::i(1), CV::t(o.rpId)}, {CV::i(2), CV::by(o.cdh)}};
        if (!o.allow.empty()) {
            std::vector<CV> al;
            for (const auto& id : o.allow) al.push_back(descriptor(id));
            m.push_back({CV::i(3), CV::array(al)});
        }
        if (!o.extensions.empty()) m.push_back({CV::i(4), CV::object(o.extensions)});
        if (o.hasUp) m.push_back({CV::i(5), CV::object({{CV::t("up"), CV::boolean(o.up)}})});
        if (o.hasPinUvAuthParam) {
            m.push_back({CV::i(6), CV::by(o.pinUvAuthParam)});
            m.push_back({CV::i(7), CV::i(o.protocol)});
        }
        return CV::object(m);
    }

    GaOptions gaFor(const std::vector<Bytes>& allow, const std::string& rpId = "example.com") {
        GaOptions o;
        o.rpId = rpId;
        o.allow = allow;
        o.cdh = sha256("assert-" + std::to_string(++nonce_));
        return o;
    }

    /** Check an assertion response against @p pub. */
    void checkAssertion(const CtapResponse& r, const PublicKey& pub, const Bytes& cdh, AuthData* out = nullptr) {
        ASSERT_EQ(r.status, 0);
        ASSERT_TRUE(r.body.get(2) && r.body.get(3) && r.body.get(1));
        const Bytes& authData = r.body.get(2)->bytes;
        AuthData a;
        ASSERT_TRUE(parseAuthData(authData, a));
        EXPECT_EQ(a.rpIdHash.size(), 32u);
        EXPECT_TRUE(verifySignature(pub, concat(authData, cdh), r.body.get(3)->bytes)) << "bad assertion signature";
        if (out) *out = a;
    }

    TestEnv env;
    TouchGate touch;
    DeviceIdentity identity;
    std::unique_ptr<fido::FidoAuthenticator> fido;
    CountingObserver observer;
    int nonce_ = 0;
};

// ---- Platform side of the PIN/UV auth protocols ----------------------------------------

/** Implements CTAP 2.1 §6.5.6 / §6.5.7 for the platform, independently of fido/client_pin.cpp. */
class PinPlatform {
public:
    PinPlatform(FidoFixture* f, uint8_t protocol) : f_(f), protocol_(protocol) {}

    uint8_t protocol() const { return protocol_; }

    /** getKeyAgreement + ECDH: sets shared secret and platform COSE key. */
    bool agree() {
        CtapResponse r = call(CV::object({{CV::i(1), CV::i(protocol_)}, {CV::i(2), CV::i(2)}}));
        if (r.status != 0 || !r.body.get(1)) return false;
        const CV& k = *r.body.get(1);
        if (k.get(3) == nullptr || k.get(3)->asInt() != -25) return false;
        Bytes peer = {4};
        peer = concat(peer, k.get(-2)->bytes);
        peer = concat(peer, k.get(-3)->bytes);
        Bytes priv, pub;
        if (!host::makeEcKeyPair(KeyType::EcP256, priv, pub)) return false;
        Bytes z;
        if (!host::ecdhRaw(KeyType::EcP256, view(priv), view(peer), z) || z.size() != 32) return false;
        platformKey_ = CV::object({{CV::i(1), CV::i(2)},
                                   {CV::i(3), CV::i(-25)},
                                   {CV::i(-1), CV::i(1)},
                                   {CV::i(-2), CV::by(Bytes(pub.begin() + 1, pub.begin() + 33))},
                                   {CV::i(-3), CV::by(Bytes(pub.begin() + 33, pub.end()))}});
        if (protocol_ == 1) {
            shared_ = sha256(z);
        } else {
            shared_.assign(64, 0);
            uint8_t salt[32] = {0};
            hkdfSha256(ByteView(salt, 32), view(z), ByteView::fromString("CTAP2 HMAC key"), shared_.data(), 32);
            hkdfSha256(ByteView(salt, 32), view(z), ByteView::fromString("CTAP2 AES key"), shared_.data() + 32, 32);
        }
        return true;
    }

    Bytes encrypt(const Bytes& pt) const { return encryptWith(shared_, pt); }
    Bytes decrypt(const Bytes& ct) const { return decryptWith(shared_, ct); }

    Bytes encryptWith(const Bytes& key, const Bytes& pt) const {
        Bytes out;
        if (protocol_ == 1) {
            uint8_t iv[16] = {0};
            out.resize(pt.size());
            cbc(CipherAlg::Aes256, ByteView(key.data(), 32), true, iv, pt.data(), out.data(), pt.size());
        } else {
            Bytes iv(16);
            for (size_t i = 0; i < 16; ++i) iv[i] = static_cast<uint8_t>(0xA0 + i + ivCounter_);
            ++ivCounter_;
            out = iv;
            out.resize(16 + pt.size());
            cbc(CipherAlg::Aes256, ByteView(key.data() + 32, 32), true, iv.data(), pt.data(), out.data() + 16,
                pt.size());
        }
        return out;
    }
    Bytes decryptWith(const Bytes& key, const Bytes& ct) const {
        Bytes out;
        if (protocol_ == 1) {
            uint8_t iv[16] = {0};
            out.resize(ct.size());
            cbc(CipherAlg::Aes256, ByteView(key.data(), 32), false, iv, ct.data(), out.data(), ct.size());
        } else {
            if (ct.size() < 16) return out;
            out.resize(ct.size() - 16);
            cbc(CipherAlg::Aes256, ByteView(key.data() + 32, 32), false, ct.data(), ct.data() + 16, out.data(),
                out.size());
        }
        return out;
    }

    /** authenticate(key, message): HMAC-SHA256, truncated to 16 bytes for protocol 1. */
    Bytes authenticate(const Bytes& key, const Bytes& message) const {
        Bytes mac(32);
        hmacSha256(ByteView(key.data(), 32), view(message), mac.data());
        if (protocol_ == 1) mac.resize(16);
        return mac;
    }

    static Bytes padPin(const std::string& pin) {
        Bytes p(64, 0);
        std::copy(pin.begin(), pin.end(), p.begin());
        return p;
    }
    static Bytes pinHash(const std::string& pin) {
        Bytes h = sha256(pin);
        h.resize(16);
        return h;
    }

    uint8_t setPin(const std::string& pin) {
        if (!agree()) return 0xFE;
        Bytes enc = encrypt(padPin(pin));
        return call(CV::object({{CV::i(1), CV::i(protocol_)},
                                {CV::i(2), CV::i(3)},
                                {CV::i(3), platformKey_},
                                {CV::i(4), CV::by(authenticate(shared_, enc))},
                                {CV::i(5), CV::by(enc)}}))
            .status;
    }

    uint8_t changePin(const std::string& oldPin, const std::string& newPin) {
        if (!agree()) return 0xFE;
        Bytes newEnc = encrypt(padPin(newPin));
        Bytes hashEnc = encrypt(pinHash(oldPin));
        return call(CV::object({{CV::i(1), CV::i(protocol_)},
                                {CV::i(2), CV::i(4)},
                                {CV::i(3), platformKey_},
                                {CV::i(4), CV::by(authenticate(shared_, concat(newEnc, hashEnc)))},
                                {CV::i(5), CV::by(newEnc)},
                                {CV::i(6), CV::by(hashEnc)}}))
            .status;
    }

    /**
     * getPinUvAuthTokenUsingPinWithPermissions (or getPinToken when
     * permissions == 0). On success token() holds the decrypted token.
     */
    uint8_t getToken(const std::string& pin, uint8_t permissions, const std::string& rpId = "") {
        if (!agree()) return 0xFE;
        std::vector<std::pair<CV, CV>> m = {{CV::i(1), CV::i(protocol_)},
                                            {CV::i(2), CV::i(permissions ? 9 : 5)},
                                            {CV::i(3), platformKey_},
                                            {CV::i(6), CV::by(encrypt(pinHash(pin)))}};
        if (permissions) m.push_back({CV::i(9), CV::i(permissions)});
        if (!rpId.empty()) m.push_back({CV::i(10), CV::t(rpId)});
        CtapResponse r = call(CV::object(m));
        if (r.status == 0) {
            EXPECT_TRUE(r.body.get(2) != nullptr);
            token_ = decrypt(r.body.get(2)->bytes);
            EXPECT_EQ(token_.size(), 32u);
        }
        return r.status;
    }

    uint8_t retries(bool* powerCycle = nullptr) {
        CtapResponse r = call(CV::object({{CV::i(1), CV::i(protocol_)}, {CV::i(2), CV::i(1)}}));
        EXPECT_EQ(r.status, 0);
        if (powerCycle && r.body.get(4)) *powerCycle = r.body.get(4)->b;
        return r.body.get(3) ? static_cast<uint8_t>(r.body.get(3)->asInt()) : 0xFF;
    }

    /** pinUvAuthParam over @p message with the current token. */
    Bytes tokenAuth(const Bytes& message) const { return authenticate(token_, message); }

    const Bytes& token() const { return token_; }
    const Bytes& shared() const { return shared_; }
    const CV& platformKey() const { return platformKey_; }

    CtapResponse call(const CV& params) { return f_->ctapCall(fido::cmd::kClientPin, params); }

private:
    FidoFixture* f_;
    uint8_t protocol_;
    Bytes shared_;
    Bytes token_;
    CV platformKey_;
    mutable int ivCounter_ = 0;
};

}  // namespace test
}  // namespace ahsm
