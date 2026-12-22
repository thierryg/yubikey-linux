// SPDX-License-Identifier: MIT
/**
 * @file test_openpgp_fixture.h
 * @brief Shared fixture and helpers for the OpenPGP applet tests.
 *
 * The applet is always driven through an ApduDispatcher, exactly like a
 * PC/SC host (GnuPG scdaemon) would drive it over CCID.
 */
#pragma once

#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <vector>

#include "ahsm/common/tlv.h"
#include "ahsm/crypto/asn1.h"
#include "ahsm/crypto/hash.h"
#include "ahsm/openpgp/openpgp_applet.h"
#include "ahsm/platform/touch_gate.h"
#include "fakes.h"

namespace ahsm {
namespace test {

using Bytes = std::vector<uint8_t>;

inline Bytes bytesOf(const std::string& s) { return Bytes(s.begin(), s.end()); }

inline std::string str(const Bytes& b) { return std::string(b.begin(), b.end()); }

inline Bytes cat(Bytes a, const Bytes& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

/** Encode one BER-TLV element (tags up to 2 bytes, lengths up to 65535). */
inline Bytes tlv(uint32_t tag, const Bytes& value) {
    Bytes out;
    if (tag > 0xFF) out.push_back(static_cast<uint8_t>(tag >> 8));
    out.push_back(static_cast<uint8_t>(tag));
    size_t n = value.size();
    if (n < 0x80) {
        out.push_back(static_cast<uint8_t>(n));
    } else if (n <= 0xFF) {
        out.push_back(0x81);
        out.push_back(static_cast<uint8_t>(n));
    } else {
        out.push_back(0x82);
        out.push_back(static_cast<uint8_t>(n >> 8));
        out.push_back(static_cast<uint8_t>(n));
    }
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

/** Find a TLV (searching nested constructed DOs depth-first). */
inline bool findTlv(ByteView v, uint32_t tag, Bytes& out) {
    TlvReader r(v);
    Tlv t;
    while (r.next(t)) {
        if (t.tag == tag) {
            out.assign(t.value.begin(), t.value.end());
            return true;
        }
        if (t.constructed && findTlv(t.value, tag, out)) return true;
    }
    return false;
}

/** Algorithm attribute values used in tests. */
namespace attr {
inline Bytes rsa(int bits) {
    return {0x01, static_cast<uint8_t>(bits >> 8), static_cast<uint8_t>(bits), 0x00, 0x20, 0x00};
}
inline Bytes oid(KeyType t) {
    ByteView o = openpgp::curveOid(t);
    return Bytes(o.begin(), o.end());
}
inline Bytes ecdsa(KeyType t) { return cat({0x13}, oid(t)); }
inline Bytes ecdh(KeyType t) { return cat({0x12}, oid(t)); }
inline Bytes eddsa() { return cat({0x16}, oid(KeyType::Ed25519)); }
/** Attributes for type @p t in slot @p slot (0 SIG, 1 DEC, 2 AUT). */
inline Bytes forSlot(KeyType t, int slot) {
    if (isRsa(t)) return rsa(static_cast<int>(keySizeBytes(t) * 8));
    if (t == KeyType::Ed25519) return eddsa();
    if (t == KeyType::X25519) return ecdh(t);
    return slot == 1 ? ecdh(t) : ecdsa(t);
}
}  // namespace attr

/** Control reference templates of the three keys. */
inline Bytes crt(int slot) {
    static const uint8_t tags[] = {0xB6, 0xB8, 0xA4};
    return {tags[slot], 0x00};
}

class OpenPgpTest : public ::testing::Test {
protected:
    OpenPgpTest() : touch(env.presence, env.clock, &env.indicator) { identity.serial = 0x12345678; }

    void SetUp() override { boot(); }

    /** (Re)create the applet over the same storage and SE (power cycle). */
    void boot(uint16_t expectedSelectSw = 0x9000) {
        dispatcher.reset(new ApduDispatcher());
        applet.reset(new openpgp::OpenPgpApplet(env.se, env.sealed, touch, identity));
        ASSERT_EQ(Status::Ok, applet->begin());
        dispatcher->add(applet.get());
        ASSERT_EQ(expectedSelectSw, select().sw);
    }

    RApdu send(const Bytes& raw) { return transmit(*dispatcher, raw); }
    RApdu cmd(uint8_t ins, uint8_t p1, uint8_t p2, const Bytes& data = {}, int le = -1) {
        return send(apdu(0x00, ins, p1, p2, data, le));
    }
    RApdu select() { return cmd(0xA4, 0x04, 0x00, hex("D2 76 00 01 24 01")); }
    RApdu getData(uint16_t tag) {
        return cmd(0xCA, static_cast<uint8_t>(tag >> 8), static_cast<uint8_t>(tag), {}, 0);
    }
    RApdu putData(uint16_t tag, const Bytes& v) {
        return cmd(0xDA, static_cast<uint8_t>(tag >> 8), static_cast<uint8_t>(tag), v);
    }
    uint16_t verify(uint8_t ref, const std::string& pin) { return cmd(0x20, 0x00, ref, bytesOf(pin)).sw; }
    void admin() { ASSERT_EQ(0x9000, verify(0x83, "12345678")); }
    void user() {
        ASSERT_EQ(0x9000, verify(0x81, "123456"));
        ASSERT_EQ(0x9000, verify(0x82, "123456"));
    }
    void setAttributes(int slot, const Bytes& a) { ASSERT_EQ(0x9000, putData(static_cast<uint16_t>(0xC1 + slot), a).sw); }

    /** Generate a key in @p slot (admin must be verified) and parse it. */
    PublicKey generate(int slot, KeyType t) {
        RApdu r = cmd(0x47, 0x80, 0x00, crt(slot), 0);
        EXPECT_EQ(0x9000, r.sw);
        return parsePublic(r.data, t);
    }
    PublicKey readPublic(int slot, KeyType t, uint16_t* sw = nullptr) {
        RApdu r = cmd(0x47, 0x81, 0x00, crt(slot), 0);
        if (sw) *sw = r.sw;
        return parsePublic(r.data, t);
    }
    static PublicKey parsePublic(const Bytes& resp, KeyType t) {
        PublicKey pub;
        pub.type = t;
        Bytes tmpl, v;
        if (!findTlv(view(resp), 0x7F49, tmpl)) return pub;
        if (isRsa(t)) {
            if (findTlv(view(tmpl), 0x81, v)) {
                memcpy(pub.key, v.data(), v.size());
                pub.keyLen = v.size();
            }
            if (findTlv(view(tmpl), 0x82, v)) {
                memcpy(pub.exponent, v.data(), v.size());
                pub.exponentLen = v.size();
            }
        } else if (findTlv(view(tmpl), 0x86, v)) {
            memcpy(pub.key, v.data(), v.size());
            pub.keyLen = v.size();
        }
        return pub;
    }

    /** SHA-256 DigestInfo of @p msg (what GnuPG sends for RSA). */
    static Bytes digestInfo(const Bytes& msg, Bytes* hashOut = nullptr) {
        uint8_t h[32];
        Sha256::hash(view(msg), h);
        ByteView prefix = digestInfoPrefix(HashAlg::Sha256);
        Bytes di(prefix.begin(), prefix.end());
        di.insert(di.end(), h, h + 32);
        if (hashOut) hashOut->assign(h, h + 32);
        return di;
    }

    /** Check that @p sig is a valid PKCS#1 v1.5 signature over @p payload. */
    static void expectRsaSignature(const PublicKey& pub, const Bytes& payload, const Bytes& sig) {
        ASSERT_EQ(pub.keyLen, sig.size());
        Bytes plain;
        ASSERT_TRUE(host::rsaPublic(pub, view(sig), plain));
        ASSERT_EQ(pub.keyLen, plain.size());
        Bytes expected(pub.keyLen);
        ASSERT_EQ(Status::Ok, pkcs1Type1Pad(view(payload), expected.data(), expected.size()));
        EXPECT_EQ(toHex(expected), toHex(plain));
    }

    static void expectEcdsa(const PublicKey& pub, const Bytes& digest, const Bytes& raw) {
        ASSERT_EQ(2 * keySizeBytes(pub.type), raw.size());
        uint8_t der[160];
        size_t derLen = sizeof der;
        ASSERT_EQ(Status::Ok, ecdsaRawToDer(view(raw), der, derLen));
        EXPECT_TRUE(host::verifyEcdsa(pub, view(digest), ByteView(der, derLen)));
    }

    TestEnv env;
    TouchGate touch;
    DeviceIdentity identity;
    std::unique_ptr<ApduDispatcher> dispatcher;
    std::unique_ptr<openpgp::OpenPgpApplet> applet;
};

}  // namespace test
}  // namespace ahsm
