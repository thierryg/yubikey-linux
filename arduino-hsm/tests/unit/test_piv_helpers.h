// SPDX-License-Identifier: MIT
/**
 * @file test_piv_helpers.h
 * @brief Shared fixture and host-side helpers for the PIV applet tests.
 *
 * The fixture wires a PivApplet into an ApduDispatcher on top of TestEnv
 * and implements the host side of the protocol the way yubikit/piv.py and
 * yubico-piv-tool do (PIN padding, management key mutual authentication,
 * parsing of 7F49 public keys), so the tests exercise exactly the bytes
 * that real tools exchange.
 */
#pragma once

#include <gtest/gtest.h>
#include <openssl/evp.h>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#include "ahsm/common/tlv.h"
#include "ahsm/crypto/cipher.h"
#include "ahsm/device/identity.h"
#include "ahsm/piv/piv_applet.h"
#include "ahsm/platform/touch_gate.h"
#include "fakes.h"

namespace ahsm {
namespace test {

using Bytes = std::vector<uint8_t>;

inline const Bytes& pivAid() {
    static const Bytes aid = hex("A000000308000010000100");
    return aid;
}

inline Bytes defaultMgmKey() { return hex("010203040506070801020304050607080102030405060708"); }

/** PIN/PUK padded with 0xFF to 8 bytes (yubikit _pin_bytes). */
inline Bytes padPin(const std::string& pin) {
    Bytes b(pin.begin(), pin.end());
    b.resize(8, 0xFF);
    return b;
}

/** BER-TLV encoding (lengths up to 65535). */
inline Bytes tlv(uint32_t tag, const Bytes& value = {}) {
    Bytes out;
    if (tag > 0xFFFF) out.push_back(static_cast<uint8_t>(tag >> 16));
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

inline Bytes cat(Bytes a, const Bytes& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

/** Value of the first element with @p tag in @p data (empty if absent). */
inline Bytes findTlv(const Bytes& data, uint32_t tag, bool* found = nullptr) {
    Tlv t;
    bool f = TlvReader::find(view(data), tag, t);
    if (found) *found = f;
    return f ? Bytes(t.value.begin(), t.value.end()) : Bytes();
}

/** Encode an object id like yubikit int2bytes. */
inline Bytes objectId(uint32_t id) {
    Bytes b;
    if (id > 0xFFFF) b.push_back(static_cast<uint8_t>(id >> 16));
    if (id > 0xFF) b.push_back(static_cast<uint8_t>(id >> 8));
    b.push_back(static_cast<uint8_t>(id));
    return b;
}

inline CipherAlg cipherFor(uint8_t alg) {
    switch (alg) {
        case 0x08: return CipherAlg::Aes128;
        case 0x0A: return CipherAlg::Aes192;
        case 0x0C: return CipherAlg::Aes256;
        default: return CipherAlg::TripleDes;
    }
}

inline Bytes ecbEncrypt(uint8_t alg, const Bytes& key, const Bytes& in, bool encrypt = true) {
    Bytes out(in.size());
    EXPECT_EQ(Status::Ok, ecb(cipherFor(alg), view(key), encrypt, in.data(), out.data(), in.size()));
    return out;
}

/** Fixture: one PIV applet behind a dispatcher, selected. */
class PivTest : public ::testing::Test {
protected:
    void SetUp() override {
        identity.serial = 12345678;
        touch.reset(new TouchGate(env.presence, env.clock, &env.indicator));
        applet.reset(new PivApplet(env.se, env.sealed, *touch, identity));
        ASSERT_EQ(Status::Ok, applet->begin());
        ASSERT_TRUE(d.add(applet.get()));
        ASSERT_EQ(0x9000, select().sw);
    }

    /** Recreate the applet on the same storage/SE (power cycle). */
    void reboot() {
        d.reset();
        d = ApduDispatcher();
        applet.reset(new PivApplet(env.se, env.sealed, *touch, identity));
        ASSERT_EQ(Status::Ok, applet->begin());
        ASSERT_TRUE(d.add(applet.get()));
        ASSERT_EQ(0x9000, select().sw);
    }

    RApdu select() { return transmit(d, apdu(0x00, 0xA4, 0x04, 0x00, pivAid())); }

    RApdu send(uint8_t ins, uint8_t p1, uint8_t p2, const Bytes& data = {}, int le = -1, uint8_t cla = 0x00) {
        return transmit(d, apdu(cla, ins, p1, p2, data, le));
    }

    /** Send with command chaining in chunks of 255 bytes (like PC/SC hosts). */
    RApdu sendChained(uint8_t ins, uint8_t p1, uint8_t p2, const Bytes& data) {
        size_t off = 0;
        RApdu r;
        do {
            size_t n = std::min<size_t>(255, data.size() - off);
            bool last = off + n == data.size();
            Bytes chunk(data.begin() + static_cast<long>(off), data.begin() + static_cast<long>(off + n));
            r = transmit(d, apdu(last ? 0x00 : 0x10, ins, p1, p2, chunk));
            if (!last && r.sw != 0x9000) return r;
            off += n;
        } while (off < data.size());
        return r;
    }

    uint16_t verifyPin(const std::string& pin) { return send(0x20, 0x00, 0x80, padPin(pin)).sw; }

    /** Mutual authentication (yubikit PivSession.authenticate). */
    uint16_t authenticate(uint8_t alg = kPivDefaultMgmAlg, const Bytes& key = defaultMgmKey()) {
        RApdu r = send(0x87, alg, 0x9B, tlv(0x7C, tlv(0x80)));
        if (r.sw != 0x9000) return r.sw;
        Bytes witness = findTlv(findTlv(r.data, 0x7C), 0x80);
        size_t bs = cipherBlockSize(cipherFor(alg));
        if (witness.size() != bs) return 0x0001;
        Bytes decrypted = ecbEncrypt(alg, key, witness, false);
        Bytes challenge(bs);
        for (size_t i = 0; i < bs; ++i) challenge[i] = static_cast<uint8_t>(0xA0 + i);
        r = send(0x87, alg, 0x9B, tlv(0x7C, cat(tlv(0x80, decrypted), tlv(0x81, challenge))));
        if (r.sw != 0x9000) return r.sw;
        Bytes resp = findTlv(findTlv(r.data, 0x7C), 0x82);
        if (resp != ecbEncrypt(alg, key, challenge)) return 0x0002;
        return r.sw;
    }

    /** GENERATE; returns the 7F49 content (empty on error, sw in @p sw). */
    Bytes generate(uint8_t slot, uint8_t alg, uint8_t pinPolicy = 0, uint8_t touchPolicy = 0, uint16_t* sw = nullptr) {
        Bytes t = tlv(0x80, {alg});
        if (pinPolicy) t = cat(t, tlv(0xAA, {pinPolicy}));
        if (touchPolicy) t = cat(t, tlv(0xAB, {touchPolicy}));
        RApdu r = send(0x47, 0x00, slot, tlv(0xAC, t));
        if (sw) *sw = r.sw;
        if (r.sw != 0x9000) return Bytes();
        bool found = false;
        Bytes v = findTlv(r.data, 0x7F49, &found);
        EXPECT_TRUE(found);
        return v;
    }

    /** Build an ahsm::PublicKey from 7F49 / metadata 04 contents. */
    static PublicKey toPublicKey(KeyType t, const Bytes& fields) {
        PublicKey pub;
        pub.type = t;
        if (isRsa(t)) {
            Bytes n = findTlv(fields, 0x81), e = findTlv(fields, 0x82);
            memcpy(pub.key, n.data(), n.size());
            pub.keyLen = n.size();
            memcpy(pub.exponent, e.data(), e.size());
            pub.exponentLen = e.size();
        } else {
            Bytes p = findTlv(fields, 0x86);
            memcpy(pub.key, p.data(), p.size());
            pub.keyLen = p.size();
        }
        return pub;
    }

    /** GENERAL AUTHENTICATE with a slot key; returns the 82 value. */
    Bytes useKey(uint8_t slot, uint8_t alg, const Bytes& input, bool exponentiation, uint16_t* sw = nullptr) {
        Bytes body = cat(tlv(0x82), tlv(exponentiation ? 0x85 : 0x81, input));
        RApdu r = send(0x87, alg, slot, tlv(0x7C, body), input.size() > 200 ? 65536 : -1);
        if (sw) *sw = r.sw;
        if (r.sw != 0x9000) return Bytes();
        return findTlv(findTlv(r.data, 0x7C), 0x82);
    }

    RApdu getObject(uint32_t id) { return send(0xCB, 0x3F, 0xFF, tlv(0x5C, objectId(id))); }

    uint16_t putObject(uint32_t id, const Bytes& value) {
        return sendChained(0xDB, 0x3F, 0xFF, cat(tlv(0x5C, objectId(id)), tlv(0x53, value))).sw;
    }

    RApdu metadata(uint8_t slot) { return send(0xF7, 0x00, slot); }

    TestEnv env;
    std::unique_ptr<TouchGate> touch;
    DeviceIdentity identity;
    std::unique_ptr<PivApplet> applet;
    ApduDispatcher d;
};

/** Generate an EVP_PKEY with OpenSSL (host-side key for import tests). */
struct EvpKey {
    EVP_PKEY* pkey = nullptr;
    ~EvpKey() { EVP_PKEY_free(pkey); }
};

}  // namespace test
}  // namespace ahsm
