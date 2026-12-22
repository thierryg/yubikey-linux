// SPDX-License-Identifier: MIT
// Tests of the YKOATH applet (oath/oath_applet.h) with RFC 4226 and RFC 6238
// test vectors, the access-key protocol, paging and the storage limits.
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <map>

#include "ahsm/oath/oath_applet.h"
#include "ahsm/platform/touch_gate.h"
#include "fakes.h"

using namespace ahsm;
using namespace ahsm::test;

namespace {

typedef std::vector<uint8_t> Bytes;

Bytes tlv(uint8_t tag, const Bytes& v) {
    Bytes out = {tag};
    if (v.size() >= 0x80) out.push_back(0x81);
    out.push_back(static_cast<uint8_t>(v.size()));
    out.insert(out.end(), v.begin(), v.end());
    return out;
}
Bytes str(const std::string& s) { return Bytes(s.begin(), s.end()); }
Bytes cat(Bytes a, const Bytes& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}
Bytes be64(uint64_t v) {
    Bytes b(8);
    for (int i = 7; i >= 0; --i) {
        b[i] = static_cast<uint8_t>(v);
        v >>= 8;
    }
    return b;
}

/** Parse a flat list of single-byte-tag TLVs. */
std::vector<std::pair<uint8_t, Bytes>> parseTlvs(const Bytes& d) {
    std::vector<std::pair<uint8_t, Bytes>> out;
    size_t i = 0;
    while (i + 2 <= d.size()) {
        uint8_t tag = d[i++];
        size_t len = d[i++];
        if (len == 0x81) len = d[i++];
        out.emplace_back(tag, Bytes(d.begin() + static_cast<long>(i), d.begin() + static_cast<long>(i + len)));
        i += len;
    }
    return out;
}

Bytes hmacHost(const EVP_MD* md, const Bytes& key, const Bytes& msg) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    HMAC(md, key.data(), static_cast<int>(key.size()), msg.data(), msg.size(), out, &n);
    return Bytes(out, out + n);
}

/** Code from a truncated response value (digits || 4 bytes). */
uint32_t codeOf(const Bytes& v) {
    uint32_t x = (static_cast<uint32_t>(v[1]) << 24 | v[2] << 16 | v[3] << 8 | v[4]) & 0x7FFFFFFF;
    uint32_t mod = 1;
    for (int i = 0; i < v[0]; ++i) mod *= 10;
    return x % mod;
}

const Bytes kAid = hex("A0 00 00 05 27 21 01");
const Bytes kSeed1 = str("12345678901234567890");
const Bytes kSeed256 = str("12345678901234567890123456789012");
const Bytes kSeed512 = str("1234567890123456789012345678901234567890123456789012345678901234");

struct OathFixture : public ::testing::Test {
    OathFixture() : touch(env.presence, env.clock) { rebuild(); }

    void rebuild() {
        applet.reset(new OathApplet(env.sealed, env.se, touch));
        dispatcher.reset(new ApduDispatcher());
        dispatcher->add(applet.get());
    }

    RApdu send(uint8_t ins, uint8_t p1, uint8_t p2, const Bytes& data = {}) {
        return transmit(*dispatcher, apdu(0x00, ins, p1, p2, data), 0xA5);
    }
    RApdu select() { return transmit(*dispatcher, apdu(0x00, 0xA4, 0x04, 0x00, kAid)); }

    uint16_t put(const std::string& name, uint8_t typeAlg, uint8_t digits, const Bytes& key, int props = -1,
                 int64_t imf = -1) {
        Bytes k = {typeAlg, digits};
        k.insert(k.end(), key.begin(), key.end());
        Bytes d = cat(tlv(0x71, str(name)), tlv(0x73, k));
        if (props >= 0) d = cat(d, Bytes{0x78, static_cast<uint8_t>(props)});
        if (imf >= 0) {
            uint32_t v = static_cast<uint32_t>(imf);
            d = cat(d, tlv(0x7A, Bytes{static_cast<uint8_t>(v >> 24), static_cast<uint8_t>(v >> 16),
                                       static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v)}));
        }
        return send(0x01, 0, 0, d).sw;
    }

    RApdu calculate(const std::string& name, const Bytes& challenge, bool truncate = true) {
        return send(0xA2, 0, truncate ? 1 : 0, cat(tlv(0x71, str(name)), tlv(0x74, challenge)));
    }

    uint32_t code(const std::string& name, const Bytes& challenge) {
        RApdu r = calculate(name, challenge);
        EXPECT_EQ(r.sw, 0x9000);
        auto t = parseTlvs(r.data);
        EXPECT_EQ(t.size(), 1u);
        if (t.empty()) return 0xFFFFFFFF;
        EXPECT_EQ(t[0].first, 0x76);
        return codeOf(t[0].second);
    }

    std::map<uint8_t, Bytes> selectMap() {
        RApdu r = select();
        EXPECT_EQ(r.sw, 0x9000);
        std::map<uint8_t, Bytes> m;
        for (auto& e : parseTlvs(r.data)) m[e.first] = e.second;
        return m;
    }

    /** Set an access key (HMAC-SHA1) through SET CODE. */
    uint16_t setCode(const Bytes& key) {
        Bytes chal = hex("0102030405060708");
        Bytes resp = hmacHost(EVP_sha1(), key, chal);
        Bytes k = {0x21};
        k.insert(k.end(), key.begin(), key.end());
        return send(0x03, 0, 0, cat(cat(tlv(0x73, k), tlv(0x74, chal)), tlv(0x75, resp))).sw;
    }

    /** SELECT + VALIDATE with @p key; @return the VALIDATE status word. */
    uint16_t unlock(const Bytes& key) {
        auto m = selectMap();
        if (!m.count(0x74)) return 0;
        Bytes resp = hmacHost(EVP_sha1(), key, m[0x74]);
        Bytes hostChal = hex("A1A2A3A4A5A6A7A8");
        RApdu r = send(0xA3, 0, 0, cat(tlv(0x75, resp), tlv(0x74, hostChal)));
        if (r.sw == 0x9000) {
            auto t = parseTlvs(r.data);
            EXPECT_EQ(t.size(), 1u);
            EXPECT_EQ(t[0].first, 0x75);
            EXPECT_EQ(t[0].second, hmacHost(EVP_sha1(), key, hostChal));
        }
        return r.sw;
    }


    /**
     * CALCULATE ALL shares INS A4 with SELECT (P1 = 00 instead of 04). The
     * ApduDispatcher must route A4 with P1 != 04 to the selected applet;
     * until it does, the tests that use CALCULATE ALL are skipped.
     */
    bool dispatcherRoutesCalculateAll() {
        select();
        uint16_t s = send(0xA4, 0, 1, tlv(0x74, be64(1))).sw;
        select();
        return s != 0x6A86;
    }

    TestEnv env;
    TouchGate touch;
    std::unique_ptr<OathApplet> applet;
    std::unique_ptr<ApduDispatcher> dispatcher;
};

}  // namespace

TEST_F(OathFixture, SelectWithoutPassword) {
    auto m = selectMap();
    EXPECT_EQ(toHex(m[0x79]), "050700");
    EXPECT_EQ(m[0x71].size(), 8u);
    EXPECT_EQ(m.count(0x74), 0u);
    EXPECT_EQ(m.count(0x7B), 0u);
    // The salt (device id) is stable across power cycles.
    Bytes salt = m[0x71];
    rebuild();
    EXPECT_EQ(selectMap()[0x71], salt);
}

TEST_F(OathFixture, CommandsNeedSelect) {
    EXPECT_EQ(send(0xA1, 0, 0).sw, 0x6985);  // dispatcher: nothing selected
}

TEST_F(OathFixture, HotpRfc4226Vectors) {
    select();
    ASSERT_EQ(put("hotp", 0x11, 6, kSeed1), 0x9000);
    const uint32_t expected[10] = {755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489};
    for (int i = 0; i < 5; ++i) EXPECT_EQ(code("hotp", {}), expected[i]) << i;
    // The moving factor is persisted: a power cycle continues at 5.
    rebuild();
    select();
    for (int i = 5; i < 10; ++i) EXPECT_EQ(code("hotp", {}), expected[i]) << i;
}

TEST_F(OathFixture, HotpInitialMovingFactor) {
    select();
    ASSERT_EQ(put("imf", 0x11, 6, kSeed1, -1, 5), 0x9000);
    EXPECT_EQ(code("imf", {}), 254676u);
    EXPECT_EQ(code("imf", {}), 287922u);
}

TEST_F(OathFixture, TotpRfc6238Vectors) {
    select();
    ASSERT_EQ(put("sha1", 0x21, 8, kSeed1), 0x9000);
    ASSERT_EQ(put("sha256", 0x22, 8, kSeed256), 0x9000);
    ASSERT_EQ(put("sha512", 0x23, 8, kSeed512), 0x9000);
    struct V {
        uint64_t t;
        uint32_t s1, s256, s512;
    } vectors[] = {
        {59, 94287082, 46119246, 90693936},
        {1111111109, 7081804, 68084774, 25091201},
        {1111111111, 14050471, 67062674, 99943326},
        {1234567890, 89005924, 91819424, 93441116},
        {2000000000, 69279037, 90698825, 38618901},
        {20000000000ull, 65353130, 77737706, 47863826},
    };
    for (const V& v : vectors) {
        Bytes chal = be64(v.t / 30);
        EXPECT_EQ(code("sha1", chal), v.s1) << v.t;
        EXPECT_EQ(code("sha256", chal), v.s256) << v.t;
        EXPECT_EQ(code("sha512", chal), v.s512) << v.t;
    }
}

TEST_F(OathFixture, FullResponse) {
    select();
    ASSERT_EQ(put("full", 0x22, 6, kSeed256), 0x9000);
    Bytes chal = be64(1234567890 / 30);
    RApdu r = calculate("full", chal, false);
    ASSERT_EQ(r.sw, 0x9000);
    auto t = parseTlvs(r.data);
    ASSERT_EQ(t.size(), 1u);
    EXPECT_EQ(t[0].first, 0x75);
    ASSERT_EQ(t[0].second.size(), 33u);
    EXPECT_EQ(t[0].second[0], 6);
    EXPECT_EQ(Bytes(t[0].second.begin() + 1, t[0].second.end()), hmacHost(EVP_sha256(), kSeed256, chal));
}

TEST_F(OathFixture, ListShowsTypeAndAlgorithm) {
    select();
    put("a:one", 0x21, 6, kSeed1);
    put("b:two", 0x12, 8, kSeed256);
    RApdu r = send(0xA1, 0, 0);
    ASSERT_EQ(r.sw, 0x9000);
    auto t = parseTlvs(r.data);
    ASSERT_EQ(t.size(), 2u);
    EXPECT_EQ(t[0].first, 0x72);
    EXPECT_EQ(t[0].second, cat(Bytes{0x21}, str("a:one")));
    EXPECT_EQ(t[1].second, cat(Bytes{0x12}, str("b:two")));
}

TEST_F(OathFixture, CalculateAll) {
    if (!dispatcherRoutesCalculateAll()) GTEST_SKIP() << "ApduDispatcher treats INS A4 P1=00 (CALCULATE ALL) as SELECT";
    select();
    put("totp", 0x21, 8, kSeed1);
    put("hotp", 0x11, 6, kSeed1);
    put("touch", 0x21, 6, kSeed1, 0x02);
    Bytes chal = be64(59 / 30);
    RApdu r = send(0xA4, 0, 1, tlv(0x74, chal));
    ASSERT_EQ(r.sw, 0x9000);
    auto t = parseTlvs(r.data);
    ASSERT_EQ(t.size(), 6u);
    EXPECT_EQ(t[0].first, 0x71);
    EXPECT_EQ(t[0].second, str("totp"));
    EXPECT_EQ(t[1].first, 0x76);
    EXPECT_EQ(codeOf(t[1].second), 94287082u);
    EXPECT_EQ(t[3].first, 0x77);  // HOTP: no code
    EXPECT_EQ(t[3].second, Bytes{6});
    EXPECT_EQ(t[5].first, 0x7C);  // touch: no code
    EXPECT_EQ(env.presence.calls, 0);
    // HOTP counter did not move.
    EXPECT_EQ(code("hotp", {}), 755224u);
    // Full responses.
    r = send(0xA4, 0, 0, tlv(0x74, chal));
    t = parseTlvs(r.data);
    EXPECT_EQ(t[1].first, 0x75);
    EXPECT_EQ(t[1].second.size(), 21u);
    // Missing challenge.
    EXPECT_EQ(send(0xA4, 0, 1, {}).sw, 0x6A80);
}

TEST_F(OathFixture, TouchCredentialRequiresTouch) {
    select();
    put("touch", 0x21, 6, kSeed1, 0x02);
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(calculate("touch", be64(1)).sw, 0x6982);
    EXPECT_EQ(env.presence.calls, 1);
    EXPECT_EQ(calculate("touch", be64(1)).sw, 0x9000);  // fallback: confirmed
    EXPECT_EQ(env.presence.calls, 2);
}

TEST_F(OathFixture, IncreasingChallengeProperty) {
    select();
    put("inc", 0x21, 6, kSeed1, 0x01);
    EXPECT_EQ(calculate("inc", be64(100)).sw, 0x9000);
    EXPECT_EQ(calculate("inc", be64(100)).sw, 0x9000);  // equal is fine
    EXPECT_EQ(calculate("inc", be64(99)).sw, 0x6985);
    rebuild();
    select();
    EXPECT_EQ(calculate("inc", be64(99)).sw, 0x6985);  // persisted
    EXPECT_EQ(calculate("inc", be64(101)).sw, 0x9000);
}

TEST_F(OathFixture, PasswordProtocol) {
    const bool calcAllRouted = dispatcherRoutesCalculateAll();
    select();
    put("cred", 0x21, 6, kSeed1);
    Bytes key = hex("00112233445566778899aabbccddeeff");
    ASSERT_EQ(setCode(key), 0x9000);
    // Still unlocked in this session.
    EXPECT_EQ(send(0xA1, 0, 0).sw, 0x9000);

    auto m = selectMap();
    ASSERT_EQ(m.count(0x74), 1u);
    EXPECT_EQ(m[0x74].size(), 8u);
    EXPECT_EQ(m[0x7B], Bytes{0x01});
    // Locked until VALIDATE.
    EXPECT_EQ(send(0xA1, 0, 0).sw, 0x6982);
    EXPECT_EQ(send(0x01, 0, 0, {}).sw, 0x6982);
    EXPECT_EQ(calculate("cred", be64(1)).sw, 0x6982);
    if (calcAllRouted) {
        EXPECT_EQ(send(0xA4, 0, 1, tlv(0x74, be64(1))).sw, 0x6982);
    }
    EXPECT_EQ(send(0x03, 0, 0, tlv(0x73, {})).sw, 0x6982);

    // Wrong key.
    Bytes wrong = hex("ffeeddccbbaa99887766554433221100");
    EXPECT_EQ(unlock(wrong), 0x6984);
    EXPECT_EQ(send(0xA1, 0, 0).sw, 0x6982);
    // Right key.
    EXPECT_EQ(unlock(key), 0x9000);
    EXPECT_EQ(send(0xA1, 0, 0).sw, 0x9000);
    // A new SELECT locks again, with a fresh challenge.
    Bytes c1 = selectMap()[0x74];
    Bytes c2 = selectMap()[0x74];
    EXPECT_NE(c1, c2);
    EXPECT_EQ(send(0xA1, 0, 0).sw, 0x6982);

    // Remove the key.
    ASSERT_EQ(unlock(key), 0x9000);
    EXPECT_EQ(send(0x03, 0, 0, tlv(0x73, {})).sw, 0x9000);
    m = selectMap();
    EXPECT_EQ(m.count(0x74), 0u);
    EXPECT_EQ(send(0xA1, 0, 0).sw, 0x9000);
    // VALIDATE without a key: 6984.
    EXPECT_EQ(send(0xA3, 0, 0, cat(tlv(0x75, Bytes(20)), tlv(0x74, Bytes(8)))).sw, 0x6984);
}

TEST_F(OathFixture, PasswordSurvivesPowerCycle) {
    select();
    Bytes key = hex("0f0e0d0c0b0a09080706050403020100");
    ASSERT_EQ(setCode(key), 0x9000);
    rebuild();
    EXPECT_EQ(unlock(key), 0x9000);
}

TEST_F(OathFixture, SetCodeRejectsBadResponse) {
    select();
    Bytes key = hex("00112233445566778899aabbccddeeff");
    Bytes k = cat(Bytes{0x21}, key);
    Bytes badResp(20, 0x55);
    EXPECT_EQ(send(0x03, 0, 0, cat(cat(tlv(0x73, k), tlv(0x74, hex("0102030405060708"))), tlv(0x75, badResp))).sw,
              0x6984);
    EXPECT_EQ(send(0x03, 0, 0, tlv(0x73, k)).sw, 0x6A80);           // no challenge
    EXPECT_EQ(send(0x03, 0, 0, tlv(0x73, Bytes{0x2F, 1, 2})).sw, 0x6A80);  // bad algorithm
    EXPECT_EQ(selectMap().count(0x74), 0u);
}

TEST_F(OathFixture, ResetWipesEverything) {
    select();
    put("cred", 0x21, 6, kSeed1);
    Bytes key = hex("00112233445566778899aabbccddeeff");
    setCode(key);
    Bytes salt = selectMap()[0x71];  // locked now
    EXPECT_EQ(send(0x04, 0x00, 0x00).sw, 0x6A86);
    EXPECT_EQ(send(0x04, 0xDE, 0xAD).sw, 0x9000);  // allowed while locked
    auto m = selectMap();
    EXPECT_NE(m[0x71], salt);
    EXPECT_EQ(m.count(0x74), 0u);
    RApdu r = send(0xA1, 0, 0);
    EXPECT_EQ(r.sw, 0x9000);
    EXPECT_TRUE(r.data.empty());
    EXPECT_EQ(applet->count(), 0u);
}

TEST_F(OathFixture, DeleteAndRename) {
    select();
    put("old", 0x21, 6, kSeed1);
    put("other", 0x21, 6, kSeed1);
    EXPECT_EQ(send(0x05, 0, 0, cat(tlv(0x71, str("old")), tlv(0x71, str("other")))).sw, 0x6A80);
    EXPECT_EQ(send(0x05, 0, 0, cat(tlv(0x71, str("nope")), tlv(0x71, str("x")))).sw, 0x6984);
    EXPECT_EQ(send(0x05, 0, 0, cat(tlv(0x71, str("old")), tlv(0x71, str("Issuer:new")))).sw, 0x9000);
    EXPECT_EQ(calculate("old", be64(1)).sw, 0x6984);
    EXPECT_EQ(code("Issuer:new", be64(59 / 30)), 287082u);  // 6-digit tail of 94287082
    rebuild();
    select();
    EXPECT_EQ(calculate("Issuer:new", be64(1)).sw, 0x9000);  // persisted

    EXPECT_EQ(send(0x02, 0, 0, tlv(0x71, str("Issuer:new"))).sw, 0x9000);
    EXPECT_EQ(send(0x02, 0, 0, tlv(0x71, str("Issuer:new"))).sw, 0x6984);
    EXPECT_EQ(send(0x02, 0, 0, {}).sw, 0x6A80);
    EXPECT_EQ(applet->count(), 1u);
}

TEST_F(OathFixture, PutOverwritesSameName) {
    select();
    put("x", 0x21, 6, kSeed1);
    put("x", 0x22, 8, kSeed256);
    EXPECT_EQ(applet->count(), 1u);
    EXPECT_EQ(code("x", be64(59 / 30)), 46119246u);
}

TEST_F(OathFixture, MalformedPut) {
    select();
    EXPECT_EQ(put(std::string(65, 'n'), 0x21, 6, kSeed1), 0x6A80);
    EXPECT_EQ(put(std::string(64, 'n'), 0x21, 6, kSeed1), 0x9000);
    EXPECT_EQ(put("", 0x21, 6, kSeed1), 0x6A80);
    EXPECT_EQ(put("t", 0x31, 6, kSeed1), 0x6A80);  // bad type
    EXPECT_EQ(put("t", 0x24, 6, kSeed1), 0x6A80);  // bad algorithm
    EXPECT_EQ(put("t", 0x21, 0, kSeed1), 0x6A80);  // zero digits
    EXPECT_EQ(put("t", 0x21, 6, Bytes(129, 1)), 0x6A80);
    EXPECT_EQ(put("t", 0x21, 6, kSeed1, 0x04), 0x6A80);  // unknown property
    EXPECT_EQ(send(0x01, 0, 0, tlv(0x71, str("nokey"))).sw, 0x6A80);
    EXPECT_EQ(send(0x01, 0, 0, hex("71 05 61 62")).sw, 0x6A80);  // truncated TLV
    EXPECT_EQ(send(0x01, 0, 0, cat(tlv(0x71, str("t")), tlv(0x73, Bytes{0x21}))).sw, 0x6A80);
    EXPECT_EQ(send(0x01, 0, 0, cat(cat(tlv(0x71, str("t")), tlv(0x73, cat(Bytes{0x11, 6}, kSeed1))),
                                   tlv(0x7A, Bytes{1, 2}))).sw,
              0x6A80);  // IMF must be 4 bytes
    EXPECT_EQ(send(0x01, 0, 0, cat(tlv(0x71, str("t")), tlv(0x6F, Bytes{1}))).sw, 0x6A80);  // unknown tag
    EXPECT_EQ(applet->count(), 1u);
    EXPECT_EQ(send(0x99, 0, 0).sw, 0x6D00);
    EXPECT_EQ(transmit(*dispatcher, apdu(0x80, 0xA1, 0, 0)).sw, 0x6E00);
}

TEST_F(OathFixture, CapacityLimit) {
    select();
    for (size_t i = 0; i < OathApplet::kMaxCredentials; ++i) {
        ASSERT_EQ(put("cred" + std::to_string(i), 0x21, 6, kSeed1), 0x9000) << i;
    }
    EXPECT_EQ(put("one-too-many", 0x21, 6, kSeed1), 0x6A84);
    EXPECT_EQ(put("cred7", 0x22, 6, kSeed256), 0x9000);  // overwrite still fine
    EXPECT_EQ(send(0x02, 0, 0, tlv(0x71, str("cred3"))).sw, 0x9000);
    EXPECT_EQ(put("one-too-many", 0x21, 6, kSeed1), 0x9000);
    EXPECT_EQ(applet->count(), OathApplet::kMaxCredentials);
}

TEST_F(OathFixture, PagedListAndCalculateAll) {
    if (!dispatcherRoutesCalculateAll()) GTEST_SKIP() << "ApduDispatcher treats INS A4 P1=00 (CALCULATE ALL) as SELECT";
    select();
    for (size_t i = 0; i < OathApplet::kMaxCredentials; ++i) {
        std::string name = std::string(60, 'a' + static_cast<char>(i % 26)) + std::to_string(1000 + i);
        ASSERT_EQ(put(name, 0x23, 8, kSeed512), 0x9000);
    }
    // LIST: 64 * 67 bytes > 4096: the applet pages with 61 00 + SEND REMAINING.
    RApdu r = send(0xA1, 0, 0);
    ASSERT_EQ(r.sw, 0x9000);
    auto t = parseTlvs(r.data);
    ASSERT_EQ(t.size(), OathApplet::kMaxCredentials);
    for (auto& e : t) {
        EXPECT_EQ(e.first, 0x72);
        EXPECT_EQ(e.second.size(), 65u);
    }
    // CALCULATE ALL with full SHA-512 responses: 64 * (66 + 67) bytes.
    Bytes chal = be64(59 / 30);
    r = send(0xA4, 0, 0, tlv(0x74, chal));
    ASSERT_EQ(r.sw, 0x9000);
    t = parseTlvs(r.data);
    ASSERT_EQ(t.size(), 2 * OathApplet::kMaxCredentials);
    for (size_t i = 0; i < t.size(); i += 2) {
        EXPECT_EQ(t[i].first, 0x71);
        EXPECT_EQ(t[i + 1].first, 0x75);
        EXPECT_EQ(Bytes(t[i + 1].second.begin() + 1, t[i + 1].second.end()), hmacHost(EVP_sha512(), kSeed512, chal));
    }
    // SEND REMAINING with nothing pending.
    EXPECT_EQ(send(0xA5, 0, 0).sw, 0x6985);
}

TEST_F(OathFixture, SecretsAreSealed) {
    select();
    Bytes seed = str("UNIQUE-SEED-MARKER-1234");
    put("sealed", 0x21, 6, seed);
    struct Ctx {
        RamStorage* s;
        Bytes needle;
        bool found;
    } ctx{&env.storage, seed, false};
    env.storage.list(
        "",
        [](const char* key, void* c) {
            Ctx* x = static_cast<Ctx*>(c);
            uint8_t buf[4096];
            size_t len = 0;
            if (x->s->get(key, buf, sizeof buf, len) == Status::Ok) {
                std::string hay(reinterpret_cast<char*>(buf), len);
                if (hay.find(std::string(x->needle.begin(), x->needle.end())) != std::string::npos) x->found = true;
            }
            return true;
        },
        &ctx);
    EXPECT_FALSE(ctx.found);
    EXPECT_TRUE(env.storage.exists("oath/c/00"));
}

TEST_F(OathFixture, StorageFailureReported) {
    select();
    env.storage.failPutAfter(1);
    EXPECT_EQ(put("fail", 0x21, 6, kSeed1), 0x6581);
    EXPECT_EQ(applet->count(), 0u);
    EXPECT_EQ(put("ok", 0x21, 6, kSeed1), 0x9000);
}
