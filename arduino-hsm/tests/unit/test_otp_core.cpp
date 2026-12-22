// SPDX-License-Identifier: MIT
// Tests of the OTP building blocks: CRC-16, modhex, Yubico OTP tokens,
// the slot configuration record and the keyboard mapping.
#include <gtest/gtest.h>

#include "ahsm/otp/keyboard.h"
#include "ahsm/otp/otp_defs.h"
#include "ahsm/otp/slot_config.h"
#include "ahsm/otp/yubico_otp.h"
#include "fakes.h"

using namespace ahsm;
using namespace ahsm::otp;
using namespace ahsm::test;

// Vectors: yubico-c test-vectors.txt (key ecde18db..., OTP dteffuje...).
TEST(OtpCrc, YubicoResidualAndCheckValue) {
    auto plain = hex("87 92 eb fe 26 cc 13 00 30 c2 00 11 c8 9f 23 c8");
    EXPECT_EQ(crc16(view(plain)), 0xF0B8);
    EXPECT_TRUE(crcOk(view(plain)));
    plain[3] ^= 1;
    EXPECT_FALSE(crcOk(view(plain)));
    // CRC-16/X-25 without final XOR: check value of "123456789".
    std::string s = "123456789";
    EXPECT_EQ(crc16(ByteView(reinterpret_cast<const uint8_t*>(s.data()), s.size())), 0x6F91);
    EXPECT_EQ(crc16(ByteView()), 0xFFFF);
}

TEST(OtpModhex, EncodeDecodeVectors) {
    struct V {
        const char* hexIn;
        const char* modhex;
    } vectors[] = {
        {"2d344e83", "dteffuje"},
        {"69b6481c8baba2b60e8f22179b58cd56", "hknhfjbrjnlnldnhcujvddbikngjrtgh"},
        {"ecde18dbe76fbd0c33330f1c354871db", "urtubjtnuihvntcreeeecvbregfjibtn"},
        {"74657374", "ifhgieif"},  // "test"
    };
    for (const V& v : vectors) {
        auto bytes = hex(v.hexIn);
        char out[64];
        ASSERT_TRUE(modhexEncode(view(bytes), out, sizeof out));
        EXPECT_EQ(std::string(out, 2 * bytes.size()), v.modhex);
        uint8_t back[32];
        ASSERT_TRUE(modhexDecode(v.modhex, strlen(v.modhex), back, sizeof back));
        EXPECT_EQ(toHex(back, bytes.size()), v.hexIn);
    }
    uint8_t b[4];
    EXPECT_FALSE(modhexDecode("cbd", 3, b, sizeof b));   // odd length
    EXPECT_FALSE(modhexDecode("cbza", 4, b, sizeof b));  // 'z' not modhex
    EXPECT_FALSE(modhexDecode("cbcbcbcbcb", 10, b, sizeof b));  // too long
    char small[3];
    auto two = hex("0102");
    EXPECT_FALSE(modhexEncode(view(two), small, sizeof small));
}

TEST(OtpToken, KnownAnswerFromYubicoVectors) {
    OtpTokenFields f;
    auto uid = hex("87 92 eb fe 26 cc");
    memcpy(f.uid, uid.data(), 6);
    f.useCtr = 0x0013;
    f.timestamp = 0x00C230;
    f.sessionCtr = 0x11;
    f.random = 0x9FC8;
    uint8_t plain[16];
    buildToken(f, plain);
    EXPECT_EQ(toHex(plain, 16), "8792ebfe26cc130030c20011c89f23c8");

    auto key = hex("ecde18dbe76fbd0c33330f1c354871db");
    uint8_t cipher[16];
    ASSERT_EQ(encryptToken(f, key.data(), cipher), Status::Ok);
    EXPECT_EQ(toHex(cipher, 16), "69b6481c8baba2b60e8f22179b58cd56");

    auto pub = hex("2d344e83");
    char otp[64];
    ASSERT_EQ(formatOtp(view(pub), cipher, otp, sizeof otp), Status::Ok);
    EXPECT_STREQ(otp, "dteffujehknhfjbrjnlnldnhcujvddbikngjrtgh");
    char tiny[10];
    EXPECT_EQ(formatOtp(view(pub), cipher, tiny, sizeof tiny), Status::BufferTooSmall);
}

TEST(OtpSlotConfig, MatchesYkmanEncoding) {
    // HmacSha1SlotConfiguration(bytes(1..20)) as built by yubikit _build_config.
    const char* ykman =
        "00000000000000000000000000000000111213140000"
        "0102030405060708090a0b0c0d0e0f10"
        "000000000000"
        "0024402600 00064d";
    auto raw = hex(ykman);
    ASSERT_EQ(raw.size(), kConfigSize);
    SlotConfig c;
    ASSERT_EQ(SlotConfig::parse(view(raw), c), Status::Ok);
    EXPECT_EQ(c.fixedSize, 0);
    EXPECT_EQ(c.extFlags, kExtSerialApiVisible | kExtAllowUpdate);
    EXPECT_EQ(c.tktFlags, kTktChalResp);
    EXPECT_EQ(c.cfgFlags, kCfgChalHmac | kCfgHmacLt64);
    EXPECT_EQ(c.mode(), SlotMode::ChalRespHmac);
    EXPECT_FALSE(c.touchTriggered());
    EXPECT_FALSE(c.hasAccessCode());
    uint8_t again[kConfigSize];
    c.serialize(again);
    EXPECT_EQ(toHex(again, kConfigSize), toHex(raw));

    raw[51] ^= 0xFF;
    EXPECT_EQ(SlotConfig::parse(view(raw), c), Status::InvalidArgument);
    EXPECT_EQ(SlotConfig::parse(ByteView(raw.data(), 51), c), Status::InvalidArgument);
}

TEST(OtpSlotConfig, RejectsOversizedFixed) {
    SlotConfig c;
    c.fixedSize = 17;
    uint8_t raw[kConfigSize];
    c.serialize(raw);
    SlotConfig out;
    EXPECT_EQ(SlotConfig::parse(ByteView(raw, sizeof raw), out), Status::InvalidArgument);
}

TEST(OtpSlotConfig, ModeClassification) {
    SlotConfig c;
    EXPECT_EQ(c.mode(), SlotMode::YubicoOtp);
    c.cfgFlags = kCfgShortTicket;
    EXPECT_EQ(c.mode(), SlotMode::StaticPassword);
    c.cfgFlags = kCfgStaticTicket;
    EXPECT_EQ(c.mode(), SlotMode::StaticTicket);
    c.tktFlags = kTktOathHotp;
    c.cfgFlags = kCfgOathHotp8 | kCfgOathFixedModhex2;
    EXPECT_EQ(c.mode(), SlotMode::OathHotp);
    EXPECT_TRUE(c.touchTriggered());
    c.cfgFlags = kCfgChalYubico;
    EXPECT_EQ(c.mode(), SlotMode::ChalRespYubico);
    c.cfgFlags = kCfgChalHmac;
    EXPECT_EQ(c.mode(), SlotMode::ChalRespHmac);
    c.accCode[5] = 1;
    EXPECT_TRUE(c.hasAccessCode());
}

TEST(OtpKeyboard, CharacterMapping) {
    uint8_t mod, usage;
    ASSERT_TRUE(KeyboardTyper::charToKey('a', mod, usage));
    EXPECT_EQ(mod, 0);
    EXPECT_EQ(usage, 0x04);
    ASSERT_TRUE(KeyboardTyper::charToKey('Z', mod, usage));
    EXPECT_EQ(mod, kModLeftShift);
    EXPECT_EQ(usage, 0x1D);
    ASSERT_TRUE(KeyboardTyper::charToKey('0', mod, usage));
    EXPECT_EQ(usage, 0x27);
    ASSERT_TRUE(KeyboardTyper::charToKey('1', mod, usage));
    EXPECT_EQ(usage, 0x1E);
    ASSERT_TRUE(KeyboardTyper::charToKey('\n', mod, usage));
    EXPECT_EQ(usage, hid_usage::kEnter);
    ASSERT_TRUE(KeyboardTyper::charToKey('!', mod, usage));
    EXPECT_EQ(mod, kModLeftShift);
    EXPECT_EQ(usage, 0x1E);
    EXPECT_FALSE(KeyboardTyper::charToKey('\x01', mod, usage));
    EXPECT_FALSE(KeyboardTyper::charToKey('\xE9', mod, usage));

    KeyboardTyper t;
    EXPECT_TRUE(t.appendString("cb1", 3));
    t.setNumericKeypad(true);
    EXPECT_TRUE(t.appendChar('1'));
    EXPECT_TRUE(t.appendChar('0'));
    EXPECT_TRUE(t.appendScanCode(0x84));  // Shift + 'a' = 'A'
    ASSERT_EQ(t.size(), 6u);
    EXPECT_EQ(t.usages()[0], 0x06);
    EXPECT_EQ(t.usages()[1], 0x05);
    EXPECT_EQ(t.usages()[2], 0x1E);
    EXPECT_EQ(t.usages()[3], 0x59);  // keypad 1
    EXPECT_EQ(t.usages()[4], 0x62);  // keypad 0
    EXPECT_EQ(t.usages()[5], 0x04);
    EXPECT_EQ(t.modifiers()[5], kModLeftShift);
    EXPECT_FALSE(t.appendChar('\x02'));
}

TEST(OtpKeyboard, OverflowIsSticky) {
    KeyboardTyper t;
    for (size_t i = 0; i < KeyboardTyper::kCapacity; ++i) ASSERT_TRUE(t.appendChar('c'));
    EXPECT_FALSE(t.appendChar('c'));
    EXPECT_TRUE(t.overflow());
    struct Kb : public IKeyboardOut {
        bool typeKeys(const uint8_t*, const uint8_t*, size_t) override {
            ++calls;
            return true;
        }
        int calls = 0;
    } kb;
    EXPECT_FALSE(t.flush(kb));
    EXPECT_EQ(kb.calls, 0);
    t.clear();
    t.appendChar('c');
    EXPECT_TRUE(t.flush(kb));
    EXPECT_EQ(kb.calls, 1);
    EXPECT_EQ(t.size(), 0u);
}
