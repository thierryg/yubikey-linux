// SPDX-License-Identifier: MIT
// Tests of the OTP application through its CCID applet (otp/otp_applet.h)
// and the button: slot programming, typed output, challenge-response.
#include "test_otp_fixture.h"

using namespace ahsm;
using namespace ahsm::otp;
using namespace ahsm::test;

namespace {
const Bytes kPublicId = hex("2d344e83cafe");
const Bytes kPrivateId = hex("8792ebfe26cc");
const Bytes kAesKey = hex("ecde18dbe76fbd0c33330f1c354871db");
const Bytes kRfc4226Seed = Bytes{'1', '2', '3', '4', '5', '6', '7', '8', '9', '0',
                                 '1', '2', '3', '4', '5', '6', '7', '8', '9', '0'};

Bytes yubicoOtpConfig(const Bytes& acc = Bytes(6, 0)) {
    return buildConfig(kPublicId, kPrivateId, kAesKey, kExtDefault | kExtFastTrig, kTktAppendCr, 0, acc);
}

/** HMAC-SHA1 challenge-response with a 20-byte key: key[0..16] + uid[0..4]. */
Bytes hmacConfig(const Bytes& key20, uint8_t extraCfg = kCfgHmacLt64) {
    Bytes uid(key20.begin() + 16, key20.end());
    uid.resize(6, 0);
    return buildConfig({}, uid, Bytes(key20.begin(), key20.begin() + 16), kExtDefault, kTktChalResp,
                       static_cast<uint8_t>(kCfgChalHmac | extraCfg));
}

Bytes hotpConfig(const Bytes& key20, bool eight, uint16_t imfDiv16 = 0) {
    Bytes uid(key20.begin() + 16, key20.end());
    uid.push_back(static_cast<uint8_t>(imfDiv16 >> 8));
    uid.push_back(static_cast<uint8_t>(imfDiv16));
    return buildConfig({}, uid, Bytes(key20.begin(), key20.begin() + 16), kExtDefault | kExtFastTrig,
                       kTktOathHotp | kTktAppendCr,
                       static_cast<uint8_t>(kCfgOathFixedModhex2 | (eight ? kCfgOathHotp8 : 0)));
}

/** Decrypt a typed Yubico OTP (modhex public id + 32 modhex chars). */
Bytes decryptTyped(const std::string& typed, size_t publicLen) {
    std::string cipherHex = typed.substr(2 * publicLen, 32);
    uint8_t cipher[16];
    EXPECT_TRUE(modhexDecode(cipherHex.c_str(), 32, cipher, 16));
    return aesDecrypt(kAesKey, Bytes(cipher, cipher + 16));
}
}  // namespace

TEST_F(OtpFixture, SelectReturnsStatus) {
    RApdu r = select();
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(toHex(r.data), "050700000000");
    r = transmit(*dispatcher, apdu(0x00, 0x03, 0x00, 0x00));
    EXPECT_EQ(toHex(r.data), "050700000000");
}

TEST_F(OtpFixture, SerialNumber) {
    select();
    RApdu r = cmd(kCmdDeviceSerial);
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(toHex(r.data), "00bc614e");
}

TEST_F(OtpFixture, YubicoOtpTypedOnShortPress) {
    select();
    RApdu r = write(kCmdConfig1, yubicoOtpConfig());
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(toHex(r.data), "050700010500");  // seq 1, slot 1 valid + touch
    EXPECT_FALSE(app->onButton(PressKind::Long));  // slot 2 empty
    ASSERT_TRUE(app->onButton(PressKind::Short));
    ASSERT_EQ(keyboard.typed.size(), 1u);
    std::string otp = keyboard.typed[0];
    ASSERT_EQ(otp.size(), 12u + 32 + 1);
    EXPECT_EQ(otp.substr(0, 12), "dteffujerlvu");  // modhex(2d344e83cafe)
    EXPECT_EQ(otp.back(), '\n');
    Bytes plain = decryptTyped(otp, 6);
    EXPECT_EQ(crc16(view(plain)), kCrcOkResidual);
    EXPECT_EQ(Bytes(plain.begin(), plain.begin() + 6), kPrivateId);
    EXPECT_EQ(plain[6] | plain[7] << 8, 1);  // first use counter
    EXPECT_EQ(plain[11], 0);                 // session counter

    env.clock.advance(1000);
    ASSERT_TRUE(app->onButton(PressKind::Short));
    Bytes p2 = decryptTyped(keyboard.typed[1], 6);
    EXPECT_EQ(p2[6] | p2[7] << 8, 1);
    EXPECT_EQ(p2[11], 1);
    uint32_t t1 = static_cast<uint32_t>(plain[8] | plain[9] << 8 | plain[10] << 16);
    uint32_t t2 = static_cast<uint32_t>(p2[8] | p2[9] << 8 | p2[10] << 16);
    EXPECT_EQ(t2 - t1, 8u);  // 8 Hz timestamp
    EXPECT_NE(keyboard.typed[0], keyboard.typed[1]);

    // Power cycle: the usage counter moves on and was persisted.
    rebuild();
    ASSERT_TRUE(app->onButton(PressKind::Short));
    Bytes p3 = decryptTyped(keyboard.typed[2], 6);
    EXPECT_EQ(p3[6] | p3[7] << 8, 2);
    EXPECT_EQ(p3[11], 0);
}

TEST_F(OtpFixture, SessionCounterWrapIncrementsUseCounter) {
    select();
    write(kCmdConfig1, yubicoOtpConfig());
    KeyboardTyper t;
    for (int i = 0; i < 256; ++i) {
        t.clear();
        ASSERT_EQ(app->generate(0, t), Status::Ok);
    }
    ASSERT_TRUE(app->onButton(PressKind::Short));
    Bytes p = decryptTyped(keyboard.typed.back(), 6);
    EXPECT_EQ(p[6] | p[7] << 8, 2);
    EXPECT_EQ(p[11], 0);
}

TEST_F(OtpFixture, StaticPasswordScanCodes) {
    select();
    // "Ab1" as ykman scan codes: Shift+a, b, 1.
    Bytes codes = {0x84, 0x05, 0x1E};
    codes.resize(16, 0);
    RApdu r = write(kCmdConfig2, buildConfig(codes, Bytes(6, 0), Bytes(16, 0), kExtDefault | kExtFastTrig,
                                             kTktAppendCr, kCfgShortTicket));
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(toHex(r.data), "050700010a00");  // slot 2 valid + touch
    ASSERT_TRUE(app->onButton(PressKind::Long));
    EXPECT_EQ(keyboard.typed.back(), "Ab1\n");
}

TEST_F(OtpFixture, StaticPasswordSpansAllFields) {
    select();
    Bytes codes(38);
    for (size_t i = 0; i < codes.size(); ++i) codes[i] = static_cast<uint8_t>(0x04 + i % 26);
    RApdu r = write(kCmdConfig1, buildConfig(Bytes(codes.begin(), codes.begin() + 16),
                                             Bytes(codes.begin() + 16, codes.begin() + 22),
                                             Bytes(codes.begin() + 22, codes.end()), kExtDefault, 0,
                                             kCfgShortTicket));
    ASSERT_EQ(r.sw, 0x9000);
    ASSERT_TRUE(app->onButton(PressKind::Short));
    EXPECT_EQ(keyboard.typed.back(), "abcdefghijklmnopqrstuvwxyzabcdefghijkl");
}

TEST_F(OtpFixture, HotpSixAndEightDigits) {
    select();
    ASSERT_EQ(write(kCmdConfig1, hotpConfig(kRfc4226Seed, false)).sw, 0x9000);
    ASSERT_EQ(write(kCmdConfig2, hotpConfig(kRfc4226Seed, true)).sw, 0x9000);
    ASSERT_TRUE(app->onButton(PressKind::Short));
    ASSERT_TRUE(app->onButton(PressKind::Short));
    EXPECT_EQ(keyboard.typed[0], "755224\n");
    EXPECT_EQ(keyboard.typed[1], "287082\n");
    ASSERT_TRUE(app->onButton(PressKind::Long));
    EXPECT_EQ(keyboard.typed[2], "84755224\n");
    rebuild();  // counter persisted
    ASSERT_TRUE(app->onButton(PressKind::Short));
    EXPECT_EQ(keyboard.typed[3], "359152\n");
}

TEST_F(OtpFixture, HotpInitialMovingFactorAndTokenId) {
    select();
    // IMF 32 (stored as 32 / 16 = 2 in uid[4..5]); token id "OO TT MMMMMMMM".
    Bytes key = kRfc4226Seed;
    Bytes uid(key.begin() + 16, key.end());
    uid.push_back(0x00);
    uid.push_back(0x02);
    Bytes tokenId = hex("01 02 12 34 56 78");
    ASSERT_EQ(write(kCmdConfig1, buildConfig(tokenId, uid, Bytes(key.begin(), key.begin() + 16), kExtDefault,
                                             kTktOathHotp, kCfgOathFixedModhex2))
                  .sw,
              0x9000);
    ASSERT_TRUE(app->onButton(PressKind::Short));
    // Expected code computed independently for counter 32.
    Bytes msg = {0, 0, 0, 0, 0, 0, 0, 32};
    Bytes mac = hmacSha1(key, msg);
    size_t off = mac[19] & 0x0F;
    uint32_t bin = (static_cast<uint32_t>(mac[off] & 0x7F) << 24) | mac[off + 1] << 16 | mac[off + 2] << 8 | mac[off + 3];
    char expect[8];
    snprintf(expect, sizeof expect, "%06u", bin % 1000000);
    EXPECT_EQ(keyboard.typed[0], std::string("cbcd12345678") + expect);
}

TEST_F(OtpFixture, NumericKeypadForHotp) {
    select();
    Bytes cfg = hotpConfig(kRfc4226Seed, false);
    SlotConfig c;
    ASSERT_EQ(SlotConfig::parse(view(cfg), c), Status::Ok);
    c.extFlags |= kExtUseNumericKeypad;
    c.serialize(cfg.data());
    ASSERT_EQ(write(kCmdConfig1, cfg).sw, 0x9000);
    KeyboardTyper t;
    ASSERT_EQ(app->generate(0, t), Status::Ok);
    ASSERT_EQ(t.size(), 7u);
    EXPECT_EQ(t.usages()[0], 0x5F);  // keypad 7 (755224)
}

TEST_F(OtpFixture, HmacChallengeResponseRfc2202) {
    select();
    // RFC 2202 test case 1: key 0x0b * 20, data "Hi There".
    Bytes key(20, 0x0b);
    ASSERT_EQ(write(kCmdConfig2, hmacConfig(key)).sw, 0x9000);
    Bytes chal = {'H', 'i', ' ', 'T', 'h', 'e', 'r', 'e'};
    Bytes padded = chal;
    padded.resize(64, 0x00);  // ykman pads with a byte different from the last one
    RApdu r = cmd(kCmdChalHmac2, padded);
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(toHex(r.data), "b617318655057264e28bc0b6fb378c8ef146be00");
    // Challenge ending in 0x00 is padded with 0x01.
    Bytes zchal = {'a', 0x00};
    Bytes zpad = zchal;
    zpad.resize(64, 0x01);
    EXPECT_EQ(cmd(kCmdChalHmac2, zpad).data, hmacSha1(key, zchal));
    // Not triggered by the button, no touch requested.
    EXPECT_FALSE(app->onButton(PressKind::Long));
    EXPECT_EQ(env.presence.calls, 0);
    // Slot 1 is empty.
    EXPECT_EQ(cmd(kCmdChalHmac1, padded).sw, 0x6985);
    EXPECT_EQ(cmd(kCmdChalHmac2, Bytes(65, 1)).sw, 0x6A80);
}

TEST_F(OtpFixture, HmacFixed64ByteChallenge) {
    select();
    Bytes key = hex("0102030405060708090a0b0c0d0e0f1011121314");
    ASSERT_EQ(write(kCmdConfig1, hmacConfig(key, 0)).sw, 0x9000);
    Bytes chal(64, 0x00);  // with LT64 off, trailing zeros are part of the message
    chal[0] = 0x42;
    EXPECT_EQ(cmd(kCmdChalHmac1, chal).data, hmacSha1(key, chal));
}

TEST_F(OtpFixture, HmacWithTouch) {
    select();
    Bytes key(20, 0x0b);
    ASSERT_EQ(write(kCmdConfig1, hmacConfig(key, kCfgHmacLt64 | kCfgChalBtnTrig)).sw, 0x9000);
    Bytes chal(64, 0);
    chal[0] = 1;
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(cmd(kCmdChalHmac1, chal).sw, 0x6985);
    EXPECT_EQ(env.presence.lastTimeoutMs, 15000u);
    RApdu r = cmd(kCmdChalHmac1, chal);
    EXPECT_EQ(r.sw, 0x9000);
    EXPECT_EQ(r.data, hmacSha1(key, Bytes{1}));
    EXPECT_EQ(env.presence.calls, 2);
}

TEST_F(OtpFixture, YubicoChallengeResponse) {
    select();
    Bytes cfg = buildConfig({}, kPrivateId, kAesKey, kExtDefault, kTktChalResp, kCfgChalYubico);
    ASSERT_EQ(write(kCmdConfig1, cfg).sw, 0x9000);
    Bytes chal = hex("a1a2a3a4a5a6");
    Bytes padded = chal;
    padded.resize(64, 0);
    RApdu r = cmd(kCmdChalOtp1, padded);
    ASSERT_EQ(r.sw, 0x9000);
    ASSERT_EQ(r.data.size(), 16u);
    Bytes plain = aesDecrypt(kAesKey, r.data);
    EXPECT_EQ(Bytes(plain.begin(), plain.begin() + 6), chal);
    EXPECT_EQ(crc16(view(plain)), kCrcOkResidual);
    EXPECT_EQ(cmd(kCmdChalHmac1, padded).sw, 0x6985);  // wrong mode
    EXPECT_EQ(cmd(kCmdChalOtp1, hex("0102")).sw, 0x6A80);
}

TEST_F(OtpFixture, BadCrcIsRejectedWithoutSequenceChange) {
    select();
    Bytes cfg = yubicoOtpConfig();
    cfg[10] ^= 0x01;
    RApdu r = write(kCmdConfig1, cfg);
    EXPECT_EQ(r.sw, 0x6A80);
    EXPECT_EQ(toHex(select().data), "050700000000");
    EXPECT_EQ(write(kCmdConfig1, Bytes(10, 1)).sw, 0x6A80);  // short
}

TEST_F(OtpFixture, AccessCodeProtectsSlot) {
    select();
    Bytes acc = hex("010203040506");
    ASSERT_EQ(write(kCmdConfig1, yubicoOtpConfig(acc)).sw, 0x9000);
    // Overwrite without / with the wrong access code.
    EXPECT_EQ(write(kCmdConfig1, yubicoOtpConfig()).sw, 0x6982);
    EXPECT_EQ(write(kCmdConfig1, yubicoOtpConfig(), hex("010203040507")).sw, 0x6982);
    EXPECT_EQ(write(kCmdConfig1, Bytes(52, 0)).sw, 0x6982);  // delete
    EXPECT_EQ(cmd(kCmdSwap, Bytes(6, 0)).sw, 0x6982);
    EXPECT_EQ(cmd(kCmdNdef1, Bytes(62, 0)).sw, 0x6982);
    EXPECT_EQ(toHex(select().data), "050700010500");
    // Right access code: delete works, sequence drops to 0 (no valid slot).
    RApdu r = write(kCmdConfig1, Bytes(52, 0), acc);
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(toHex(r.data), "050700000000");
    EXPECT_FALSE(app->slotValid(0));
}

TEST_F(OtpFixture, SwapSlots) {
    select();
    write(kCmdConfig1, yubicoOtpConfig());
    Bytes codes = {0x04, 0x05};
    codes.resize(16, 0);
    write(kCmdConfig2,
          buildConfig(codes, Bytes(6, 0), Bytes(16, 0), kExtDefault, kTktAppendCr, kCfgShortTicket));
    RApdu r = cmd(kCmdSwap, Bytes(6, 0));
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(r.data[3], 3);
    ASSERT_TRUE(app->onButton(PressKind::Short));
    EXPECT_EQ(keyboard.typed.back(), "ab\n");
    ASSERT_TRUE(app->onButton(PressKind::Long));
    EXPECT_EQ(keyboard.typed.back().size(), 45u);
    // Swap with one empty slot moves the configuration.
    write(kCmdConfig1, Bytes(52, 0));
    cmd(kCmdSwap, Bytes(6, 0));
    EXPECT_TRUE(app->slotValid(0));
    EXPECT_FALSE(app->slotValid(1));
}

TEST_F(OtpFixture, UpdateChangesOnlyAllowedFlags) {
    select();
    ASSERT_EQ(write(kCmdConfig1, yubicoOtpConfig()).sw, 0x9000);
    // Update: no CR, tab first; the fixed/uid/key in the update are ignored.
    Bytes upd = buildConfig({}, Bytes(6, 0), Bytes(16, 0), kExtDefault, kTktTabFirst, 0);
    RApdu r = write(kCmdUpdate1, upd);
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(r.data[3], 2);
    ASSERT_TRUE(app->onButton(PressKind::Short));
    std::string s = keyboard.typed.back();
    ASSERT_EQ(s.size(), 1u + 12 + 32);
    EXPECT_EQ(s[0], '\t');
    EXPECT_EQ(s.substr(1, 12), "dteffujerlvu");
    // Updating an empty slot or a slot without ALLOW_UPDATE fails.
    EXPECT_EQ(write(kCmdUpdate2, upd).sw, 0x6985);
    Bytes locked = buildConfig(kPublicId, kPrivateId, kAesKey, kExtSerialApiVisible, kTktAppendCr, 0);
    ASSERT_EQ(write(kCmdConfig2, locked).sw, 0x9000);
    EXPECT_EQ(write(kCmdUpdate2, upd).sw, 0x6985);
}

TEST_F(OtpFixture, ProtectSlot2) {
    select();
    Bytes cfg1 = buildConfig(kPublicId, kPrivateId, kAesKey, kExtDefault, kTktAppendCr | kTktProtectCfg2, 0);
    ASSERT_EQ(write(kCmdConfig1, cfg1).sw, 0x9000);
    EXPECT_EQ(write(kCmdConfig2, yubicoOtpConfig()).sw, 0x6985);
}

TEST_F(OtpFixture, NdefAndDeviceInfoCommands) {
    select();
    RApdu r = cmd(kCmdNdef1, Bytes(62, 0));
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(r.data[3], 1);  // accepted (no NFC: ignored)
    r = cmd(kCmdYk4Capabilities, Bytes{0});
    ASSERT_EQ(r.sw, 0x9000);
    ASSERT_GE(r.data.size(), 2u);
    EXPECT_EQ(r.data[0] + 1u, r.data.size());
    // Write device info through the OTP command (as ykman does over HID).
    Bytes wc = hex("04 03 02 00 3B");
    wc.resize(64, 0);
    r = cmd(kCmdYk4SetDeviceInfo, wc);
    ASSERT_EQ(r.sw, 0x9000);
    EXPECT_EQ(config.enabledMask(), 0x003B);
    EXPECT_EQ(cmd(kCmdYk4SetDeviceInfo, hex("09 03")).sw, 0x6A80);
}

TEST_F(OtpFixture, UnsupportedCommands) {
    select();
    EXPECT_EQ(cmd(kCmdScanMap, Bytes(45, 0)).sw, 0x6A81);
    EXPECT_EQ(cmd(kCmdDeviceConfig, Bytes(4, 0)).sw, 0x6A81);
    EXPECT_EQ(cmd(0x77).sw, 0x6A81);
    EXPECT_EQ(transmit(*dispatcher, apdu(0x00, 0x02, 0x00, 0x00)).sw, 0x6D00);
}

TEST_F(OtpFixture, StaticTicketNotSupported) {
    select();
    ASSERT_EQ(write(kCmdConfig1, buildConfig(kPublicId, kPrivateId, kAesKey, kExtDefault, 0, kCfgStaticTicket)).sw,
              0x9000);
    KeyboardTyper t;
    EXPECT_EQ(app->generate(0, t), Status::NotSupported);
    EXPECT_FALSE(app->onButton(PressKind::Short));
}

TEST_F(OtpFixture, SlotSecretsAreSealed) {
    select();
    write(kCmdConfig1, yubicoOtpConfig());
    uint8_t buf[512];
    size_t len = 0;
    ASSERT_EQ(env.storage.get("otp/slot1", buf, sizeof buf, len), Status::Ok);
    std::string raw(reinterpret_cast<char*>(buf), len);
    EXPECT_EQ(raw.find(std::string(kAesKey.begin(), kAesKey.end())), std::string::npos);
}

TEST_F(OtpFixture, StorageFailureLeavesSequence) {
    select();
    env.storage.failPutAfter(1);
    EXPECT_EQ(write(kCmdConfig1, yubicoOtpConfig()).sw, 0x6581);
    EXPECT_EQ(select().data[3], 0);
}
