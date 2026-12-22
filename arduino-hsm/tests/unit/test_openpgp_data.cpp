// SPDX-License-Identifier: MIT
/**
 * @file test_openpgp_data.cpp
 * @brief OpenPGP applet: SELECT, data objects, PINs and life cycle.
 */
#include "test_openpgp_fixture.h"

namespace ahsm {
namespace test {
namespace {

// ---- SELECT and identification ----------------------------------------------

TEST_F(OpenPgpTest, AidCarriesVersionManufacturerAndSerial) {
    RApdu r = getData(0x004F);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ("d276000124010304fffe123456780000", toHex(r.data));
    EXPECT_EQ(toHex(r.data), toHex(applet->aid()));
}

TEST_F(OpenPgpTest, SelectWithFullAid) {
    EXPECT_EQ(0x9000, cmd(0xA4, 0x04, 0x00, hex("D2 76 00 01 24 01 03 04 FF FE 12 34 56 78 00 00")).sw);
    EXPECT_EQ(0x6A82, cmd(0xA4, 0x04, 0x00, hex("D2 76 00 01 24 02")).sw);
}

TEST_F(OpenPgpTest, ApplicationRelatedData) {
    RApdu r = getData(0x006E);
    ASSERT_EQ(0x9000, r.sw);
    ASSERT_GT(r.data.size(), 2u);
    EXPECT_EQ(0x6E, r.data[0]);
    Bytes v;
    ASSERT_TRUE(findTlv(view(r.data), 0x4F, v));
    EXPECT_EQ(16u, v.size());
    ASSERT_TRUE(findTlv(view(r.data), 0x5F52, v));
    EXPECT_EQ("00730000e0059000", toHex(v));
    ASSERT_TRUE(findTlv(view(r.data), 0x7F66, v));
    EXPECT_EQ("0202080002020800", toHex(v));
    ASSERT_TRUE(findTlv(view(r.data), 0x7F74, v));
    EXPECT_EQ("810120", toHex(v));
    ASSERT_TRUE(findTlv(view(r.data), 0xC0, v));
    EXPECT_EQ("7d0008000c0000ff0000", toHex(v));
    ASSERT_TRUE(findTlv(view(r.data), 0xC1, v));
    EXPECT_EQ("010800002000", toHex(v));  // RSA 2048 by default.
    ASSERT_TRUE(findTlv(view(r.data), 0xC4, v));
    EXPECT_EQ("017f7f7f030003", toHex(v));
    ASSERT_TRUE(findTlv(view(r.data), 0xC5, v));
    EXPECT_EQ(Bytes(60, 0), v);
    ASSERT_TRUE(findTlv(view(r.data), 0xC6, v));
    EXPECT_EQ(Bytes(60, 0), v);
    ASSERT_TRUE(findTlv(view(r.data), 0xCD, v));
    EXPECT_EQ(Bytes(12, 0), v);
    ASSERT_TRUE(findTlv(view(r.data), 0xDE, v));
    EXPECT_EQ("010002000300", toHex(v));
    ASSERT_TRUE(findTlv(view(r.data), 0xD8, v));
    EXPECT_EQ("0020", toHex(v));
}

TEST_F(OpenPgpTest, SimpleDataObjects) {
    EXPECT_EQ("00730000e0059000", toHex(getData(0x5F52).data));
    EXPECT_EQ("7d0008000c0000ff0000", toHex(getData(0x00C0).data));
    EXPECT_EQ("017f7f7f030003", toHex(getData(0x00C4).data));
    EXPECT_EQ("010800002000", toHex(getData(0x00C3).data));
    EXPECT_EQ("000000", toHex(getData(0x0093).data));
    EXPECT_EQ("7a059303000000", toHex(getData(0x007A).data));
    EXPECT_EQ("7f66080202080002020800", toHex(getData(0x7F66).data));
    EXPECT_EQ("7f7403810120", toHex(getData(0x7F74).data));
    EXPECT_EQ("810100", toHex(getData(0x00F9).data));
    EXPECT_EQ("0020", toHex(getData(0x00D6).data));
    EXPECT_EQ(Bytes(20, 0), getData(0x00C7).data);
    EXPECT_EQ(Bytes(4, 0), getData(0x00CE).data);
    EXPECT_EQ(Bytes(20, 0), getData(0x00CA).data);
    RApdu r = getData(0x0073);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(0x73, r.data[0]);
    EXPECT_EQ(0x6A88, getData(0x00C8 + 0x100).sw);
    EXPECT_EQ(0x6A88, getData(0x1234).sw);
}

TEST_F(OpenPgpTest, AlgorithmInformationListsSupportedAlgorithms) {
    RApdu r = getData(0x00FA);
    ASSERT_EQ(0x9000, r.sw);
    ASSERT_EQ(0xFA, r.data[0]);
    Bytes inner;
    ASSERT_TRUE(findTlv(view(r.data), 0xFA, inner));
    int counts[3] = {0, 0, 0};
    bool sawCv25519Dec = false, sawEd25519Sig = false, sawRsa4096Aut = false;
    TlvReader rd(view(inner));
    Tlv t;
    while (rd.next(t)) {
        ASSERT_GE(t.tag, 0xC1u);
        ASSERT_LE(t.tag, 0xC3u);
        int slot = static_cast<int>(t.tag - 0xC1);
        ++counts[slot];
        KeyType kt;
        EXPECT_EQ(Status::Ok, openpgp::parseAttributes(t.value, static_cast<openpgp::KeySlot>(slot), kt));
        Bytes v(t.value.begin(), t.value.end());
        if (slot == 1 && v == attr::ecdh(KeyType::X25519)) sawCv25519Dec = true;
        if (slot == 0 && v == attr::eddsa()) sawEd25519Sig = true;
        if (slot == 2 && v == attr::rsa(4096)) sawRsa4096Aut = true;
    }
    EXPECT_TRUE(rd.ok());
    EXPECT_EQ(11, counts[0]);  // 3 RSA + 7 Weierstrass + Ed25519.
    EXPECT_EQ(11, counts[1]);  // 3 RSA + 7 Weierstrass + cv25519.
    EXPECT_EQ(11, counts[2]);
    EXPECT_TRUE(sawCv25519Dec);
    EXPECT_TRUE(sawEd25519Sig);
    EXPECT_TRUE(sawRsa4096Aut);
}

TEST(OpenPgpLimitedSe, AdvertisesOnlySupportedAlgorithmsAndDefaultsToP256) {
    host::SoftSecureElement::Options o;
    o.seed = 7;
    o.rsa = false;
    o.ed25519 = false;
    o.x25519 = false;
    o.brainpool = false;
    o.secp256k1 = false;
    host::SoftSecureElement se(o);
    se.begin();
    RamStorage storage;
    SealedStorage sealed(storage, se);
    ASSERT_EQ(Status::Ok, sealed.begin());
    FakeClock clock;
    FakeUserPresence presence;
    TouchGate touch(presence, clock);
    DeviceIdentity id;
    std::unique_ptr<openpgp::OpenPgpApplet> applet(new openpgp::OpenPgpApplet(se, sealed, touch, id));
    ASSERT_EQ(Status::Ok, applet->begin());
    ApduDispatcher d;
    d.add(applet.get());
    ASSERT_EQ(0x9000, transmit(d, apdu(0, 0xA4, 4, 0, hex("D2 76 00 01 24 01"))).sw);
    RApdu r = transmit(d, apdu(0, 0xCA, 0x00, 0xC1, {}, 0));
    EXPECT_EQ(toHex(attr::ecdsa(KeyType::EcP256)), toHex(r.data));
    r = transmit(d, apdu(0, 0xCA, 0x00, 0xC2, {}, 0));
    EXPECT_EQ(toHex(attr::ecdh(KeyType::EcP256)), toHex(r.data));
    r = transmit(d, apdu(0, 0xCA, 0x00, 0xFA, {}, 0));
    Bytes inner;
    ASSERT_TRUE(findTlv(view(r.data), 0xFA, inner));
    TlvReader rd(view(inner));
    Tlv t;
    int n = 0;
    while (rd.next(t)) ++n;
    EXPECT_EQ(9, n);  // P-256, P-384, P-521 in each slot.
    // Changing to an unsupported algorithm is refused.
    ASSERT_EQ(0x9000, transmit(d, apdu(0, 0x20, 0, 0x83, bytesOf("12345678"))).sw);
    EXPECT_EQ(0x6A80, transmit(d, apdu(0, 0xDA, 0, 0xC1, attr::rsa(2048))).sw);
    EXPECT_EQ(0x6A80, transmit(d, apdu(0, 0xDA, 0, 0xC1, attr::eddsa())).sw);
    EXPECT_EQ(0x9000, transmit(d, apdu(0, 0xDA, 0, 0xC1, attr::ecdsa(KeyType::EcP384))).sw);
}

// ---- Cardholder data and private DOs --------------------------------------------

TEST_F(OpenPgpTest, CardholderDataNeedsAdmin) {
    EXPECT_EQ(0x6982, putData(0x005B, bytesOf("Doe<<John")).sw);
    admin();
    EXPECT_EQ(0x9000, putData(0x005B, bytesOf("Doe<<John")).sw);
    EXPECT_EQ(0x9000, putData(0x5F2D, bytesOf("enfr")).sw);
    EXPECT_EQ(0x9000, putData(0x5F35, bytesOf("9")).sw);
    EXPECT_EQ(0x9000, putData(0x5F50, bytesOf("https://example.org/key.asc")).sw);
    EXPECT_EQ(0x9000, putData(0x005E, bytesOf("jdoe")).sw);
    EXPECT_EQ("Doe<<John", str(getData(0x005B).data));
    RApdu r = getData(0x0065);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(toHex(tlv(0x65, cat(cat(tlv(0x5B, bytesOf("Doe<<John")), tlv(0x5F2D, bytesOf("enfr"))),
                                  tlv(0x5F35, bytesOf("9"))))),
              toHex(r.data));
    EXPECT_EQ("https://example.org/key.asc",
              str(getData(0x5F50).data));
    EXPECT_EQ("jdoe", str(getData(0x005E).data));
    // Survives a power cycle.
    boot();
    EXPECT_EQ("jdoe", str(getData(0x005E).data));
    // Empty value deletes.
    admin();
    EXPECT_EQ(0x9000, putData(0x005E, {}).sw);
    EXPECT_TRUE(getData(0x005E).data.empty());
    EXPECT_EQ(0x9000, putData(0x005E, {}).sw);  // Deleting twice is fine.
}

TEST_F(OpenPgpTest, CardholderEmptyTemplate) {
    EXPECT_EQ("65085b005f2d005f3500", toHex(getData(0x0065).data));
}

TEST_F(OpenPgpTest, DataObjectLengthLimits) {
    admin();
    EXPECT_EQ(0x9000, putData(0x005B, Bytes(39, 'a')).sw);
    EXPECT_EQ(0x6700, putData(0x005B, Bytes(40, 'a')).sw);
    EXPECT_EQ(0x6700, putData(0x5F2D, Bytes(9, 'a')).sw);
    EXPECT_EQ(0x6700, putData(0x5F35, bytesOf("12")).sw);
    EXPECT_EQ(0x9000, putData(0x5F50, Bytes(255, 'u')).sw);
    EXPECT_EQ(0x6700, putData(0x5F50, Bytes(256, 'u')).sw);
    EXPECT_EQ(0x6700, putData(0x0102, Bytes(256, 'u')).sw);
    EXPECT_EQ(0x6A88, putData(0x1234, {1}).sw);
    EXPECT_EQ(0x6A88, putData(0x004F, {1}).sw);
}

TEST_F(OpenPgpTest, PrivateDataObjectsAccessRules) {
    // 0101 and 0103 are written with PW1 (82); 0102 and 0104 with PW3.
    EXPECT_EQ(0x6982, putData(0x0101, {1}).sw);
    EXPECT_EQ(0x6982, putData(0x0102, {2}).sw);
    ASSERT_EQ(0x9000, verify(0x82, "123456"));
    EXPECT_EQ(0x9000, putData(0x0101, {1}).sw);
    EXPECT_EQ(0x9000, putData(0x0103, {3}).sw);
    EXPECT_EQ(0x6982, putData(0x0102, {2}).sw);
    EXPECT_EQ(0x6982, putData(0x0104, {4}).sw);
    admin();
    EXPECT_EQ(0x9000, putData(0x0102, {2}).sw);
    EXPECT_EQ(0x9000, putData(0x0104, {4}).sw);
    // Reading: 0101/0102 free, 0103 needs PW1 (82), 0104 needs PW3.
    EXPECT_EQ("03", toHex(getData(0x0103).data));
    EXPECT_EQ("04", toHex(getData(0x0104).data));
    ASSERT_EQ(0x9000, cmd(0x20, 0xFF, 0x82).sw);
    ASSERT_EQ(0x9000, cmd(0x20, 0xFF, 0x83).sw);
    EXPECT_EQ("01", toHex(getData(0x0101).data));
    EXPECT_EQ("02", toHex(getData(0x0102).data));
    EXPECT_EQ(0x6982, getData(0x0103).sw);
    EXPECT_EQ(0x6982, getData(0x0104).sw);
    // Admin alone does not unlock 0101 writes.
    admin();
    EXPECT_EQ(0x6982, putData(0x0101, {9}).sw);
}

TEST_F(OpenPgpTest, FingerprintsDatesAndCaFingerprints) {
    admin();
    Bytes fp1(20, 0x11), fp2(20, 0x22), fp3(20, 0x33), ca(20, 0xCA);
    EXPECT_EQ(0x9000, putData(0x00C7, fp1).sw);
    EXPECT_EQ(0x9000, putData(0x00C8, fp2).sw);
    EXPECT_EQ(0x9000, putData(0x00C9, fp3).sw);
    EXPECT_EQ(0x9000, putData(0x00CB, ca).sw);
    EXPECT_EQ(0x9000, putData(0x00CE, hex("5F 00 00 01")).sw);
    EXPECT_EQ(0x9000, putData(0x00D0, hex("5F 00 00 03")).sw);
    EXPECT_EQ(0x6700, putData(0x00C7, Bytes(19, 1)).sw);
    EXPECT_EQ(0x6700, putData(0x00CF, Bytes(5, 1)).sw);
    EXPECT_EQ(toHex(cat(cat(fp1, fp2), fp3)), toHex(getData(0x00C5).data));
    EXPECT_EQ(toHex(cat(cat(Bytes(20, 0), ca), Bytes(20, 0))), toHex(getData(0x00C6).data));
    EXPECT_EQ("5f00000100000000" "5f000003", toHex(getData(0x00CD).data));
    boot();
    EXPECT_EQ(toHex(fp2), toHex(getData(0x00C8).data));
    admin();
    EXPECT_EQ(0x9000, putData(0x00C8, {}).sw);
    EXPECT_EQ(Bytes(20, 0), getData(0x00C8).data);
}

TEST_F(OpenPgpTest, CardholderCertificatesWithSelectData) {
    admin();
    Bytes c0(2000, 0x30), c1(3072, 0x31), c2(10, 0x32);
    // Default occurrence 0 = AUT certificate.
    EXPECT_EQ(0x9000, putData(0x7F21, c0).sw);
    // SELECT DATA occurrence 1 then PUT (extended APDU).
    EXPECT_EQ(0x9000, cmd(0xA5, 0x01, 0x04, hex("60 04 5C 02 7F 21")).sw);
    EXPECT_EQ(0x9000, putData(0x7F21, c1).sw);
    // GnuPG quirk: spurious length prefix.
    EXPECT_EQ(0x9000, cmd(0xA5, 0x02, 0x04, hex("06 60 04 5C 02 7F 21")).sw);
    EXPECT_EQ(0x9000, putData(0x7F21, c2).sw);
    EXPECT_EQ(0x6700, putData(0x7F21, Bytes(3073, 1)).sw);

    EXPECT_EQ(0x9000, cmd(0xA5, 0x00, 0x04, hex("60 04 5C 02 7F 21")).sw);
    RApdu r = getData(0x7F21);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(c0, r.data);
    r = cmd(0xCC, 0x7F, 0x21, {}, 0);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(c1, r.data);
    r = cmd(0xCC, 0x7F, 0x21, {}, 0);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(c2, r.data);
    EXPECT_EQ(0x6A88, cmd(0xCC, 0x7F, 0x21, {}, 0).sw);
    EXPECT_EQ(0x6A88, cmd(0xCC, 0x00, 0x65, {}, 0).sw);
    // Re-selecting the application resets the occurrence.
    ASSERT_EQ(0x9000, select().sw);
    EXPECT_EQ(c0, getData(0x7F21).data);
    // Malformed SELECT DATA.
    EXPECT_EQ(0x6A86, cmd(0xA5, 0x03, 0x04, hex("60 04 5C 02 7F 21")).sw);
    EXPECT_EQ(0x6A86, cmd(0xA5, 0x00, 0x05, hex("60 04 5C 02 7F 21")).sw);
    EXPECT_EQ(0x6A80, cmd(0xA5, 0x00, 0x04, hex("61 04 5C 02 7F 21")).sw);
    EXPECT_EQ(0x6A88, cmd(0xA5, 0x00, 0x04, hex("60 04 5C 02 00 65")).sw);
}

TEST_F(OpenPgpTest, GetChallenge) {
    RApdu a = cmd(0x84, 0x00, 0x00, {}, 16);
    RApdu b = cmd(0x84, 0x00, 0x00, {}, 16);
    ASSERT_EQ(0x9000, a.sw);
    EXPECT_EQ(16u, a.data.size());
    EXPECT_NE(a.data, b.data);
    RApdu big = cmd(0x84, 0x00, 0x00, {}, 2048);
    EXPECT_EQ(0x9000, big.sw);
    EXPECT_EQ(2048u, big.data.size());
    EXPECT_EQ(0x6700, cmd(0x84, 0x00, 0x00, {}, 2049).sw);
    EXPECT_EQ(0x6700, cmd(0x84, 0x00, 0x00).sw);
    EXPECT_EQ(0x6A86, cmd(0x84, 0x01, 0x00, {}, 8).sw);
    env.se.failNext(1);
    EXPECT_EQ(0x6581, cmd(0x84, 0x00, 0x00, {}, 8).sw);
}

TEST_F(OpenPgpTest, UnknownInstructionAndClass) {
    EXPECT_EQ(0x6D00, cmd(0x10, 0, 0).sw);
    EXPECT_EQ(0x6E00, send(apdu(0x80, 0xCA, 0x00, 0x6E, {}, 0)).sw);
}

TEST_F(OpenPgpTest, GetVersionIsBcd) {
    identity.version[0] = 1;
    identity.version[1] = 12;
    identity.version[2] = 3;
    RApdu r = cmd(0xF1, 0, 0, {}, 0);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ("011203", toHex(r.data));
}

// ---- PINs -------------------------------------------------------------------------

TEST_F(OpenPgpTest, VerifyStatusQueryAndReset) {
    EXPECT_EQ(0x63C3, cmd(0x20, 0x00, 0x81).sw);
    EXPECT_EQ(0x63C3, cmd(0x20, 0x00, 0x83).sw);
    EXPECT_EQ(0x9000, verify(0x81, "123456"));
    EXPECT_EQ(0x9000, cmd(0x20, 0x00, 0x81).sw);
    EXPECT_EQ(0x63C3, cmd(0x20, 0x00, 0x82).sw);  // Modes are separate.
    EXPECT_EQ(0x9000, cmd(0x20, 0xFF, 0x81).sw);
    EXPECT_EQ(0x63C3, cmd(0x20, 0x00, 0x81).sw);
    EXPECT_EQ(0x6A80, cmd(0x20, 0xFF, 0x81, bytesOf("123456")).sw);
    EXPECT_EQ(0x6A86, cmd(0x20, 0x00, 0x84, bytesOf("123456")).sw);
    EXPECT_EQ(0x6A86, cmd(0x20, 0x01, 0x81, bytesOf("123456")).sw);
    EXPECT_EQ(0x6700, cmd(0x20, 0x00, 0x81, Bytes(128, '1')).sw);
}

TEST_F(OpenPgpTest, WrongPinsBlockAndStatusBytesFollow) {
    EXPECT_EQ(0x6982, verify(0x81, "000000"));
    EXPECT_EQ(0x63C2, cmd(0x20, 0x00, 0x81).sw);
    EXPECT_EQ("017f7f7f020003", toHex(getData(0x00C4).data));
    EXPECT_EQ(0x9000, verify(0x82, "123456"));  // Success restores the counter.
    EXPECT_EQ("017f7f7f030003", toHex(getData(0x00C4).data));
    for (int i = 0; i < 3; ++i) EXPECT_EQ(0x6982, verify(0x81, "654321"));
    EXPECT_EQ(0x6983, verify(0x81, "123456"));
    EXPECT_EQ(0x6983, cmd(0x20, 0x00, 0x82).sw);
    EXPECT_EQ(0x6983, verify(0x82, "123456"));
    EXPECT_EQ("017f7f7f000003", toHex(getData(0x00C4).data));
    // Failed verification clears an earlier success.
    EXPECT_EQ(0x63C3, cmd(0x20, 0x00, 0x83).sw);
    admin();
    EXPECT_EQ(0x6982, verify(0x83, "wrongwrong"));
    EXPECT_EQ(0x63C2, cmd(0x20, 0x00, 0x83).sw);
    // Counter persists across a power cycle.
    boot();
    EXPECT_EQ(0x63C2, cmd(0x20, 0x00, 0x83).sw);
    EXPECT_EQ(0x6983, cmd(0x20, 0x00, 0x81).sw);
}

TEST_F(OpenPgpTest, ChangePw1AndPw3) {
    EXPECT_EQ(0x9000, cmd(0x24, 0x00, 0x81, bytesOf("123456" "abcdefgh")).sw);
    EXPECT_EQ(0x6982, verify(0x82, "123456"));
    EXPECT_EQ(0x9000, verify(0x82, "abcdefgh"));
    // New PW1 length is remembered for the next change.
    EXPECT_EQ(0x9000, cmd(0x24, 0x00, 0x81, bytesOf("abcdefgh" "654321")).sw);
    EXPECT_EQ(0x9000, verify(0x81, "654321"));
    // Wrong old PIN consumes a retry.
    EXPECT_EQ(0x6982, cmd(0x24, 0x00, 0x81, bytesOf("000000" "1111111")).sw);
    EXPECT_EQ(0x63C2, cmd(0x20, 0x00, 0x82).sw);
    // Too short new PINs are refused without consuming a retry.
    EXPECT_EQ(0x6700, cmd(0x24, 0x00, 0x81, bytesOf("654321" "12345")).sw);
    EXPECT_EQ(0x6700, cmd(0x24, 0x00, 0x83, bytesOf("12345678" "1234567")).sw);
    EXPECT_EQ(0x63C3, cmd(0x20, 0x00, 0x83).sw);
    EXPECT_EQ(0x9000, cmd(0x24, 0x00, 0x83, bytesOf("12345678" "adminadmin")).sw);
    EXPECT_EQ(0x9000, verify(0x83, "adminadmin"));
    boot();
    EXPECT_EQ(0x9000, verify(0x83, "adminadmin"));
    EXPECT_EQ(0x6A86, cmd(0x24, 0x00, 0x82, bytesOf("654321" "123456")).sw);
    EXPECT_EQ(0x6A86, cmd(0x24, 0x01, 0x81, bytesOf("654321" "123456")).sw);
    EXPECT_EQ(0x6700, cmd(0x24, 0x00, 0x81, Bytes(6 + 128, '1')).sw);
}

TEST_F(OpenPgpTest, ChangeBlockedPin) {
    for (int i = 0; i < 3; ++i) verify(0x83, "badbadbad");
    EXPECT_EQ(0x6983, cmd(0x24, 0x00, 0x83, bytesOf("12345678" "87654321")).sw);
}

TEST_F(OpenPgpTest, ResetRetryCounterWithResettingCode) {
    EXPECT_EQ(0x6982, cmd(0x2C, 0x00, 0x81, bytesOf("rcrcrcrc" "111111")).sw);  // No RC set.
    admin();
    EXPECT_EQ(0x6700, putData(0x00D3, bytesOf("short")).sw);
    EXPECT_EQ(0x9000, putData(0x00D3, bytesOf("rcrcrcrc")).sw);
    EXPECT_EQ("017f7f7f030303", toHex(getData(0x00C4).data));
    for (int i = 0; i < 3; ++i) verify(0x81, "999999");
    EXPECT_EQ(0x6983, verify(0x81, "123456"));
    EXPECT_EQ(0x6982, cmd(0x2C, 0x00, 0x81, bytesOf("rcrcrcrX" "111111")).sw);
    EXPECT_EQ("017f7f7f000203", toHex(getData(0x00C4).data));
    EXPECT_EQ(0x6700, cmd(0x2C, 0x00, 0x81, bytesOf("rcrcrcrc" "11111")).sw);
    EXPECT_EQ(0x9000, cmd(0x2C, 0x00, 0x81, bytesOf("rcrcrcrc" "111111")).sw);
    EXPECT_EQ(0x9000, verify(0x81, "111111"));
    EXPECT_EQ("017f7f7f030303", toHex(getData(0x00C4).data));
    // Block the resetting code.
    for (int i = 0; i < 3; ++i) cmd(0x2C, 0x00, 0x81, bytesOf("XXXXXXXX" "111111"));
    EXPECT_EQ(0x6983, cmd(0x2C, 0x00, 0x81, bytesOf("rcrcrcrc" "111111")).sw);
    // Deleting the resetting code.
    EXPECT_EQ(0x9000, putData(0x00D3, {}).sw);
    EXPECT_EQ("017f7f7f030003", toHex(getData(0x00C4).data));
    EXPECT_EQ(0x6A86, cmd(0x2C, 0x01, 0x81, bytesOf("111111")).sw);
    EXPECT_EQ(0x6A86, cmd(0x2C, 0x00, 0x82, bytesOf("111111")).sw);
}

TEST_F(OpenPgpTest, ResetRetryCounterAfterPw3) {
    for (int i = 0; i < 3; ++i) verify(0x81, "999999");
    EXPECT_EQ(0x6982, cmd(0x2C, 0x02, 0x81, bytesOf("222222")).sw);
    admin();
    EXPECT_EQ(0x6700, cmd(0x2C, 0x02, 0x81, bytesOf("22222")).sw);
    EXPECT_EQ(0x9000, cmd(0x2C, 0x02, 0x81, bytesOf("222222")).sw);
    EXPECT_EQ(0x9000, verify(0x81, "222222"));
}

TEST_F(OpenPgpTest, PwStatusFirstByteWritable) {
    EXPECT_EQ(0x6982, putData(0x00C4, {0x00}).sw);
    admin();
    EXPECT_EQ(0x9000, putData(0x00C4, {0x00}).sw);
    EXPECT_EQ("007f7f7f030003", toHex(getData(0x00C4).data));
    EXPECT_EQ(0x6A80, putData(0x00C4, {0x02}).sw);
    EXPECT_EQ(0x6A80, putData(0x00C4, {}).sw);
    boot();
    EXPECT_EQ("007f7f7f030003", toHex(getData(0x00C4).data));
}

TEST_F(OpenPgpTest, SetPinRetriesYubicoExtension) {
    EXPECT_EQ(0x6982, cmd(0xF2, 0, 0, hex("05 04 06")).sw);
    admin();
    EXPECT_EQ(0x6700, cmd(0xF2, 0, 0, hex("05 04")).sw);
    EXPECT_EQ(0x6A80, cmd(0xF2, 0, 0, hex("00 04 06")).sw);
    EXPECT_EQ(0x6A80, cmd(0xF2, 0, 0, hex("05 04 10")).sw);
    EXPECT_EQ(0x6A86, cmd(0xF2, 1, 0, hex("05 04 06")).sw);
    EXPECT_EQ(0x9000, cmd(0xF2, 0, 0, hex("05 04 06")).sw);
    EXPECT_EQ("017f7f7f050006", toHex(getData(0x00C4).data));
    admin();
    EXPECT_EQ(0x9000, putData(0x00D3, bytesOf("resetcode")).sw);
    EXPECT_EQ("017f7f7f050406", toHex(getData(0x00C4).data));
    boot();
    EXPECT_EQ("017f7f7f050406", toHex(getData(0x00C4).data));
    EXPECT_EQ(0x63C5, cmd(0x20, 0x00, 0x81).sw);
}

// ---- KDF-DO -------------------------------------------------------------------

Bytes kdfDo(const Bytes& pw1Hash, const Bytes& pw3Hash) {
    Bytes d = hex("81 01 03 82 01 08 83 04 00 03 00 00");
    d = cat(d, tlv(0x84, Bytes(8, 0x01)));
    d = cat(d, tlv(0x85, Bytes(8, 0x02)));
    d = cat(d, tlv(0x86, Bytes(8, 0x03)));
    d = cat(d, tlv(0x87, pw1Hash));
    d = cat(d, tlv(0x88, pw3Hash));
    return d;
}

TEST_F(OpenPgpTest, KdfDoStoresAndResetsPinsToHashedDefaults) {
    Bytes h1(32, 0xA1), h3(32, 0xA3);
    Bytes kdf = kdfDo(h1, h3);
    EXPECT_EQ(0x6982, putData(0x00F9, kdf).sw);
    admin();
    ASSERT_EQ(0x9000, putData(0x00F9, kdf).sw);
    EXPECT_EQ(toHex(kdf), toHex(getData(0x00F9).data));
    // Admin status is dropped; plain PINs no longer work, hashed ones do.
    EXPECT_EQ(0x63C3, cmd(0x20, 0x00, 0x83).sw);
    EXPECT_EQ(0x6982, verify(0x81, "123456"));
    EXPECT_EQ(0x9000, cmd(0x20, 0x00, 0x81, h1).sw);
    EXPECT_EQ(0x9000, cmd(0x20, 0x00, 0x83, h3).sw);
    // CHANGE REFERENCE DATA with hashed old || hashed new.
    Bytes n1(32, 0xB1);
    EXPECT_EQ(0x9000, cmd(0x24, 0x00, 0x81, cat(h1, n1)).sw);
    EXPECT_EQ(0x9000, cmd(0x20, 0x00, 0x82, n1).sw);
    // Disabling KDF restores the plain defaults.
    EXPECT_EQ(0x9000, putData(0x00F9, hex("81 01 00")).sw);
    EXPECT_EQ("810100", toHex(getData(0x00F9).data));
    EXPECT_EQ(0x9000, verify(0x81, "123456"));
    EXPECT_EQ(0x9000, verify(0x83, "12345678"));
}

TEST_F(OpenPgpTest, KdfDoValidation) {
    admin();
    EXPECT_EQ(0x6A80, putData(0x00F9, hex("81 01 01")).sw);
    EXPECT_EQ(0x6A80, putData(0x00F9, hex("82 01 08")).sw);
    EXPECT_EQ(0x6A80, putData(0x00F9, hex("81 01 03 82 01 09")).sw);
    EXPECT_EQ(0x6A80, putData(0x00F9, hex("81 02 03")).sw);
    EXPECT_EQ(0x6A80, putData(0x00F9, hex("81 01 03 82 01 08 83 04 00 03 00 00")).sw);
    EXPECT_EQ(0x6A80, putData(0x00F9, kdfDo(Bytes(32, 1), Bytes(31, 1))).sw);
    EXPECT_EQ(0x6A80, putData(0x00F9, cat(hex("81 01 00"), {0x82})).sw);
    EXPECT_EQ(0x6700, putData(0x00F9, {}).sw);
    // SHA-512 variant with 64-byte hashes.
    Bytes d = cat(hex("81 01 03 82 01 0A 83 04 00 03 00 00"), tlv(0x84, Bytes(8, 1)));
    d = cat(cat(d, tlv(0x87, Bytes(64, 7))), tlv(0x88, Bytes(64, 8)));
    EXPECT_EQ(0x9000, putData(0x00F9, d).sw);
    EXPECT_EQ(0x9000, cmd(0x20, 0x00, 0x83, Bytes(64, 8)).sw);
}

// ---- UIF configuration ----------------------------------------------------------

TEST_F(OpenPgpTest, UifConfiguration) {
    EXPECT_EQ(0x6982, putData(0x00D6, hex("01 20")).sw);
    admin();
    EXPECT_EQ(0x9000, putData(0x00D6, hex("01 20")).sw);
    EXPECT_EQ("0120", toHex(getData(0x00D6).data));
    EXPECT_EQ(0x6A80, putData(0x00D7, hex("05 20")).sw);
    EXPECT_EQ(0x6A80, putData(0x00D7, hex("01")).sw);
    EXPECT_EQ(0x9000, putData(0x00D8, hex("02 20")).sw);
    EXPECT_EQ(0x6982, putData(0x00D8, hex("00 20")).sw);  // Fixed.
    EXPECT_EQ(0x9000, putData(0x00D8, hex("02 20")).sw);  // Same value OK.
    EXPECT_EQ(0x9000, putData(0x00D7, hex("04 20")).sw);
    EXPECT_EQ(0x6982, putData(0x00D7, hex("03 20")).sw);
    boot();
    EXPECT_EQ("0220", toHex(getData(0x00D8).data));
    EXPECT_EQ("0420", toHex(getData(0x00D7).data));
}

// ---- Life cycle -----------------------------------------------------------------

TEST_F(OpenPgpTest, TerminateNeedsAdminOrBlockedAdmin) {
    EXPECT_EQ(0x6982, cmd(0xE6, 0, 0).sw);
    for (int i = 0; i < 3; ++i) verify(0x83, "wrongpin");
    EXPECT_EQ(0x9000, cmd(0xE6, 0, 0).sw);
    EXPECT_EQ(0x6285, getData(0x006E).sw);
    EXPECT_EQ(0x6285, select().sw);
    EXPECT_EQ(0x9000, cmd(0x44, 0, 0).sw);
    EXPECT_EQ(0x9000, verify(0x83, "12345678"));
}

TEST_F(OpenPgpTest, FactoryResetWipesEverything) {
    admin();
    user();
    ASSERT_EQ(0x9000, putData(0x005B, bytesOf("Name")).sw);
    ASSERT_EQ(0x9000, putData(0x0102, {2}).sw);
    ASSERT_EQ(0x9000, putData(0x7F21, Bytes(100, 1)).sw);
    ASSERT_EQ(0x9000, putData(0x00D3, bytesOf("resetcode")).sw);
    ASSERT_EQ(0x9000, putData(0x00C1, attr::eddsa()).sw);
    ASSERT_EQ(0x9000, putData(0x00D6, hex("02 20")).sw);
    ASSERT_EQ(0x9000, putData(0x00C7, Bytes(20, 7)).sw);
    generate(0, KeyType::Ed25519);
    ASSERT_EQ(0x9000, cmd(0x24, 0x00, 0x81, bytesOf("123456" "999999")).sw);
    ASSERT_TRUE(env.se.exists(oid::kOpenPgpSig));

    ASSERT_EQ(0x9000, cmd(0xE6, 0, 0).sw);
    // Termination survives a power cycle.
    boot(0x6285);
    EXPECT_EQ(0x6285, getData(0x004F).sw);
    EXPECT_EQ(0x9000, cmd(0x44, 0, 0).sw);
    EXPECT_FALSE(env.se.exists(oid::kOpenPgpSig));
    EXPECT_TRUE(getData(0x005B).data.empty());
    EXPECT_TRUE(getData(0x0102).data.empty());
    EXPECT_TRUE(getData(0x7F21).data.empty());
    EXPECT_EQ("017f7f7f030003", toHex(getData(0x00C4).data));
    EXPECT_EQ("010800002000", toHex(getData(0x00C1).data));
    EXPECT_EQ("0020", toHex(getData(0x00D6).data));
    EXPECT_EQ(Bytes(60, 0), getData(0x00C5).data);
    EXPECT_EQ("010002000300", toHex(getData(0x00DE).data));
    EXPECT_EQ(0x9000, verify(0x81, "123456"));
    EXPECT_EQ(0x9000, verify(0x83, "12345678"));
    // ACTIVATE on an operational card is a no-op.
    EXPECT_EQ(0x9000, cmd(0x44, 0, 0).sw);
    EXPECT_EQ(0x9000, verify(0x83, "12345678"));
}

TEST_F(OpenPgpTest, BeginFailsOnCorruptedState) {
    ASSERT_EQ(Status::Ok, env.sealed.put("pgp/state", view(hex("01 02 03"))));
    openpgp::OpenPgpApplet other(env.se, env.sealed, touch, identity);
    EXPECT_EQ(Status::Corrupted, other.begin());
    ApduDispatcher d;
    d.add(&other);
    EXPECT_EQ(0x6985, transmit(d, apdu(0, 0xA4, 4, 0, hex("D2 76 00 01 24 01"))).sw);
}

TEST_F(OpenPgpTest, StorageFailuresReportMemoryError) {
    admin();
    env.storage.failPutAfter(1);
    EXPECT_EQ(0x6581, putData(0x005B, bytesOf("Name")).sw);
    env.storage.failPutAfter(1);
    EXPECT_EQ(0x6581, putData(0x00C7, Bytes(20, 1)).sw);
    EXPECT_EQ(Bytes(20, 0), getData(0x00C7).data);  // Unchanged in RAM too.
    env.storage.failPutAfter(1);
    EXPECT_EQ(0x6581, putData(0x00D6, hex("01 20")).sw);
    EXPECT_EQ("0020", toHex(getData(0x00D6).data));
    // A verify whose retry counter cannot be persisted fails safely.
    env.storage.failPutAfter(1);
    EXPECT_NE(0x9000, verify(0x81, "123456"));
    EXPECT_EQ(0x63C3, cmd(0x20, 0x00, 0x81).sw);
    env.storage.failPutAfter(1);
    EXPECT_EQ(0x6581, cmd(0xE6, 0, 0).sw);
    EXPECT_EQ(0x9000, getData(0x006E).sw);
}

}  // namespace
}  // namespace test
}  // namespace ahsm
