// SPDX-License-Identifier: MIT
// PIV applet: SELECT, GET VERSION/SERIAL, data objects (GET/PUT DATA).
#include "test_piv_helpers.h"

namespace ahsm {
namespace test {
namespace {

TEST_F(PivTest, SelectReturnsApplicationPropertyTemplate) {
    RApdu r = select();
    ASSERT_EQ(0x9000, r.sw);
    bool found = false;
    Bytes apt = findTlv(r.data, 0x61, &found);
    ASSERT_TRUE(found);
    EXPECT_EQ(hex("000010000100"), findTlv(apt, 0x4F));
    EXPECT_EQ(hex("A000000308"), findTlv(findTlv(apt, 0x79), 0x4F));
    Bytes ac = findTlv(apt, 0xAC);
    // Every advertised asymmetric algorithm, then the management key ones.
    TlvReader tr(view(ac));
    Tlv t;
    std::vector<uint8_t> algs;
    while (tr.next(t)) {
        if (t.tag == 0x80) algs.push_back(t.value[0]);
    }
    for (uint8_t a : std::vector<uint8_t>{0x07, 0x11, 0x14, 0xE0, 0xE1, 0x03, 0x0A}) {
        EXPECT_NE(algs.end(), std::find(algs.begin(), algs.end(), a)) << std::hex << int(a);
    }
}

TEST_F(PivTest, PartialAidSelects) {
    RApdu r = transmit(d, apdu(0x00, 0xA4, 0x04, 0x00, hex("A000000308")));
    EXPECT_EQ(0x9000, r.sw);
}

TEST_F(PivTest, VersionReportsProtocolLevel) {
    RApdu r = send(0xFD, 0, 0);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(Bytes(kPivReportedVersion, kPivReportedVersion + 3), r.data);
}

TEST_F(PivTest, SerialIsBigEndian) {
    RApdu r = send(0xF8, 0, 0);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(hex("00BC614E"), r.data);  // 12345678
}

TEST_F(PivTest, UnknownInstructionAndClass) {
    EXPECT_EQ(0x6D00, send(0x99, 0, 0).sw);
    EXPECT_EQ(0x6E00, send(0xFD, 0, 0, {}, -1, 0x80).sw);
}

TEST_F(PivTest, DiscoveryObject) {
    RApdu r = getObject(0x7E);
    ASSERT_EQ(0x9000, r.sw);
    // Byte-exact with SP 800-73-4 Part 1 Table 18 and the YubiKey.
    EXPECT_EQ(hex("7E124F0BA0000003080000100001005F2F024000"), r.data);
}

TEST_F(PivTest, DiscoveryIsReadOnly) {
    ASSERT_EQ(0x9000, authenticate());
    EXPECT_EQ(0x6A80, send(0xDB, 0x3F, 0xFF, tlv(0x7E, hex("4F0BA000000308000010000100"))).sw);
}

TEST_F(PivTest, SynthesizedChuidAndCcc) {
    RApdu r = getObject(0x5FC102);
    ASSERT_EQ(0x9000, r.sw);
    Bytes chuid = findTlv(r.data, 0x53);
    EXPECT_EQ(hex("d4e739da739ced39ce739d836858210842108421c84210c3eb"), findTlv(chuid, 0x30));
    Bytes guid = findTlv(chuid, 0x34);
    ASSERT_EQ(16u, guid.size());
    EXPECT_EQ(Bytes({'2', '0', '3', '0', '0', '1', '0', '1'}), findTlv(chuid, 0x35));
    bool sig = false;
    findTlv(chuid, 0x3E, &sig);
    EXPECT_TRUE(sig);
    // Stable across power cycles.
    reboot();
    EXPECT_EQ(guid, findTlv(findTlv(getObject(0x5FC102).data, 0x53), 0x34));

    RApdu c = getObject(0x5FC107);
    ASSERT_EQ(0x9000, c.sw);
    Bytes ccc = findTlv(c.data, 0x53);
    Bytes cardId = findTlv(ccc, 0xF0);
    ASSERT_EQ(21u, cardId.size());
    EXPECT_EQ(hex("A000000116FF02"), Bytes(cardId.begin(), cardId.begin() + 7));
    EXPECT_EQ(hex("21"), findTlv(ccc, 0xF1));
}

TEST_F(PivTest, StoredChuidOverridesSynthesized) {
    ASSERT_EQ(0x9000, authenticate());
    Bytes chuid = cat(tlv(0x30, Bytes(25, 0x11)), tlv(0x34, Bytes(16, 0x22)));
    ASSERT_EQ(0x9000, putObject(0x5FC102, chuid));
    EXPECT_EQ(chuid, findTlv(getObject(0x5FC102).data, 0x53));
}

TEST_F(PivTest, MissingObjectIsNotFound) {
    EXPECT_EQ(0x6A82, getObject(0x5FC105).sw);
    EXPECT_EQ(0x6A82, getObject(0x5FC10C).sw);
    EXPECT_EQ(0x6A82, getObject(0x123456).sw);  // Not a PIV object.
}

TEST_F(PivTest, GetDataRejectsBadParameters) {
    EXPECT_EQ(0x6A86, send(0xCB, 0x00, 0x00, tlv(0x5C, hex("5FC105"))).sw);
    EXPECT_EQ(0x6A80, send(0xCB, 0x3F, 0xFF, tlv(0x5D, hex("5FC105"))).sw);
    EXPECT_EQ(0x6A80, send(0xCB, 0x3F, 0xFF, hex("5C04")).sw);                // Truncated.
    EXPECT_EQ(0x6A80, send(0xCB, 0x3F, 0xFF, tlv(0x5C, hex("5FC1050102"))).sw);  // 5-byte id.
    EXPECT_EQ(0x6A80, send(0xCB, 0x3F, 0xFF, tlv(0x5C)).sw);
}

TEST_F(PivTest, PutDataRequiresManagementKey) {
    EXPECT_EQ(0x6982, putObject(0x5FC105, hex("700130")));
    EXPECT_EQ(0x6A82, getObject(0x5FC105).sw);
}

TEST_F(PivTest, PutGetSmallObject) {
    ASSERT_EQ(0x9000, authenticate());
    Bytes value = cat(tlv(0x70, hex("3003020100")), cat(tlv(0x71, hex("00")), tlv(0xFE)));
    ASSERT_EQ(0x9000, putObject(0x5FC105, value));
    RApdu r = getObject(0x5FC105);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(tlv(0x53, value), r.data);
}

TEST_F(PivTest, LargeCertificateUsesCommandAndResponseChaining) {
    ASSERT_EQ(0x9000, authenticate());
    Bytes cert(3000);
    for (size_t i = 0; i < cert.size(); ++i) cert[i] = static_cast<uint8_t>(i * 7);
    Bytes value = cat(tlv(0x70, cert), cat(tlv(0x71, hex("00")), tlv(0xFE)));
    ASSERT_LE(value.size(), 3052u);
    ASSERT_EQ(0x9000, putObject(0x5FC10A, value));
    // Short APDU: the response comes back in 256-byte pieces via 61xx.
    RApdu r = getObject(0x5FC10A);
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(tlv(0x53, value), r.data);
    // Extended APDU with Le=0 gets everything at once.
    std::vector<uint8_t> buf(70000);
    Bytes cmd = apdu(0x00, 0xCB, 0x3F, 0xFF, tlv(0x5C, hex("5FC10A")), 65536);
    size_t n = d.transmit(view(cmd), buf.data(), buf.size());
    ASSERT_EQ(tlv(0x53, value).size() + 2, n);
    EXPECT_EQ(0x90, buf[n - 2]);
}

TEST_F(PivTest, ExtendedLengthPutData) {
    ASSERT_EQ(0x9000, authenticate());
    Bytes value(2000, 0x5A);
    RApdu r = send(0xDB, 0x3F, 0xFF, cat(tlv(0x5C, hex("5FC10D")), tlv(0x53, value)));
    ASSERT_EQ(0x9000, r.sw);
    EXPECT_EQ(tlv(0x53, value), getObject(0x5FC10D).data);
}

TEST_F(PivTest, ObjectSizeLimit) {
    ASSERT_EQ(0x9000, authenticate());
    EXPECT_EQ(0x9000, putObject(0x5FC10B, Bytes(3052, 1)));
    EXPECT_EQ(0x6A84, putObject(0x5FC10B, Bytes(3053, 1)));
}

TEST_F(PivTest, EmptyObjectDeletes) {
    ASSERT_EQ(0x9000, authenticate());
    ASSERT_EQ(0x9000, putObject(0x5FC101, hex("700100")));
    ASSERT_EQ(0x9000, getObject(0x5FC101).sw);
    ASSERT_EQ(0x9000, putObject(0x5FC101, {}));
    EXPECT_EQ(0x6A82, getObject(0x5FC101).sw);
    EXPECT_EQ(0x9000, putObject(0x5FC101, {}));  // Deleting twice is fine.
}

TEST_F(PivTest, PutDataMalformed) {
    ASSERT_EQ(0x9000, authenticate());
    EXPECT_EQ(0x6A80, send(0xDB, 0x3F, 0xFF, tlv(0x5C, hex("5FC105"))).sw);  // No 53.
    EXPECT_EQ(0x6A80, send(0xDB, 0x3F, 0xFF, tlv(0x53, hex("00"))).sw);       // No 5C.
    EXPECT_EQ(0x6A80, send(0xDB, 0x3F, 0xFF, cat(tlv(0x5C, hex("123456")), tlv(0x53, hex("00")))).sw);
    EXPECT_EQ(0x6A80, send(0xDB, 0x3F, 0xFF, hex("5C035FC1055382FFFF")).sw);  // Length overrun.
    EXPECT_EQ(0x6A80,
              send(0xDB, 0x3F, 0xFF, cat(cat(tlv(0x5C, hex("5FC105")), tlv(0x53, hex("00"))), hex("00"))).sw);
    EXPECT_EQ(0x6A86, send(0xDB, 0x00, 0x00, cat(tlv(0x5C, hex("5FC105")), tlv(0x53, hex("00")))).sw);
}

TEST_F(PivTest, PinProtectedObjectsNeedPinAndAreSealed) {
    ASSERT_EQ(0x9000, authenticate());
    Bytes printed = tlv(0x88, tlv(0x89, Bytes(24, 0x42)));  // ykman PIN-protected mgmt key layout.
    ASSERT_EQ(0x9000, putObject(0x5FC109, printed));
    EXPECT_EQ(0x6982, getObject(0x5FC109).sw);
    ASSERT_EQ(0x9000, verifyPin("123456"));
    EXPECT_EQ(printed, findTlv(getObject(0x5FC109).data, 0x53));
    // Stored encrypted: the raw flash record does not contain the key.
    uint8_t raw[kMaxStorageValue];
    size_t len = 0;
    ASSERT_EQ(Status::Ok, env.storage.get("piv/o/5fc109", raw, sizeof raw, len));
    Bytes rec(raw, raw + len);
    EXPECT_EQ(rec.end(), std::search(rec.begin(), rec.end(), printed.begin(), printed.end()));
}

TEST_F(PivTest, AdminDataAndBitGroup) {
    ASSERT_EQ(0x9000, authenticate());
    Bytes admin = tlv(0x80, tlv(0x81, hex("01")));
    ASSERT_EQ(0x9000, putObject(0x5FFF00, admin));
    EXPECT_EQ(admin, findTlv(getObject(0x5FFF00).data, 0x53));

    Bytes bit = tlv(0x7F61, tlv(0x02, hex("01")));
    ASSERT_EQ(0x9000, send(0xDB, 0x3F, 0xFF, bit).sw);
    EXPECT_EQ(bit, getObject(0x7F61).data);
}

TEST_F(PivTest, ObjectsPersistAcrossReboot) {
    ASSERT_EQ(0x9000, authenticate());
    ASSERT_EQ(0x9000, putObject(0x5FC10A, hex("7003010203")));
    reboot();
    EXPECT_EQ(tlv(0x53, hex("7003010203")), getObject(0x5FC10A).data);
}

TEST_F(PivTest, StorageFailureOnPutData) {
    ASSERT_EQ(0x9000, authenticate());
    env.storage.failPutAfter(1);
    EXPECT_NE(0x9000, putObject(0x5FC10A, hex("7003010203")));
    env.storage.failPutAfter(0);
    EXPECT_EQ(0x6A82, getObject(0x5FC10A).sw);
}

TEST_F(PivTest, AttestationCertificateObjectExistsAtFirstBoot) {
    RApdu r = getObject(0x5FFF01);
    ASSERT_EQ(0x9000, r.sw);
    Bytes obj = findTlv(r.data, 0x53);
    Bytes cert = findTlv(obj, 0x70);  // Standard PIV certificate object layout.
    ASSERT_GT(cert.size(), 100u);
    EXPECT_EQ(0x30, cert[0]);
    EXPECT_EQ(hex("00"), findTlv(obj, 0x71));
}

}  // namespace
}  // namespace test
}  // namespace ahsm
