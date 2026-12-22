// SPDX-License-Identifier: MIT
/**
 * @file test_openpgp_parsers.cpp
 * @brief Algorithm attributes and private key template parsing.
 */
#include "ahsm/openpgp/algorithm_attributes.h"
#include "ahsm/openpgp/key_import.h"
#include "test_openpgp_fixture.h"

namespace ahsm {
namespace test {
namespace {

using openpgp::KeySlot;

TEST(OpenPgpAttributes, RsaSizes) {
    KeyType t;
    EXPECT_EQ(Status::Ok, openpgp::parseAttributes(view(attr::rsa(2048)), KeySlot::Sig, t));
    EXPECT_EQ(KeyType::Rsa2048, t);
    EXPECT_EQ(Status::Ok, openpgp::parseAttributes(view(attr::rsa(3072)), KeySlot::Dec, t));
    EXPECT_EQ(KeyType::Rsa3072, t);
    EXPECT_EQ(Status::Ok, openpgp::parseAttributes(view(attr::rsa(4096)), KeySlot::Aut, t));
    EXPECT_EQ(KeyType::Rsa4096, t);
    // Five-byte form (no import format byte) and a 17-bit exponent field.
    EXPECT_EQ(Status::Ok, openpgp::parseAttributes(view(hex("01 08 00 00 11")), KeySlot::Sig, t));
    EXPECT_EQ(Status::NotSupported, openpgp::parseAttributes(view(attr::rsa(1024)), KeySlot::Sig, t));
    EXPECT_EQ(Status::NotSupported, openpgp::parseAttributes(view(attr::rsa(2047)), KeySlot::Sig, t));
    EXPECT_EQ(Status::InvalidArgument, openpgp::parseAttributes(view(hex("01 08 00 00 10 00")), KeySlot::Sig, t));
    EXPECT_EQ(Status::InvalidArgument, openpgp::parseAttributes(view(hex("01 08 00 00 20 04")), KeySlot::Sig, t));
    EXPECT_EQ(Status::InvalidArgument, openpgp::parseAttributes(view(hex("01 08 00")), KeySlot::Sig, t));
}

TEST(OpenPgpAttributes, CurvesPerSlot) {
    const KeyType weier[] = {KeyType::EcP256,           KeyType::EcP384,           KeyType::EcP521,
                             KeyType::EcSecp256k1,      KeyType::EcBrainpoolP256r1, KeyType::EcBrainpoolP384r1,
                             KeyType::EcBrainpoolP512r1};
    for (KeyType w : weier) {
        KeyType t;
        EXPECT_EQ(Status::Ok, openpgp::parseAttributes(view(attr::ecdsa(w)), KeySlot::Sig, t)) << keyTypeName(w);
        EXPECT_EQ(w, t);
        EXPECT_EQ(Status::Ok, openpgp::parseAttributes(view(attr::ecdsa(w)), KeySlot::Aut, t));
        EXPECT_EQ(Status::Ok, openpgp::parseAttributes(view(attr::ecdh(w)), KeySlot::Dec, t));
        EXPECT_EQ(Status::InvalidArgument, openpgp::parseAttributes(view(attr::ecdsa(w)), KeySlot::Dec, t));
        EXPECT_EQ(Status::InvalidArgument, openpgp::parseAttributes(view(attr::ecdh(w)), KeySlot::Sig, t));
        // Trailing FF (import with public key) is accepted.
        EXPECT_EQ(Status::Ok, openpgp::parseAttributes(view(cat(attr::ecdsa(w), {0xFF})), KeySlot::Sig, t));
        EXPECT_EQ(w, t);
    }
    KeyType t;
    EXPECT_EQ(Status::Ok, openpgp::parseAttributes(view(attr::eddsa()), KeySlot::Sig, t));
    EXPECT_EQ(KeyType::Ed25519, t);
    EXPECT_EQ(Status::InvalidArgument, openpgp::parseAttributes(view(attr::eddsa()), KeySlot::Dec, t));
    EXPECT_EQ(Status::Ok, openpgp::parseAttributes(view(attr::ecdh(KeyType::X25519)), KeySlot::Dec, t));
    EXPECT_EQ(KeyType::X25519, t);
    EXPECT_EQ(Status::InvalidArgument,
              openpgp::parseAttributes(view(cat({0x13}, attr::oid(KeyType::X25519))), KeySlot::Sig, t));
    EXPECT_EQ(Status::InvalidArgument,
              openpgp::parseAttributes(view(cat({0x16}, attr::oid(KeyType::EcP256))), KeySlot::Sig, t));
    // Ed448 OID: unknown curve.
    EXPECT_EQ(Status::NotSupported, openpgp::parseAttributes(view(hex("16 2B 65 71")), KeySlot::Sig, t));
    EXPECT_EQ(Status::InvalidArgument, openpgp::parseAttributes(view(hex("13")), KeySlot::Sig, t));
    EXPECT_EQ(Status::InvalidArgument, openpgp::parseAttributes(view(hex("13 FF")), KeySlot::Sig, t));
    EXPECT_EQ(Status::InvalidArgument, openpgp::parseAttributes(view(hex("22 2A 86 48")), KeySlot::Sig, t));
    EXPECT_EQ(Status::InvalidArgument, openpgp::parseAttributes(ByteView(), KeySlot::Sig, t));
    EXPECT_EQ(Status::InvalidArgument,
              openpgp::parseAttributes(view(Bytes(17, 0x13)), KeySlot::Sig, t));
}

TEST(OpenPgpAttributes, EncodeRoundTrip) {
    const KeyType all[] = {KeyType::Rsa2048, KeyType::Rsa4096, KeyType::EcP256, KeyType::EcP521,
                           KeyType::EcSecp256k1, KeyType::EcBrainpoolP512r1, KeyType::Ed25519, KeyType::X25519};
    for (KeyType kt : all) {
        for (int s = 0; s < 3; ++s) {
            KeySlot slot = static_cast<KeySlot>(s);
            openpgp::AlgorithmAttributes a;
            Status st = openpgp::encodeAttributes(kt, slot, a);
            if (!openpgp::slotAccepts(slot, kt)) {
                EXPECT_EQ(Status::InvalidArgument, st);
                continue;
            }
            ASSERT_EQ(Status::Ok, st);
            KeyType back;
            ASSERT_EQ(Status::Ok, openpgp::parseAttributes(a.view(), slot, back)) << keyTypeName(kt) << s;
            EXPECT_EQ(kt, back);
            EXPECT_EQ(toHex(attr::forSlot(kt, s)), toHex(a.view()));
        }
    }
    EXPECT_EQ(KeyType::None, openpgp::curveFromOid(view(hex("2A 03"))));
    EXPECT_TRUE(openpgp::curveOid(KeyType::Rsa2048).empty());
}

TEST(OpenPgpKeyImport, ParsesRsaTemplate) {
    Bytes list = hex("91 03 92 81 80 93 81 80");
    Bytes values = cat(cat(hex("01 00 01"), Bytes(128, 0xAA)), Bytes(128, 0xBB));
    Bytes data = tlv(0x4D, cat(cat(crt(1), tlv(0x7F48, list)), tlv(0x5F48, values)));
    openpgp::KeyImportParts parts;
    ASSERT_EQ(Status::Ok, openpgp::parseKeyImport(view(data), parts));
    EXPECT_EQ(KeySlot::Dec, parts.slot);
    EXPECT_EQ("010001", toHex(parts.e()));
    EXPECT_EQ(128u, parts.p().size());
    EXPECT_EQ(0xBB, parts.q()[0]);
    EXPECT_TRUE(parts.n().empty());
}

TEST(OpenPgpKeyImport, ParsesEccTemplateWithKeyReference) {
    Bytes data = tlv(0x4D, cat(cat(hex("A4 03 84 01 03"), tlv(0x7F48, hex("92 20 99 41"))),
                               tlv(0x5F48, cat(Bytes(32, 1), Bytes(65, 4)))));
    openpgp::KeyImportParts parts;
    ASSERT_EQ(Status::Ok, openpgp::parseKeyImport(view(data), parts));
    EXPECT_EQ(KeySlot::Aut, parts.slot);
    EXPECT_EQ(32u, parts.ecPrivate().size());
    EXPECT_EQ(65u, parts.ecPublic().size());
}

TEST(OpenPgpKeyImport, RejectsMalformed) {
    openpgp::KeyImportParts parts;
    auto bad = [&](const Bytes& d) { return openpgp::parseKeyImport(view(d), parts); };
    Bytes tmpl = tlv(0x7F48, hex("92 02"));
    Bytes vals = tlv(0x5F48, hex("01 02"));
    EXPECT_EQ(Status::Ok, bad(tlv(0x4D, cat(cat(crt(0), tmpl), vals))));
    // Wrong outer tag, trailing bytes, unknown CRT, wrong key reference.
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4E, cat(cat(crt(0), tmpl), vals))));
    EXPECT_EQ(Status::InvalidArgument, bad(cat(tlv(0x4D, cat(cat(crt(0), tmpl), vals)), {0x00})));
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4D, cat(cat(hex("B7 00"), tmpl), vals))));
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4D, cat(cat(hex("B6 03 84 01 02"), tmpl), vals))));
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4D, cat(cat(hex("B6 02 85 00"), tmpl), vals))));
    // Lengths do not add up (short and long), missing parts, duplicate tags.
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4D, cat(cat(crt(0), tlv(0x7F48, hex("92 03"))), vals))));
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4D, cat(cat(crt(0), tlv(0x7F48, hex("92 01"))), vals))));
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4D, cat(crt(0), tmpl))));
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4D, cat(cat(crt(0), vals), tmpl))));
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4D, cat(cat(crt(0), tlv(0x7F48, hex("92 01 92 01"))), vals))));
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4D, cat(cat(crt(0), tlv(0x7F48, hex("92 85"))), vals))));
    EXPECT_EQ(Status::InvalidArgument, bad(tlv(0x4D, cat(cat(crt(0), tlv(0x7F48, hex("92"))), vals))));
    EXPECT_EQ(Status::InvalidArgument, bad(hex("4D 05 B6 00")));
    EXPECT_EQ(Status::InvalidArgument, bad({}));
    // Unknown tags consume their share and are ignored.
    EXPECT_EQ(Status::Ok, bad(tlv(0x4D, cat(cat(crt(0), tlv(0x7F48, hex("5F01 01 92 01"))), vals))));
}

TEST(OpenPgpKeyImport, ParseCrt) {
    KeySlot slot;
    size_t used = 0;
    EXPECT_EQ(Status::Ok, openpgp::parseCrt(view(hex("B8 00")), slot, used));
    EXPECT_EQ(KeySlot::Dec, slot);
    EXPECT_EQ(2u, used);
    EXPECT_EQ(Status::Ok, openpgp::parseCrt(view(hex("B6 03 84 01 01 FF")), slot, used));
    EXPECT_EQ(KeySlot::Sig, slot);
    EXPECT_EQ(5u, used);
    EXPECT_EQ(Status::InvalidArgument, openpgp::parseCrt(view(hex("B6")), slot, used));
    EXPECT_EQ(Status::InvalidArgument, openpgp::parseCrt(view(hex("B6 03 84 02 01")), slot, used));
}

}  // namespace
}  // namespace test
}  // namespace ahsm
