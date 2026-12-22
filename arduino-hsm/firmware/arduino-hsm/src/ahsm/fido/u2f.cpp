// SPDX-License-Identifier: MIT
#include "u2f.h"

#include "../apdu/apdu.h"

namespace ahsm {
namespace fido {

namespace {

const uint8_t kInsRegister = 0x01;
const uint8_t kInsAuthenticate = 0x02;
const uint8_t kInsVersion = 0x03;

const uint8_t kCheckOnly = 0x07;
const uint8_t kEnforceUp = 0x03;
const uint8_t kDontEnforceUp = 0x08;

}  // namespace

U2f::U2f(ISecureElement& se, CredentialStore& creds, Attestation& attestation, TouchGate& touch)
    : se_(se), creds_(creds), attestation_(attestation), touch_(touch), scratch_(), record_() {}

size_t U2f::process(ByteView raw, uint8_t* out, size_t cap) {
    if (cap < 2) return 0;
    ByteWriter w(out, cap - 2);
    uint16_t sw;
    Apdu apdu;
    if (parseApdu(raw, apdu) != Status::Ok) {
        sw = sw::kWrongLength;
    } else if (apdu.cla != 0x00) {
        sw = sw::kClaNotSupported;
    } else if (apdu.ins == kInsRegister) {
        sw = doRegister(apdu.data, w);
    } else if (apdu.ins == kInsAuthenticate) {
        sw = doAuthenticate(apdu.p1, apdu.data, w);
    } else if (apdu.ins == kInsVersion) {
        sw = apdu.data.empty() ? (w.bytes(ByteView::fromString("U2F_V2")), sw::kOk) : sw::kWrongLength;
    } else {
        sw = sw::kInsNotSupported;
    }
    if (sw == sw::kOk && !w.ok()) sw = sw::kUnknown;
    size_t n = sw == sw::kOk ? w.size() : 0;
    if (sw != sw::kOk) secureZero(out, w.size());
    storeBe16(out + n, sw);
    return n + 2;
}

uint16_t U2f::doRegister(ByteView data, ByteWriter& w) {
    if (data.size() != 64) return sw::kWrongLength;
    ByteView challenge = data.sub(0, 32);
    ByteView application = data.sub(32, 32);

    Status s = touch_.require(kU2fTouchTimeoutMs);
    if (s != Status::Ok) return sw::kConditionsNotSatisfied;

    CredentialInfo info;
    uint8_t kh[credid::kMaxSize];
    size_t khLen = 0;
    PublicKey pub;
    if (creds_.createNonResident(CredAlg::Es256, credprotect::kUvOptional, ByteView(), info) != Status::Ok) {
        return sw::kUnknown;
    }
    info.flags = credid::kU2f;
    if (creds_.wrap(info, application, kh, khLen) != Status::Ok || creds_.publicKey(info, pub) != Status::Ok ||
        pub.keyLen != 65) {
        return sw::kUnknown;
    }

    // Signed data: 00 || application || challenge || key handle || public key.
    ByteWriter m(scratch_, sizeof scratch_);
    m.u8(0x00);
    m.bytes(application);
    m.bytes(challenge);
    m.bytes(kh, khLen);
    m.bytes(pub.key, 65);
    uint8_t sig[80];
    size_t sigLen = sizeof sig;
    if (!m.ok() || attestation_.sign(m.view(), sig, sigLen) != Status::Ok) return sw::kUnknown;

    w.u8(0x05);
    w.bytes(pub.key, 65);
    w.u8(static_cast<uint8_t>(khLen));
    w.bytes(kh, khLen);
    w.bytes(attestation_.certificate());
    w.bytes(sig, sigLen);
    return sw::kOk;
}

uint16_t U2f::doAuthenticate(uint8_t p1, ByteView data, ByteWriter& w) {
    if (p1 != kCheckOnly && p1 != kEnforceUp && p1 != kDontEnforceUp) return sw::kIncorrectP1P2;
    if (data.size() < 65 || data.size() != 65u + data[64]) return sw::kWrongLength;
    ByteView challenge = data.sub(0, 32);
    ByteView application = data.sub(32, 32);
    ByteView kh = data.sub(65, data[64]);

    CredentialInfo info;
    Status s = creds_.unwrap(kh, application, info);
    if (s != Status::Ok) return s == Status::NotFound || s == Status::Corrupted ? sw::kIncorrectData : sw::kUnknown;
    if (info.alg != CredAlg::Es256 || info.credProtect == credprotect::kUvRequired) return sw::kIncorrectData;
    if (info.resident() &&
        (creds_.loadResident(info.slot, record_) != Status::Ok || record_.credId.view() != kh)) {
        return sw::kIncorrectData;
    }
    if (p1 == kCheckOnly) return sw::kConditionsNotSatisfied;  // "Key handle is valid" (U2F §5.1).

    uint8_t flagsByte = 0;
    if (p1 == kEnforceUp) {
        if (touch_.require(kU2fTouchTimeoutMs) != Status::Ok) return sw::kConditionsNotSatisfied;
        flagsByte = 0x01;
    }
    uint32_t counter = 0;
    if (se_.counterIncrement(oid::kFidoCounter, counter) != Status::Ok) return sw::kUnknown;

    // Signed data: application || flags || counter || challenge.
    ByteWriter m(scratch_, sizeof scratch_);
    m.bytes(application);
    m.u8(flagsByte);
    m.u32(counter);
    m.bytes(challenge);
    uint8_t sig[80];
    size_t sigLen = sizeof sig;
    if (!m.ok() || creds_.sign(info, m.view(), sig, sigLen) != Status::Ok) return sw::kUnknown;

    w.u8(flagsByte);
    w.u32(counter);
    w.bytes(sig, sigLen);
    return sw::kOk;
}

}  // namespace fido
}  // namespace ahsm
