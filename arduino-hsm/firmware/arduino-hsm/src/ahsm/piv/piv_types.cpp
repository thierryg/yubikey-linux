// SPDX-License-Identifier: MIT
#include "piv_types.h"

namespace ahsm {
namespace piv {

KeyType keyTypeFromAlg(uint8_t alg) {
    switch (alg) {
        case kAlgRsa1024: return KeyType::Rsa1024;
        case kAlgRsa2048: return KeyType::Rsa2048;
        case kAlgRsa3072: return KeyType::Rsa3072;
        case kAlgRsa4096: return KeyType::Rsa4096;
        case kAlgEccP256: return KeyType::EcP256;
        case kAlgEccP384: return KeyType::EcP384;
        case kAlgEd25519: return KeyType::Ed25519;
        case kAlgX25519: return KeyType::X25519;
        default: return KeyType::None;
    }
}

uint8_t algFromKeyType(KeyType t) {
    switch (t) {
        case KeyType::Rsa1024: return kAlgRsa1024;
        case KeyType::Rsa2048: return kAlgRsa2048;
        case KeyType::Rsa3072: return kAlgRsa3072;
        case KeyType::Rsa4096: return kAlgRsa4096;
        case KeyType::EcP256: return kAlgEccP256;
        case KeyType::EcP384: return kAlgEccP384;
        case KeyType::Ed25519: return kAlgEd25519;
        case KeyType::X25519: return kAlgX25519;
        default: return 0;
    }
}

bool isMgmtAlg(uint8_t alg) { return mgmtKeyLength(alg) != 0; }

size_t mgmtKeyLength(uint8_t alg) {
    switch (alg) {
        case kAlg3Des: return 24;
        case kAlgAes128: return 16;
        case kAlgAes192: return 24;
        case kAlgAes256: return 32;
        default: return 0;
    }
}

int slotIndex(uint8_t slot) {
    switch (slot) {
        case kSlotAuth: return 0;
        case kSlotSign: return 1;
        case kSlotKeyMgmt: return 2;
        case kSlotCardAuth: return 3;
        case kSlotAttest: return 24;
        default: break;
    }
    if (slot >= kSlotRetiredFirst && slot <= kSlotRetiredLast) {
        return 4 + (slot - kSlotRetiredFirst);
    }
    return -1;
}

uint8_t slotFromIndex(size_t i) {
    static const uint8_t kFixed[4] = {kSlotAuth, kSlotSign, kSlotKeyMgmt, kSlotCardAuth};
    if (i < 4) return kFixed[i];
    if (i < 24) return static_cast<uint8_t>(kSlotRetiredFirst + (i - 4));
    return kSlotAttest;
}

uint32_t certObjectForSlot(uint8_t slot) {
    switch (slot) {
        case kSlotAuth: return kObjCertAuth;
        case kSlotSign: return kObjCertSign;
        case kSlotKeyMgmt: return kObjCertKeyMgmt;
        case kSlotCardAuth: return kObjCertCardAuth;
        case kSlotAttest: return kObjAttestCert;
        default: break;
    }
    if (slot >= kSlotRetiredFirst && slot <= kSlotRetiredLast) {
        return kObjRetiredFirst + (slot - kSlotRetiredFirst);
    }
    return 0;
}

uint8_t defaultPinPolicy(uint8_t slot) {
    switch (slot) {
        case kSlotSign: return kPinPolicyAlways;
        case kSlotCardAuth:
        case kSlotAttest: return kPinPolicyNever;
        default: return kPinPolicyOnce;
    }
}

bool isValidObjectTag(uint32_t tag) {
    if (tag == kObjDiscovery || tag == kObjBitGroup) return true;
    if (tag >= 0x5FC101 && tag <= 0x5FC123) return true;
    return (tag & 0xFFFF00u) == 0x5FFF00u;
}

bool isPinProtectedObject(uint32_t tag) {
    return tag == kObjFingerprints || tag == kObjFacial || tag == kObjPrinted || tag == kObjIris;
}

}  // namespace piv
}  // namespace ahsm
