// SPDX-License-Identifier: MIT
#include "secure_element.h"

namespace ahsm {

bool isWeierstrass(KeyType t) {
    switch (t) {
        case KeyType::EcP256:
        case KeyType::EcP384:
        case KeyType::EcP521:
        case KeyType::EcSecp256k1:
        case KeyType::EcBrainpoolP256r1:
        case KeyType::EcBrainpoolP384r1:
        case KeyType::EcBrainpoolP512r1:
            return true;
        default:
            return false;
    }
}

bool isRsa(KeyType t) {
    return t == KeyType::Rsa1024 || t == KeyType::Rsa2048 || t == KeyType::Rsa3072 || t == KeyType::Rsa4096;
}

size_t keySizeBytes(KeyType t) {
    switch (t) {
        case KeyType::EcP256:
        case KeyType::EcSecp256k1:
        case KeyType::EcBrainpoolP256r1:
        case KeyType::Ed25519:
        case KeyType::X25519:
        case KeyType::HmacKey:
            return 32;
        case KeyType::EcP384:
        case KeyType::EcBrainpoolP384r1:
            return 48;
        case KeyType::EcBrainpoolP512r1:
            return 64;
        case KeyType::EcP521:
            return 66;
        case KeyType::Rsa1024:
            return 128;
        case KeyType::Rsa2048:
            return 256;
        case KeyType::Rsa3072:
            return 384;
        case KeyType::Rsa4096:
            return 512;
        case KeyType::None:
            break;
    }
    return 0;
}

const char* keyTypeName(KeyType t) {
    switch (t) {
        case KeyType::None: return "none";
        case KeyType::EcP256: return "p256";
        case KeyType::EcP384: return "p384";
        case KeyType::EcP521: return "p521";
        case KeyType::EcSecp256k1: return "secp256k1";
        case KeyType::EcBrainpoolP256r1: return "brainpoolP256r1";
        case KeyType::EcBrainpoolP384r1: return "brainpoolP384r1";
        case KeyType::EcBrainpoolP512r1: return "brainpoolP512r1";
        case KeyType::Ed25519: return "ed25519";
        case KeyType::X25519: return "x25519";
        case KeyType::Rsa1024: return "rsa1024";
        case KeyType::Rsa2048: return "rsa2048";
        case KeyType::Rsa3072: return "rsa3072";
        case KeyType::Rsa4096: return "rsa4096";
        case KeyType::HmacKey: return "hmac";
    }
    return "unknown";
}

}  // namespace ahsm
