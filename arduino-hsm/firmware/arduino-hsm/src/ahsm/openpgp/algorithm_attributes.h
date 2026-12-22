// SPDX-License-Identifier: MIT
/**
 * @file algorithm_attributes.h
 * @brief OpenPGP card algorithm attributes (DOs C1, C2, C3 and FA).
 *
 * Implements the encoding of OpenPGP card specification 3.4.1, section
 * 4.4.3.9 "Algorithm Attributes":
 *
 *  - RSA:   01 || modulus bits (2) || public exponent bits (2) || import format (1)
 *  - ECDH:  12 || curve OID [|| FF]
 *  - ECDSA: 13 || curve OID [|| FF]
 *  - EdDSA: 16 || curve OID [|| FF]
 *
 * The trailing FF means "import format with public key"; it is accepted on
 * input and never produced. The curve OIDs are the DER content octets
 * (without tag and length), as in RFC 6637 and the GnuPG ECC extensions.
 *
 * Mapping to the secure element key types:
 *
 * | Attribute                  | KeyType              | Slots          |
 * |----------------------------|----------------------|----------------|
 * | RSA 2048/3072/4096         | Rsa2048/3072/4096    | SIG, DEC, AUT  |
 * | ECDSA/ECDH NIST P-256/384/521 | EcP256/384/521    | SIG, AUT / DEC |
 * | ECDSA/ECDH brainpoolP256/384/512r1 | EcBrainpool*  | SIG, AUT / DEC |
 * | ECDSA/ECDH secp256k1       | EcSecp256k1          | SIG, AUT / DEC |
 * | EdDSA Ed25519              | Ed25519              | SIG, AUT       |
 * | ECDH Curve25519 (cv25519)  | X25519               | DEC            |
 */
#pragma once

#include "../common/bytes.h"
#include "../common/status.h"
#include "../se/secure_element.h"

namespace ahsm {
namespace openpgp {

/** The three key slots of an OpenPGP card. */
enum class KeySlot : uint8_t {
    Sig = 0,  ///< Signature key (CRT B6, attributes C1).
    Dec = 1,  ///< Decryption key (CRT B8, attributes C2).
    Aut = 2,  ///< Authentication key (CRT A4, attributes C3).
};

/** Number of key slots. */
static const size_t kSlotCount = 3;

/** Algorithm identifiers (first byte of the attributes). */
static const uint8_t kAlgRsa = 0x01;
static const uint8_t kAlgEcdh = 0x12;
static const uint8_t kAlgEcdsa = 0x13;
static const uint8_t kAlgEddsa = 0x16;

/** Longest attribute value we store (algorithm + 10-byte OID + FF). */
static const size_t kMaxAttrLen = 16;

/** One algorithm attribute value (C1, C2 or C3). */
struct AlgorithmAttributes {
    uint8_t data[kMaxAttrLen] = {};
    size_t len = 0;
    ByteView view() const { return ByteView(data, len); }
};

/** @return the DER content octets of the OID of curve @p t (empty for RSA/None). */
ByteView curveOid(KeyType t);

/** @return the curve whose OID content octets are @p oid, or KeyType::None. */
KeyType curveFromOid(ByteView oid);

/**
 * Parse and validate attributes written to slot @p slot.
 *
 * Checks the structure, that the algorithm is allowed for the slot (ECDH and
 * cv25519 only for DEC, ECDSA and EdDSA only for SIG/AUT), the RSA modulus
 * size (2048, 3072 or 4096 bits), the exponent size (17 to 32 bits) and the
 * import format (0 to 3).
 *
 * @param[out] type the key type the attributes describe.
 * @return Ok, InvalidArgument (malformed or not allowed for the slot) or
 *         NotSupported (well-formed but unknown curve / modulus size).
 */
Status parseAttributes(ByteView attr, KeySlot slot, KeyType& type);

/**
 * Encode the canonical attributes for key type @p t in slot @p slot
 * (RSA: 32-bit exponent field, standard import format 00).
 * @return InvalidArgument when @p t cannot be used in @p slot.
 */
Status encodeAttributes(KeyType t, KeySlot slot, AlgorithmAttributes& out);

/** @return true when @p t may be used in @p slot (independent of the SE). */
bool slotAccepts(KeySlot slot, KeyType t);

}  // namespace openpgp
}  // namespace ahsm
