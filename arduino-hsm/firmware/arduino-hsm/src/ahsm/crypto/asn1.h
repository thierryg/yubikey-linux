// SPDX-License-Identifier: MIT
/**
 * @file asn1.h
 * @brief Signature and padding helpers around the secure element.
 *
 *  - ECDSA signature conversion between DER and raw r || s.
 *  - PKCS#1 v1.5 padding (RFC 8017) for RSA signatures (type 1) and
 *    unpadding of RSA decryptions (type 2), used with
 *    ISecureElement::rsaPrivate().
 *  - DigestInfo prefixes for RSA signatures.
 */
#pragma once

#include "../common/bytes.h"
#include "../common/status.h"
#include "hash.h"

namespace ahsm {

/** Convert raw r || s (each @p n bytes) to DER. @p derLen is in/out. */
Status ecdsaRawToDer(ByteView raw, uint8_t* der, size_t& derLen);

/** Convert a DER ECDSA signature to raw r || s with @p n bytes each. */
Status ecdsaDerToRaw(ByteView der, size_t n, uint8_t* raw);

/** DigestInfo DER prefix for @p a (the hash follows the prefix). */
ByteView digestInfoPrefix(HashAlg a);

/**
 * Build EMSA-PKCS1-v1_5 block 00 01 FF..FF 00 || payload into @p out of
 * size @p modulusLen. payload is usually DigestInfo || hash.
 */
Status pkcs1Type1Pad(ByteView payload, uint8_t* out, size_t modulusLen);

/**
 * Remove PKCS#1 v1.5 type 2 padding (00 02 PS 00 M) from a decrypted block.
 * Constant-time with respect to the padding check.
 * @param[out] msg view into @p block.
 */
Status pkcs1Type2Unpad(ByteView block, ByteView& msg);

}  // namespace ahsm
