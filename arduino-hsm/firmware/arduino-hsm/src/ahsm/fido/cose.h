// SPDX-License-Identifier: MIT
/**
 * @file cose.h
 * @brief COSE_Key encoding of public keys (RFC 8152 §13, WebAuthn §6.5.1.1).
 *
 *  - EC2 P-256 (ES256 credential, alg -7; key agreement, alg -25):
 *    {1: 2, 3: alg, -1: 1, -2: x, -3: y}
 *  - OKP Ed25519 (EdDSA credential, alg -8): {1: 1, 3: -8, -1: 6, -2: x}
 */
#pragma once

#include "../se/secure_element.h"
#include "cbor.h"

namespace ahsm {
namespace fido {

/**
 * Write @p pub as a COSE_Key with algorithm @p alg.
 * @return InvalidArgument for unsupported key types, BufferTooSmall on overflow.
 */
Status writeCoseKey(CborWriter& w, const PublicKey& pub, int64_t alg);

/**
 * Parse a P-256 EC2 COSE_Key (kty 2, crv 1) into an uncompressed point.
 * The alg field, when present, is not checked (platforms send -25).
 * @param point receives 04 || x || y (65 bytes).
 * @return Ok or InvalidArgument.
 */
Status parseCoseP256(const CborItem& key, uint8_t point[65]);

}  // namespace fido
}  // namespace ahsm
