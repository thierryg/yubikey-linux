// SPDX-License-Identifier: MIT
/**
 * @file key_import.h
 * @brief Parser of the OpenPGP card private key import template.
 *
 * OpenPGP card specification 3.4.1, section 4.4.3.12 "Private Key Template":
 * PUT DATA (odd INS DB, P1P2 3FFF) carries an Extended Header List
 *
 *     4D L {
 *         B6|B8|A4 L { [84 01 kr] }      control reference template (slot)
 *         7F48 L { tag len tag len ... } private key template: tags and
 *                                        lengths only, no values
 *         5F48 L { values ... }          concatenation of the values in the
 *                                        order of the 7F48 list
 *     }
 *
 * Tags of the 7F48 list: 91 e, 92 p (RSA) or private scalar (ECC), 93 q,
 * 94 1/q mod p, 95 d mod (p-1), 96 d mod (q-1), 97 modulus n, 99 public key
 * (ECC). Unknown tags are skipped but still consume their share of 5F48.
 */
#pragma once

#include "../common/bytes.h"
#include "../common/status.h"
#include "algorithm_attributes.h"

namespace ahsm {
namespace openpgp {

/** Parts of a private key template; views point into the APDU buffer. */
struct KeyImportParts {
    KeySlot slot = KeySlot::Sig;
    /** Value of tag 0x91 + i (i = 0..8); empty when absent. */
    ByteView part[9];

    ByteView e() const { return part[0]; }
    ByteView p() const { return part[1]; }       ///< Also the ECC private scalar.
    ByteView q() const { return part[2]; }
    ByteView qinv() const { return part[3]; }
    ByteView dp() const { return part[4]; }
    ByteView dq() const { return part[5]; }
    ByteView n() const { return part[6]; }
    ByteView ecPrivate() const { return part[1]; }
    ByteView ecPublic() const { return part[8]; }
};

/**
 * Parse an Extended Header List (the complete 4D TLV).
 * @return Ok, or InvalidArgument when the structure is malformed, the
 *         control reference template is unknown, or the 7F48 lengths do
 *         not add up to the size of 5F48.
 */
Status parseKeyImport(ByteView data, KeyImportParts& out);

/**
 * Parse a control reference template (B6, B8 or A4, optionally containing
 * 84 01 kr) at the start of @p data, as used by GENERATE ASYMMETRIC KEY PAIR
 * and the import template.
 * @param[out] consumed number of bytes of the CRT TLV.
 */
Status parseCrt(ByteView data, KeySlot& slot, size_t& consumed);

}  // namespace openpgp
}  // namespace ahsm
