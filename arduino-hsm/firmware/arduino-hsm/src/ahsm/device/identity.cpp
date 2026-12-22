// SPDX-License-Identifier: MIT
#include "identity.h"

#include "../crypto/hash.h"

namespace ahsm {

Status DeviceIdentity::fromSecureElement(ISecureElement& se, DeviceIdentity& out) {
    uint8_t uid[32];
    size_t len = sizeof uid;
    AHSM_TRY(se.uniqueId(uid, len));
    Sha256 h;
    h.update(ByteView::fromString("ahsm/serial"));
    h.update(ByteView(uid, len));
    uint8_t digest[32];
    h.finish(digest);
    uint32_t serial = loadBe32(digest) & 0x7FFFFFFFu;
    out.serial = serial == 0 ? 1 : serial;
    return Status::Ok;
}

}  // namespace ahsm
