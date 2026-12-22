// SPDX-License-Identifier: MIT
/**
 * @file u2f.h
 * @brief FIDO U2F raw messages over CTAPHID_MSG (FIDO U2F Raw Message
 *        Formats v1.2, U2F HID Protocol v1.2).
 *
 *  - U2F_REGISTER (INS 01): new P-256 credential; the key handle is a CTAP2
 *    non-discoverable credential ID (credential.h) bound to the application
 *    parameter, so the same key handle also works with CTAP2 getAssertion
 *    (rpIdHash == application parameter). Response: 05 || public key ||
 *    key handle || attestation certificate || signature by the attestation
 *    key (attestation.h).
 *  - U2F_AUTHENTICATE (INS 02): P1 = 07 check-only (6985 when the key
 *    handle is ours, 6A80 otherwise), 03 enforce-user-presence-and-sign,
 *    08 dont-enforce-user-presence-and-sign.
 *  - U2F_VERSION (INS 03): "U2F_V2".
 *
 * User presence: U2F hosts poll (they repeat the request while they get
 * 6985), so the touch wait is short (kU2fTouchTimeoutMs). The global
 * signature counter is shared with CTAP2.
 */
#pragma once

#include "../platform/touch_gate.h"
#include "attestation.h"
#include "credential.h"

namespace ahsm {
namespace fido {

/** How long a U2F request waits for a touch before answering 6985. */
static const uint32_t kU2fTouchTimeoutMs = 750;

class U2f {
public:
    U2f(ISecureElement& se, CredentialStore& creds, Attestation& attestation, TouchGate& touch);

    /**
     * Process one U2F request APDU.
     * @return length of the response (data || SW1 SW2) in @p out (>= 2
     *         when @p cap >= 2).
     */
    size_t process(ByteView apdu, uint8_t* out, size_t cap);

private:
    uint16_t doRegister(ByteView data, ByteWriter& w);
    uint16_t doAuthenticate(uint8_t p1, ByteView data, ByteWriter& w);

    ISecureElement& se_;
    CredentialStore& creds_;
    Attestation& attestation_;
    TouchGate& touch_;
    uint8_t scratch_[1 + 32 + 32 + credid::kMaxSize + 65];
    ResidentRecord record_;
};

}  // namespace fido
}  // namespace ahsm
