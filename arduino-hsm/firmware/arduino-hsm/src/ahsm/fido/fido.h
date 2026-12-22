// SPDX-License-Identifier: MIT
/**
 * @file fido.h
 * @brief FIDO authenticator facade: CTAP2 + U2F behind one CTAPHID handler.
 *
 * Composition root usage (device/device.cpp or host/sim):
 *
 * @code
 *   TouchGate touch(button, clock, &led);
 *   fido::FidoAuthenticator fido(se, sealed, touch, clock, identity, &led);
 *   fido.begin();                                   // once, after the SE and storage
 *   fido::CtapHid hid(usbFidoIn, clock, fido);      // IHidOut of the FIDO interface
 *   hid.setReportSource(&usbFidoOutQueue);          // ring buffer of OUT reports
 *   loop:
 *     while (usbFidoOutQueue.pollReport(r)) hid.onReport(r);
 *     hid.poll();
 * @endcode
 *
 * During each command the facade installs CtapHid's IWaitObserver on the
 * TouchGate, so keep-alives and CTAPHID_CANCEL work while the user is asked
 * to touch the button. The USB layer must therefore (1) never call
 * CtapHid from interrupt context and (2) queue OUT reports in a FIFO that
 * implements IHidReportSource.
 */
#pragma once

#include "../device/identity.h"
#include "../platform/touch_gate.h"
#include "attestation.h"
#include "ctap2.h"
#include "ctaphid.h"
#include "u2f.h"

namespace ahsm {
namespace fido {

class FidoAuthenticator : public ICtapHidHandler {
public:
    /**
     * @param indicator optional LED used for CTAPHID_WINK.
     */
    FidoAuthenticator(ISecureElement& se, SealedStorage& storage, TouchGate& touch, IClock& clock,
                      const DeviceIdentity& identity, IIndicator* indicator = nullptr);

    /**
     * Initialize CTAP2 state (wrapping salt, PIN, key agreement key) and the
     * U2F attestation certificate. Call once at power-up, after
     * SealedStorage::begin(). Starts the authenticatorReset window.
     */
    Status begin();

    // ICtapHidHandler
    size_t handleMsg(ByteView apdu, uint8_t* out, size_t cap, IWaitObserver& observer) override;
    size_t handleCbor(ByteView request, uint8_t* out, size_t cap, IWaitObserver& observer) override;
    void wink() override;

    Ctap2& ctap2() { return ctap2_; }
    U2f& u2f() { return u2f_; }
    Attestation& attestation() { return attestation_; }

private:
    TouchGate& touch_;
    IIndicator* indicator_;
    Ctap2 ctap2_;
    Attestation attestation_;
    U2f u2f_;
};

}  // namespace fido
}  // namespace ahsm
