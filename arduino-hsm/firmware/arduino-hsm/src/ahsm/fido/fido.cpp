// SPDX-License-Identifier: MIT
#include "fido.h"

#include "../apdu/apdu.h"

namespace ahsm {
namespace fido {

namespace {

/** Installs an observer on the gate for the lifetime of one command. */
class ObserverScope {
public:
    ObserverScope(TouchGate& gate, IWaitObserver* observer) : gate_(gate), previous_(gate.observer()) {
        gate_.setObserver(observer);
    }
    ~ObserverScope() { gate_.setObserver(previous_); }
    ObserverScope(const ObserverScope&) = delete;
    ObserverScope& operator=(const ObserverScope&) = delete;

private:
    TouchGate& gate_;
    IWaitObserver* previous_;
};

}  // namespace

FidoAuthenticator::FidoAuthenticator(ISecureElement& se, SealedStorage& storage, TouchGate& touch, IClock& clock,
                                     const DeviceIdentity& identity, IIndicator* indicator)
    : touch_(touch),
      indicator_(indicator),
      ctap2_(se, storage, touch, clock, identity),
      attestation_(se, storage.raw()),
      u2f_(se, ctap2_.credentials(), attestation_, touch) {}

Status FidoAuthenticator::begin() {
    AHSM_TRY(ctap2_.begin());
    return attestation_.begin();
}

size_t FidoAuthenticator::handleMsg(ByteView apdu, uint8_t* out, size_t cap, IWaitObserver& observer) {
    if (cap < 2) return 0;
    if (ctap2_.alwaysUv()) {
        // CTAP 2.1 §7.2.2: with alwaysUv the U2F interface is disabled.
        storeBe16(out, sw::kCommandNotAllowed);
        return 2;
    }
    ObserverScope scope(touch_, &observer);
    return u2f_.process(apdu, out, cap);
}

size_t FidoAuthenticator::handleCbor(ByteView request, uint8_t* out, size_t cap, IWaitObserver& observer) {
    ObserverScope scope(touch_, &observer);
    return ctap2_.process(request, out, cap);
}

void FidoAuthenticator::wink() {
    if (indicator_ != nullptr) indicator_->set(Indicator::Wink);
}

}  // namespace fido
}  // namespace ahsm
