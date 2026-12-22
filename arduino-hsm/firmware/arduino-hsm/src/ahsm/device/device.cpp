// SPDX-License-Identifier: MIT
#include "device.h"

namespace ahsm {

namespace {

/** Sink used when the platform gives no endpoint (never on the board). */
class NullHidOut : public IHidOut {
public:
    bool sendReport(const uint8_t*) override { return false; }
};
class NullBulkOut : public IBulkOut {
public:
    bool send(const uint8_t*, size_t) override { return false; }
};
NullHidOut gNullHid;
NullBulkOut gNullBulk;

IHidOut& hidOr(IHidOut* p) { return p != nullptr ? *p : gNullHid; }
IBulkOut& bulkOr(IBulkOut* p) { return p != nullptr ? *p : gNullBulk; }

}  // namespace

Device::Device(ISecureElement& se, IStorage& storage, IClock& clock, IUserPresence& presence, IIndicator* indicator,
               const DevicePorts& ports)
    : se_(se),
      storage_(storage),
      clock_(clock),
      indicator_(indicator),
      sealed_(storage, se),
      touch_(presence, clock, indicator),
      identity_(),
      config_(storage),
      report_(),
      started_(false),
      fido_(se, sealed_, touch_, clock, identity_, indicator),
      ctapHid_(hidOr(ports.fidoOut), clock, fido_),
      dispatcher_(),
      mgmt_(config_, sealed_, 0),
      oath_(sealed_, se, touch_),
      openpgp_(se, sealed_, touch_, identity_),
      piv_(se, sealed_, touch_, identity_),
      otpApp_(sealed_, se, touch_, 0, ports.keyboard, &mgmt_, &config_),
      otpCard_(otpApp_),
      otpHid_(otpApp_, touch_),
      ccidSlot_(dispatcher_, bulkOr(ports.ccidOut), touch_, ports.ccidPacketSize) {
    ctapHid_.setReportSource(ports.fidoSource);
}

bool Device::fidoEnabled() const {
    return config_.enabled(Capability::Fido2) || config_.enabled(Capability::U2f);
}

Status Device::begin() {
    if (indicator_ != nullptr) indicator_->set(Indicator::Busy);

    // Fatal prerequisites: without the SE or the storage nothing is safe.
    report_.secureElement = se_.begin();
    if (!ok(report_.secureElement)) return report_.secureElement;
    report_.storage = sealed_.begin();
    if (!ok(report_.storage)) return report_.storage;
    report_.identity = DeviceIdentity::fromSecureElement(se_, identity_);
    if (!ok(report_.identity)) return report_.identity;
    mgmt_.setSerial(identity_.serial);
    otpApp_.setSerial(identity_.serial);

    // A missing or corrupted configuration falls back to the defaults
    // (every supported application enabled).
    report_.config = config_.load();

    // Applications: a failure disables only that application.
    report_.fido = fido_.begin();
    report_.openpgp = openpgp_.begin();
    report_.piv = piv_.begin();
    report_.otp = otpApp_.begin();

    // The management applet is always reachable, so that a host can
    // re-enable an application that was turned off.
    dispatcher_.add(&mgmt_);
    if (config_.enabled(Capability::Oath)) dispatcher_.add(&oath_);
    if (config_.enabled(Capability::OpenPgp) && ok(report_.openpgp)) dispatcher_.add(&openpgp_);
    if (config_.enabled(Capability::Piv) && ok(report_.piv)) dispatcher_.add(&piv_);
    if (config_.enabled(Capability::Otp) && ok(report_.otp)) dispatcher_.add(&otpCard_);

    started_ = true;
    if (indicator_ != nullptr) indicator_->set(Indicator::Idle);
    return Status::Ok;
}

void Device::onFidoReport(const uint8_t report[kHidReportSize]) {
    if (!started_ || !fidoEnabled() || !ok(report_.fido)) return;
    if (indicator_ != nullptr) indicator_->set(Indicator::Busy);
    ctapHid_.onReport(report);
    if (indicator_ != nullptr) indicator_->set(Indicator::Idle);
}

void Device::onCcidPacket(const uint8_t* data, size_t len) {
    if (!started_) return;
    ccidSlot_.onBulkOut(data, len);
}

bool Device::onButton(otp::PressKind kind) {
    if (!started_ || !config_.enabled(Capability::Otp) || !ok(report_.otp)) return false;
    return otpApp_.onButton(kind);
}

void Device::poll() {
    if (!started_) return;
    ctapHid_.poll();
    otpHid_.poll();
}

void Device::onUsbReset() {
    ctapHid_.reset();
    ccidSlot_.reset();
    dispatcher_.reset();
    touch_.forget();
}

}  // namespace ahsm
