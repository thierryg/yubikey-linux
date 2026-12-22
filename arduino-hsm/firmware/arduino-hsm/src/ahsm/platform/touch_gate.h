// SPDX-License-Identifier: MIT
/**
 * @file touch_gate.h
 * @brief User presence as seen by the applets.
 *
 * Applets ask for a touch through TouchGate::require(). The transport that
 * is currently executing a command installs an IWaitObserver beforehand
 * (CTAPHID keep-alives, CCID time extensions), so the applet does not need
 * to know which interface it is serving.
 *
 * The gate also remembers the time of the last confirmed touch, for
 * policies that accept a recent touch (PIV "cached" touch policy, 15 s).
 */
#pragma once

#include "platform.h"

namespace ahsm {

class TouchGate {
public:
    TouchGate(IUserPresence& presence, IClock& clock, IIndicator* indicator = nullptr)
        : presence_(presence), clock_(clock), indicator_(indicator), observer_(nullptr), lastTouch_(0),
          touched_(false) {}

    /** Installed by the transport for the duration of one command. */
    void setObserver(IWaitObserver* observer) { observer_ = observer; }
    IWaitObserver* observer() const { return observer_; }

    /**
     * Wait for a touch.
     * @return Ok, Timeout (nobody touched) or Cancelled (host abort).
     */
    Status require(uint32_t timeoutMs = kTouchTimeoutMs) {
        if (indicator_ != nullptr) indicator_->set(Indicator::WaitingTouch);
        Presence p = presence_.waitForTouch(timeoutMs, observer_);
        if (indicator_ != nullptr) indicator_->set(Indicator::Busy);
        switch (p) {
            case Presence::Confirmed:
                lastTouch_ = clock_.millis();
                touched_ = true;
                return Status::Ok;
            case Presence::Timeout:
                return Status::Timeout;
            case Presence::Cancelled:
                return Status::Cancelled;
        }
        return Status::Timeout;
    }

    /** Require a touch unless one was confirmed less than @p windowMs ago. */
    Status requireCached(uint32_t windowMs, uint32_t timeoutMs = kTouchTimeoutMs) {
        if (touched_ && static_cast<uint32_t>(clock_.millis() - lastTouch_) < windowMs) {
            return Status::Ok;
        }
        return require(timeoutMs);
    }

    /** Forget the cached touch (power cycle, applet reset). */
    void forget() { touched_ = false; }

    IUserPresence& presence() { return presence_; }
    IClock& clock() { return clock_; }

private:
    IUserPresence& presence_;
    IClock& clock_;
    IIndicator* indicator_;
    IWaitObserver* observer_;
    uint32_t lastTouch_;
    bool touched_;
};

}  // namespace ahsm
