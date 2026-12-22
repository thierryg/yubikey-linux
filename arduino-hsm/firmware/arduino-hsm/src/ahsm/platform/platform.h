// SPDX-License-Identifier: MIT
/**
 * @file platform.h
 * @brief Board services the protocol code depends on.
 *
 * The protocol layers are pure C++ and run unchanged on the host. Anything
 * that touches the board (button, LED, time) goes through these interfaces,
 * implemented in firmware/platform/portenta for the device and in tests by
 * fakes (tests/unit/fakes.h).
 */
#pragma once

#include <stdint.h>

#include "../common/status.h"

namespace ahsm {

/** Monotonic and wall-clock time. */
class IClock {
public:
    virtual ~IClock() = default;
    /** Milliseconds since boot; wraps after ~49 days. */
    virtual uint32_t millis() = 0;
};

/**
 * Called periodically while the device waits for the user. Lets the
 * transport send keep-alives and report a host cancel.
 * @return false to abort the wait (the wait then returns Cancelled).
 */
class IWaitObserver {
public:
    virtual ~IWaitObserver() = default;
    virtual bool onWaitTick() = 0;
};

/** Result of a user presence check. */
enum class Presence : uint8_t {
    Confirmed,  ///< The user touched the button in time.
    Timeout,    ///< Nobody touched the button.
    Cancelled,  ///< The host cancelled (CTAPHID_CANCEL, card removed).
};

/** Physical user presence (the touch button). */
class IUserPresence {
public:
    virtual ~IUserPresence() = default;
    /**
     * Block until the button is pressed, @p timeoutMs elapses or the
     * observer cancels. The LED blinks while waiting.
     */
    virtual Presence waitForTouch(uint32_t timeoutMs, IWaitObserver* observer) = 0;
    /** @return true while the button is held down right now. */
    virtual bool isPressed() = 0;
};

/** Visual states rendered by the RGB LED. */
enum class Indicator : uint8_t {
    Idle,          ///< Steady dim: ready.
    Busy,          ///< Processing a command.
    WaitingTouch,  ///< Blinking: touch the button.
    Wink,          ///< CTAPHID_WINK identification pattern.
    Error,         ///< Red: fatal error (secure element missing...).
};

/** Status LED. */
class IIndicator {
public:
    virtual ~IIndicator() = default;
    virtual void set(Indicator state) = 0;
};

/** Default user presence timeout (CTAP2 recommends about 30 s). */
static const uint32_t kTouchTimeoutMs = 30000;

}  // namespace ahsm
