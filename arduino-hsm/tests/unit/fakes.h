// SPDX-License-Identifier: MIT
/**
 * @file fakes.h
 * @brief Test doubles for the board services and a ready-made environment.
 *
 * Every applet test builds a TestEnv: an OpenSSL-backed secure element,
 * RAM storage, sealed storage, a manual clock and a scriptable button.
 */
#pragma once

#include <deque>
#include <string>
#include <vector>

#include "ahsm/apdu/dispatcher.h"
#include "ahsm/platform/platform.h"
#include "ahsm/storage/ram_storage.h"
#include "ahsm/storage/sealed_storage.h"
#include "soft_secure_element.h"

namespace ahsm {
namespace test {

/** Manually advanced clock. */
class FakeClock : public IClock {
public:
    uint32_t millis() override { return now; }
    void advance(uint32_t ms) { now += ms; }
    uint32_t now = 1000;
};

/**
 * Button whose answers are queued by the test. With an empty queue it
 * answers `fallback` (Confirmed by default).
 */
class FakeUserPresence : public IUserPresence {
public:
    Presence waitForTouch(uint32_t timeoutMs, IWaitObserver* observer) override {
        ++calls;
        lastTimeoutMs = timeoutMs;
        if (observer != nullptr) {
            for (int i = 0; i < ticksPerWait; ++i) {
                if (!observer->onWaitTick()) return Presence::Cancelled;
            }
        }
        if (answers.empty()) return fallback;
        Presence p = answers.front();
        answers.pop_front();
        return p;
    }
    bool isPressed() override { return pressed; }

    std::deque<Presence> answers;
    Presence fallback = Presence::Confirmed;
    int ticksPerWait = 1;
    int calls = 0;
    uint32_t lastTimeoutMs = 0;
    bool pressed = false;
};

/** Records indicator changes. */
class FakeIndicator : public IIndicator {
public:
    void set(Indicator state) override { history.push_back(state); }
    std::vector<Indicator> history;
};

/** Everything an applet needs, wired together. */
struct TestEnv {
    TestEnv() : se(makeOptions()), sealed(storage, se) {
        se.begin();
        sealed.begin();
    }
    static host::SoftSecureElement::Options makeOptions() {
        host::SoftSecureElement::Options o;
        o.seed = 0x5EED;  // Deterministic randomness for reproducible tests.
        return o;
    }
    host::SoftSecureElement se;
    RamStorage storage;
    SealedStorage sealed;
    FakeClock clock;
    FakeUserPresence presence;
    FakeIndicator indicator;
};

// ---- Byte helpers -----------------------------------------------------------

/** Parse a hex string ("00 A4 04 00", spaces ignored) into bytes. */
inline std::vector<uint8_t> hex(const std::string& s) {
    std::vector<uint8_t> out;
    int hi = -1;
    for (char c : s) {
        int v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;
        if (hi < 0) {
            hi = v;
        } else {
            out.push_back(static_cast<uint8_t>(hi << 4 | v));
            hi = -1;
        }
    }
    return out;
}

/** Lower-case hex of a byte range. */
inline std::string toHex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) {
        s.push_back(d[p[i] >> 4]);
        s.push_back(d[p[i] & 15]);
    }
    return s;
}
inline std::string toHex(const std::vector<uint8_t>& v) { return toHex(v.data(), v.size()); }
inline std::string toHex(ByteView v) { return toHex(v.data(), v.size()); }

inline ByteView view(const std::vector<uint8_t>& v) { return ByteView(v.data(), v.size()); }

/** Result of sending one APDU through a dispatcher. */
struct RApdu {
    std::vector<uint8_t> data;
    uint16_t sw = 0;
};

/**
 * Send @p command through @p d and follow 61xx response chaining with
 * GET RESPONSE (or @p getResponseIns), like a PC/SC host library would.
 */
inline RApdu transmit(ApduDispatcher& d, const std::vector<uint8_t>& command, uint8_t getResponseIns = 0xC0) {
    RApdu r;
    std::vector<uint8_t> buf(65538 + 2);
    size_t n = d.transmit(view(command), buf.data(), buf.size());
    for (;;) {
        if (n < 2) {
            r.sw = 0;
            return r;
        }
        r.data.insert(r.data.end(), buf.begin(), buf.begin() + static_cast<long>(n - 2));
        r.sw = static_cast<uint16_t>(buf[n - 2] << 8 | buf[n - 1]);
        if ((r.sw >> 8) != 0x61) return r;
        std::vector<uint8_t> get = {0x00, getResponseIns, 0x00, 0x00, 0x00};
        n = d.transmit(view(get), buf.data(), buf.size());
    }
}

/** Build a short or extended case-4 APDU with optional Le. */
inline std::vector<uint8_t> apdu(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                                 const std::vector<uint8_t>& data = {}, int le = -1) {
    std::vector<uint8_t> a = {cla, ins, p1, p2};
    bool ext = data.size() > 255 || le > 256;
    if (!data.empty()) {
        if (ext) {
            a.push_back(0);
            a.push_back(static_cast<uint8_t>(data.size() >> 8));
            a.push_back(static_cast<uint8_t>(data.size()));
        } else {
            a.push_back(static_cast<uint8_t>(data.size()));
        }
        a.insert(a.end(), data.begin(), data.end());
    }
    if (le >= 0) {
        if (ext) {
            if (data.empty()) a.push_back(0);
            a.push_back(static_cast<uint8_t>((le >> 8) & 0xFF));
            a.push_back(static_cast<uint8_t>(le & 0xFF));
        } else {
            a.push_back(static_cast<uint8_t>(le & 0xFF));
        }
    }
    return a;
}

}  // namespace test
}  // namespace ahsm
