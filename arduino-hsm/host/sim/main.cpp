// SPDX-License-Identifier: MIT
/**
 * @file main.cpp
 * @brief ahsm-sim: run the arduino-hsm firmware core on Linux.
 *
 * The simulator instantiates the very same ahsm::Device as the firmware,
 * with an OpenSSL secure element and file storage, and exposes it to the
 * real host stack:
 *
 *  - FIDO HID through /dev/uhid: the kernel creates a hidraw device with the
 *    FIDO usage page, so libfido2 (fido2-token, ssh-keygen -t ed25519-sk,
 *    pam_u2f) and browsers see a security key.
 *  - Smart card through vpcd (vsmartcard): pcscd shows a virtual reader and
 *    gpg, ykman, yubico-piv-tool, OpenSC talk to the OATH, OpenPGP, PIV,
 *    OTP and Management applets.
 *
 * WARNING: keys are kept by OpenSSL in process memory and written in clear
 * to the state directory. Never use the simulator for real secrets.
 *
 * Usage: ahsm-sim [--state DIR] [--no-uhid] [--no-vpcd] [--vpcd HOST:PORT]
 *                 [--touch auto|prompt|deny] [--serial-seed N]
 */
#include <fcntl.h>
#include <linux/uhid.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <vector>

#include "ahsm/device/device.h"
#include "file_storage.h"
#include "soft_secure_element.h"
#include "vpcd_codec.h"

using namespace ahsm;

namespace {

volatile sig_atomic_t gStop = 0;
void onSignal(int) { gStop = 1; }

/** CTAP HID report descriptor (FIDO Alliance CTAP 2.1, section 11.2.8.1). */
const uint8_t kFidoReportDescriptor[] = {
    0x06, 0xD0, 0xF1,  // Usage Page (FIDO Alliance)
    0x09, 0x01,        // Usage (CTAPHID)
    0xA1, 0x01,        // Collection (Application)
    0x09, 0x20,        //   Usage (Input Report Data)
    0x15, 0x00,        //   Logical Minimum (0)
    0x26, 0xFF, 0x00,  //   Logical Maximum (255)
    0x75, 0x08,        //   Report Size (8)
    0x95, 0x40,        //   Report Count (64)
    0x81, 0x02,        //   Input (Data, Var, Abs)
    0x09, 0x21,        //   Usage (Output Report Data)
    0x15, 0x00,        //   Logical Minimum (0)
    0x26, 0xFF, 0x00,  //   Logical Maximum (255)
    0x75, 0x08,        //   Report Size (8)
    0x95, 0x40,        //   Report Count (64)
    0x91, 0x02,        //   Output (Data, Var, Abs)
    0xC0,              // End Collection
};

class SimClock : public IClock {
public:
    uint32_t millis() override {
        timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<uint32_t>(static_cast<uint64_t>(ts.tv_sec) * 1000u +
                                     static_cast<uint64_t>(ts.tv_nsec) / 1000000u);
    }
};

/** User presence on the terminal: auto-confirm, deny, or press Enter. */
class TerminalPresence : public IUserPresence {
public:
    enum class Mode { Auto, Prompt, Deny };
    explicit TerminalPresence(Mode m) : mode_(m) {}

    Presence waitForTouch(uint32_t timeoutMs, IWaitObserver* observer) override {
        if (mode_ == Mode::Auto) {
            std::fprintf(stderr, "[sim] touch requested: auto-confirmed\n");
            return Presence::Confirmed;
        }
        if (mode_ == Mode::Deny) {
            std::fprintf(stderr, "[sim] touch requested: denied (--touch deny)\n");
            return Presence::Timeout;
        }
        std::fprintf(stderr, "[sim] touch requested: press Enter within %u s\n", timeoutMs / 1000);
        SimClock clock;
        uint32_t start = clock.millis();
        while (static_cast<uint32_t>(clock.millis() - start) < timeoutMs && !gStop) {
            pollfd p = {STDIN_FILENO, POLLIN, 0};
            if (::poll(&p, 1, 100) > 0 && (p.revents & POLLIN)) {
                char line[64];
                if (std::fgets(line, sizeof line, stdin) != nullptr) return Presence::Confirmed;
            }
            if (observer != nullptr && !observer->onWaitTick()) return Presence::Cancelled;
        }
        return Presence::Timeout;
    }
    bool isPressed() override { return false; }

private:
    Mode mode_;
};

class LogIndicator : public IIndicator {
public:
    void set(Indicator s) override {
        if (s == Indicator::Wink) std::fprintf(stderr, "[sim] wink\n");
        if (s == Indicator::Error) std::fprintf(stderr, "[sim] error indicator\n");
    }
};

/** FIDO HID over /dev/uhid. */
class UhidFido : public IHidOut, public fido::IHidReportSource {
public:
    bool open(uint32_t serial) {
        fd_ = ::open("/dev/uhid", O_RDWR | O_CLOEXEC | O_NONBLOCK);
        if (fd_ < 0) {
            std::fprintf(stderr, "[sim] /dev/uhid: %s (FIDO disabled; see docs/simulator.md)\n", std::strerror(errno));
            return false;
        }
        uhid_event ev;
        std::memset(&ev, 0, sizeof ev);
        ev.type = UHID_CREATE2;
        std::snprintf(reinterpret_cast<char*>(ev.u.create2.name), sizeof ev.u.create2.name, "%s (simulator)",
                      kUsbProduct);
        std::snprintf(reinterpret_cast<char*>(ev.u.create2.uniq), sizeof ev.u.create2.uniq, "%u", serial);
        std::memcpy(ev.u.create2.rd_data, kFidoReportDescriptor, sizeof kFidoReportDescriptor);
        ev.u.create2.rd_size = sizeof kFidoReportDescriptor;
        ev.u.create2.bus = BUS_USB;
        ev.u.create2.vendor = kUsbVendorId;
        ev.u.create2.product = kUsbProductId;
        ev.u.create2.version = 0x0100;
        if (::write(fd_, &ev, sizeof ev) != static_cast<ssize_t>(sizeof ev)) {
            std::fprintf(stderr, "[sim] UHID_CREATE2: %s\n", std::strerror(errno));
            ::close(fd_);
            fd_ = -1;
            return false;
        }
        std::fprintf(stderr, "[sim] FIDO HID device created (%04x:%04x)\n", kUsbVendorId, kUsbProductId);
        return true;
    }
    ~UhidFido() {
        if (fd_ >= 0) {
            uhid_event ev;
            std::memset(&ev, 0, sizeof ev);
            ev.type = UHID_DESTROY;
            ssize_t ignored = ::write(fd_, &ev, sizeof ev);
            (void)ignored;
            ::close(fd_);
        }
    }
    int fd() const { return fd_; }

    bool sendReport(const uint8_t report[kHidReportSize]) override {
        if (fd_ < 0) return false;
        uhid_event ev;
        std::memset(&ev, 0, sizeof ev);
        ev.type = UHID_INPUT2;
        ev.u.input2.size = kHidReportSize;
        std::memcpy(ev.u.input2.data, report, kHidReportSize);
        return ::write(fd_, &ev, sizeof ev) == static_cast<ssize_t>(sizeof ev);
    }

    /** Read every pending kernel event; OUT reports go to the queue. */
    void pump() {
        if (fd_ < 0) return;
        uhid_event ev;
        for (;;) {
            ssize_t n = ::read(fd_, &ev, sizeof ev);
            if (n <= 0) return;
            if (ev.type != UHID_OUTPUT) continue;
            const uint8_t* d = ev.u.output.data;
            size_t len = ev.u.output.size;
            // hidraw keeps the report number (0) in front of unnumbered reports.
            if (len == kHidReportSize + 1 && d[0] == 0) {
                ++d;
                --len;
            }
            if (len != kHidReportSize) continue;
            queue_.emplace_back(d, d + kHidReportSize);
        }
    }

    bool pollReport(uint8_t report[kHidReportSize]) override {
        pump();
        if (queue_.empty()) return false;
        std::memcpy(report, queue_.front().data(), kHidReportSize);
        queue_.pop_front();
        return true;
    }

private:
    int fd_ = -1;
    std::deque<std::vector<uint8_t>> queue_;
};

/** Smart card side of a vpcd virtual reader (TCP client). */
class VpcdCard : public IBulkOut {
public:
    VpcdCard(const std::string& host, const std::string& port) : host_(host), port_(port) {}
    ~VpcdCard() { disconnect(); }

    bool connect() {
        addrinfo hints;
        std::memset(&hints, 0, sizeof hints);
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (getaddrinfo(host_.c_str(), port_.c_str(), &hints, &res) != 0) return false;
        for (addrinfo* a = res; a != nullptr; a = a->ai_next) {
            int s = ::socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
            if (s < 0) continue;
            if (::connect(s, a->ai_addr, a->ai_addrlen) == 0) {
                fd_ = s;
                break;
            }
            ::close(s);
        }
        freeaddrinfo(res);
        if (fd_ >= 0) std::fprintf(stderr, "[sim] connected to vpcd %s:%s\n", host_.c_str(), port_.c_str());
        return fd_ >= 0;
    }
    void disconnect() {
        if (fd_ >= 0) ::close(fd_);
        fd_ = -1;
        decoder_.clear();
    }
    int fd() const { return fd_; }

    // Not used: vpcd carries APDUs, not CCID messages.
    bool send(const uint8_t*, size_t) override { return true; }

    /** Handle readable data; @return false when the connection closed. */
    bool onReadable(Device& device) {
        uint8_t buf[4096];
        ssize_t n = ::recv(fd_, buf, sizeof buf, 0);
        if (n <= 0) return false;
        decoder_.feed(buf, static_cast<size_t>(n));
        std::vector<uint8_t> payload;
        while (decoder_.next(payload)) {
            switch (host::vpcdClassify(payload)) {
                case host::VpcdKind::PowerOff:
                case host::VpcdKind::Reset:
                case host::VpcdKind::PowerOn:
                    device.dispatcher().reset();
                    break;
                case host::VpcdKind::GetAtr:
                    reply(ccid::kAtr, ccid::kAtrSize);
                    break;
                case host::VpcdKind::Apdu: {
                    static uint8_t out[65536 + 2];
                    size_t len = device.dispatcher().transmit(ByteView(payload.data(), payload.size()), out, sizeof out);
                    reply(out, len);
                    break;
                }
                case host::VpcdKind::Invalid:
                    break;
            }
        }
        return true;
    }

private:
    void reply(const uint8_t* d, size_t n) {
        std::vector<uint8_t> frame = host::vpcdEncode(d, n);
        size_t off = 0;
        while (off < frame.size()) {
            ssize_t w = ::send(fd_, frame.data() + off, frame.size() - off, MSG_NOSIGNAL);
            if (w <= 0) return;
            off += static_cast<size_t>(w);
        }
    }

    std::string host_, port_;
    int fd_ = -1;
    host::VpcdDecoder decoder_;
};

void usage() {
    std::printf(
        "usage: ahsm-sim [options]\n"
        "  --state DIR            persist state in DIR (default ./.ahsm-sim); keys stored IN CLEAR\n"
        "  --touch auto|prompt|deny  user presence (default prompt: press Enter)\n"
        "  --no-uhid              do not create the FIDO HID device\n"
        "  --no-vpcd              do not connect to vpcd\n"
        "  --vpcd HOST:PORT       vpcd address (default 127.0.0.1:35963)\n"
        "  --help                 this text\n"
        "WARNING: development tool, provides no protection for keys.\n");
}

}  // namespace

int main(int argc, char** argv) {
    std::string stateDir = ".ahsm-sim";
    std::string vpcdHost = "127.0.0.1", vpcdPort = "35963";
    bool useUhid = true, useVpcd = true;
    TerminalPresence::Mode touch = TerminalPresence::Mode::Prompt;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto value = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "%s needs a value\n", name);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--help" || a == "-h") {
            usage();
            return 0;
        } else if (a == "--state") {
            stateDir = value("--state");
        } else if (a == "--no-uhid") {
            useUhid = false;
        } else if (a == "--no-vpcd") {
            useVpcd = false;
        } else if (a == "--vpcd") {
            std::string v = value("--vpcd");
            size_t c = v.rfind(':');
            if (c == std::string::npos) {
                std::fprintf(stderr, "--vpcd expects HOST:PORT\n");
                return 2;
            }
            vpcdHost = v.substr(0, c);
            vpcdPort = v.substr(c + 1);
        } else if (a == "--touch") {
            std::string v = value("--touch");
            if (v == "auto") touch = TerminalPresence::Mode::Auto;
            else if (v == "prompt") touch = TerminalPresence::Mode::Prompt;
            else if (v == "deny") touch = TerminalPresence::Mode::Deny;
            else {
                std::fprintf(stderr, "--touch expects auto, prompt or deny\n");
                return 2;
            }
        } else {
            std::fprintf(stderr, "unknown option %s\n", a.c_str());
            usage();
            return 2;
        }
    }

    ::mkdir(stateDir.c_str(), 0700);
    std::string seFile = stateDir + "/secure-element.bin";
    std::fprintf(stderr, "[sim] state in %s (CLEAR-TEXT keys: development only)\n", stateDir.c_str());

    host::SoftSecureElement se;
    if (access(seFile.c_str(), R_OK) == 0 && !ok(se.loadFrom(seFile))) {
        std::fprintf(stderr, "[sim] cannot load %s\n", seFile.c_str());
        return 1;
    }
    host::FileStorage storage(stateDir + "/storage");
    SimClock clock;
    TerminalPresence presence(touch);
    LogIndicator indicator;
    UhidFido uhid;
    VpcdCard vpcd(vpcdHost, vpcdPort);

    DevicePorts ports;
    ports.fidoOut = &uhid;
    ports.fidoSource = &uhid;
    ports.ccidOut = &vpcd;
    std::unique_ptr<Device> device(new Device(se, storage, clock, presence, &indicator, ports));
    Status s = device->begin();
    if (!ok(s)) {
        std::fprintf(stderr, "[sim] device begin failed: %s\n", toString(s));
        return 1;
    }
    std::fprintf(stderr, "[sim] arduino-hsm %u.%u.%u, serial %u\n", device->identity().version[0],
                 device->identity().version[1], device->identity().version[2], device->identity().serial);

    signal(SIGINT, onSignal);
    signal(SIGTERM, onSignal);
    if (useUhid) uhid.open(device->identity().serial);
    if (useVpcd && !vpcd.connect()) {
        std::fprintf(stderr, "[sim] vpcd not reachable at %s:%s, will retry (is vpcd installed and pcscd running?)\n",
                     vpcdHost.c_str(), vpcdPort.c_str());
    }

    SimClock wall;
    uint32_t lastRetry = wall.millis();
    while (!gStop) {
        pollfd fds[2];
        nfds_t n = 0;
        if (uhid.fd() >= 0) fds[n++] = {uhid.fd(), POLLIN, 0};
        int vpcdIndex = -1;
        if (vpcd.fd() >= 0) {
            vpcdIndex = static_cast<int>(n);
            fds[n++] = {vpcd.fd(), POLLIN, 0};
        }
        ::poll(fds, n, 50);
        bool dirty = false;
        uint8_t report[kHidReportSize];
        while (uhid.pollReport(report)) {
            device->onFidoReport(report);
            dirty = true;
        }
        if (vpcdIndex >= 0 && (fds[vpcdIndex].revents & (POLLIN | POLLHUP | POLLERR))) {
            dirty = true;
            if (!vpcd.onReadable(*device)) {
                std::fprintf(stderr, "[sim] vpcd connection closed\n");
                vpcd.disconnect();
            }
        }
        device->poll();
        // Keep the SE object table in step with the file storage, so that a
        // crash never leaves records that refer to missing keys.
        if (dirty && !ok(se.saveTo(seFile))) std::fprintf(stderr, "[sim] could not save %s\n", seFile.c_str());
        if (useVpcd && vpcd.fd() < 0 && static_cast<uint32_t>(wall.millis() - lastRetry) > 2000) {
            lastRetry = wall.millis();
            vpcd.connect();
        }
    }

    if (!ok(se.saveTo(seFile))) std::fprintf(stderr, "[sim] could not save %s\n", seFile.c_str());
    ::chmod(seFile.c_str(), 0600);
    std::fprintf(stderr, "[sim] stopped, state saved\n");
    return 0;
}
