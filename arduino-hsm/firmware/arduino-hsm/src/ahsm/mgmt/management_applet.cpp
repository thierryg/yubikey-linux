// SPDX-License-Identifier: MIT
#include "management_applet.h"

#include <stdio.h>

#include "../common/secure.h"
#include "../common/tlv.h"

namespace ahsm {

const uint8_t ManagementApplet::kAid[8] = {0xA0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17};
const size_t ManagementApplet::kLockCodeSize;

namespace {
const uint8_t kInsSetMode = 0x16;
const uint8_t kInsWriteConfig = 0x1C;
const uint8_t kInsReadConfig = 0x1D;

const uint32_t kTagUsbSupported = 0x01;
const uint32_t kTagSerial = 0x02;
const uint32_t kTagUsbEnabled = 0x03;
const uint32_t kTagFormFactor = 0x04;
const uint32_t kTagVersion = 0x05;
const uint32_t kTagAutoEject = 0x06;
const uint32_t kTagChalRespTimeout = 0x07;
const uint32_t kTagDeviceFlags = 0x08;
const uint32_t kTagConfigLock = 0x0A;
const uint32_t kTagUnlock = 0x0B;
const uint32_t kTagReboot = 0x0C;
const uint32_t kTagNfcEnabled = 0x0E;
const uint32_t kTagNfcRestricted = 0x17;

const char kLockRecord[] = "mgmt/lock";

const uint8_t kFormFactorUnknown = 0x00;
}  // namespace

ManagementApplet::ManagementApplet(DeviceConfig& config, SealedStorage& sealed, uint32_t serial)
    : config_(config), sealed_(sealed), serial_(serial), reboot_(false) {}

uint16_t ManagementApplet::select(const Apdu&, ByteWriter& out) {
    char version[16];
    int n = snprintf(version, sizeof version, "%u.%u.%u", static_cast<unsigned>(kCompatVersion[0]),
                     static_cast<unsigned>(kCompatVersion[1]), static_cast<unsigned>(kCompatVersion[2]));
    if (n <= 0) return sw::kUnknown;
    out.bytes(version, static_cast<size_t>(n));
    return sw::kOk;
}

Status ManagementApplet::loadLock(uint8_t lock[kLockCodeSize], bool& present) {
    present = false;
    size_t len = 0;
    Status s = sealed_.get(kLockRecord, lock, kLockCodeSize, len);
    if (s == Status::NotFound) return Status::Ok;
    AHSM_TRY(s);
    if (len != kLockCodeSize) return Status::Corrupted;
    present = true;
    return Status::Ok;
}

bool ManagementApplet::locked() {
    uint8_t lock[kLockCodeSize];
    Wipe wipe(lock, sizeof lock);
    bool present = false;
    return ok(loadLock(lock, present)) && present;
}

Status ManagementApplet::writeDeviceInfo(uint8_t page, ByteWriter& out) {
    if (page != 0) return Status::InvalidArgument;
    size_t lenPos = out.size();
    out.u8(0);  // patched below
    size_t start = out.size();
    TlvWriter t(out);
    uint8_t b2[2];
    storeBe16(b2, DeviceConfig::kSupported);
    t.put(kTagUsbSupported, ByteView(b2, 2));
    uint8_t b4[4];
    storeBe32(b4, serial_);
    t.put(kTagSerial, ByteView(b4, 4));
    storeBe16(b2, config_.enabledMask());
    t.put(kTagUsbEnabled, ByteView(b2, 2));
    t.putU8(kTagFormFactor, kFormFactorUnknown);
    t.put(kTagVersion, ByteView(kCompatVersion, 3));
    storeBe16(b2, config_.autoEjectTimeout());
    t.put(kTagAutoEject, ByteView(b2, 2));
    t.putU8(kTagChalRespTimeout, config_.challengeResponseTimeout());
    t.putU8(kTagDeviceFlags, config_.deviceFlags());
    t.putU8(kTagConfigLock, locked() ? 1 : 0);
    AHSM_TRY(out.status());
    size_t len = out.size() - start;
    if (len > 0xFF) return Status::BufferTooSmall;
    out.patch(lenPos, static_cast<uint8_t>(len));
    return Status::Ok;
}

Status ManagementApplet::writeConfig(ByteView payload) {
    ByteReader r(payload);
    uint8_t declared = r.u8();
    if (!r.ok() || declared != payload.size() - 1) return Status::InvalidArgument;

    bool haveUnlock = false, haveEnabled = false, haveAutoEject = false, haveChalResp = false, haveFlags = false,
         haveNewLock = false, reboot = false;
    ByteView unlock, newLock;
    uint16_t enabled = 0, autoEject = 0;
    uint8_t chalResp = 0, flags = 0;

    TlvReader tr(r.rest());
    Tlv t;
    while (tr.next(t)) {
        switch (t.tag) {
            case kTagReboot:
                reboot = true;
                break;
            case kTagUnlock:
                if (t.value.size() != kLockCodeSize) return Status::InvalidArgument;
                unlock = t.value;
                haveUnlock = true;
                break;
            case kTagUsbEnabled:
                if (t.value.size() != 2) return Status::InvalidArgument;
                enabled = loadBe16(t.value.data());
                haveEnabled = true;
                break;
            case kTagAutoEject:
                if (t.value.size() != 2) return Status::InvalidArgument;
                autoEject = loadBe16(t.value.data());
                haveAutoEject = true;
                break;
            case kTagChalRespTimeout:
                if (t.value.size() != 1) return Status::InvalidArgument;
                chalResp = t.value[0];
                haveChalResp = true;
                break;
            case kTagDeviceFlags:
                if (t.value.size() != 1) return Status::InvalidArgument;
                flags = t.value[0];
                haveFlags = true;
                break;
            case kTagConfigLock:
                if (t.value.size() != kLockCodeSize) return Status::InvalidArgument;
                newLock = t.value;
                haveNewLock = true;
                break;
            case kTagNfcEnabled:
            case kTagNfcRestricted:
                break;  // No NFC interface: accepted and ignored.
            default:
                return Status::InvalidArgument;
        }
    }
    if (!tr.ok()) return Status::InvalidArgument;

    // Lock code check.
    uint8_t lock[kLockCodeSize];
    Wipe wipe(lock, sizeof lock);
    bool isLocked = false;
    AHSM_TRY(loadLock(lock, isLocked));
    if (isLocked && (!haveUnlock || !ctEqual(unlock, ByteView(lock, kLockCodeSize)))) {
        return Status::AuthFailed;
    }

    if (haveEnabled && (enabled & DeviceConfig::kSupported) == 0) {
        return Status::InvalidArgument;  // Refuse to disable every application.
    }

    if (haveEnabled) config_.setEnabledMask(enabled);
    if (haveAutoEject) config_.setAutoEjectTimeout(autoEject);
    if (haveChalResp) config_.setChallengeResponseTimeout(chalResp);
    if (haveFlags) config_.setDeviceFlags(flags);
    if (haveEnabled || haveAutoEject || haveChalResp || haveFlags) {
        AHSM_TRY(config_.save());
    }
    if (haveNewLock) {
        static const uint8_t kZero[kLockCodeSize] = {0};
        if (ctEqual(newLock, ByteView(kZero, kLockCodeSize))) {
            Status s = sealed_.remove(kLockRecord);
            if (s != Status::Ok && s != Status::NotFound) return s;
        } else {
            AHSM_TRY(sealed_.put(kLockRecord, newLock));
        }
    }
    if (reboot) reboot_ = true;
    return Status::Ok;
}

uint16_t ManagementApplet::process(const Apdu& apdu, ByteWriter& out) {
    if ((apdu.cla & 0x80) != 0) return sw::kClaNotSupported;
    switch (apdu.ins) {
        case kInsReadConfig: {
            Status s = writeDeviceInfo(apdu.p1, out);
            if (s == Status::InvalidArgument) return sw::kIncorrectP1P2;
            return sw::fromStatus(s);
        }
        case kInsWriteConfig: {
            Status s = writeConfig(apdu.data);
            if (s == Status::AuthFailed) return sw::kSecurityNotSatisfied;
            if (s == Status::InvalidArgument) return sw::kIncorrectData;
            return sw::fromStatus(s);
        }
        case kInsSetMode:
        default:
            return sw::kInsNotSupported;
    }
}

}  // namespace ahsm
