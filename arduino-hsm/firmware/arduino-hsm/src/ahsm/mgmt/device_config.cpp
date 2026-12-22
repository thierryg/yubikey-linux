// SPDX-License-Identifier: MIT
#include "device_config.h"

namespace ahsm {

const char DeviceConfig::kRecord[] = "mgmt/config";
const uint16_t DeviceConfig::kSupported;

namespace {
const uint8_t kRecordVersion = 1;
const size_t kRecordSize = 7;
}  // namespace

DeviceConfig::DeviceConfig(IStorage& storage) : storage_(storage), enabled_(0), autoEject_(0), chalResp_(0), flags_(0) {
    setDefaults();
}

void DeviceConfig::setDefaults() {
    enabled_ = kSupported;
    autoEject_ = 0;
    chalResp_ = 15;
    flags_ = 0;
}

Status DeviceConfig::load() {
    uint8_t buf[16];
    size_t len = 0;
    Status s = storage_.get(kRecord, buf, sizeof buf, len);
    if (s == Status::NotFound) {
        setDefaults();
        return Status::Ok;
    }
    if (s == Status::BufferTooSmall) {
        setDefaults();
        return Status::Corrupted;
    }
    AHSM_TRY(s);
    ByteReader r(ByteView(buf, len));
    uint8_t version = r.u8();
    uint16_t enabled = r.u16();
    uint16_t autoEject = r.u16();
    uint8_t chalResp = r.u8();
    uint8_t flags = r.u8();
    if (!r.ok() || version != kRecordVersion) {
        setDefaults();
        return Status::Corrupted;
    }
    setEnabledMask(enabled);
    autoEject_ = autoEject;
    chalResp_ = chalResp;
    flags_ = flags;
    return Status::Ok;
}

Status DeviceConfig::save() {
    uint8_t buf[kRecordSize];
    ByteWriter w(buf, sizeof buf);
    w.u8(kRecordVersion);
    w.u16(enabled_);
    w.u16(autoEject_);
    w.u8(chalResp_);
    w.u8(flags_);
    AHSM_TRY(w.status());
    return storage_.put(kRecord, w.view());
}

}  // namespace ahsm
