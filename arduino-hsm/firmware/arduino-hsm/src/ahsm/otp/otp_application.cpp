// SPDX-License-Identifier: MIT
#include "otp_application.h"

#include <stdio.h>
#include <string.h>

#include "../common/secure.h"
#include "../crypto/hmac.h"

namespace ahsm {
namespace otp {

const size_t OtpApplication::kRecordSize;
const size_t OtpApplication::kMaxResponse;

namespace {
const char kStateRecord[] = "otp/state";
const size_t kNdefSize = 56;  // ykdef.h NDEF_DATA_SIZE + 2
const uint32_t kMaxUseCounter = 0x7FFF;

/** Default challenge-response touch timeout (seconds), as on a YubiKey. */
const uint8_t kDefaultChalRespTimeout = 15;

/** HOTP (RFC 4226 section 5.3) of an 8-byte counter. */
uint32_t hotpValue(ByteView key, uint32_t counter, unsigned digits) {
    uint8_t msg[8];
    storeBe64(msg, counter);
    uint8_t mac[20];
    hmac(HashAlg::Sha1, key, ByteView(msg, 8), mac);
    size_t off = mac[19] & 0x0F;
    uint32_t bin = (static_cast<uint32_t>(mac[off] & 0x7F) << 24) | (static_cast<uint32_t>(mac[off + 1]) << 16) |
                   (static_cast<uint32_t>(mac[off + 2]) << 8) | mac[off + 3];
    secureZero(mac, sizeof mac);
    uint32_t mod = 1;
    for (unsigned i = 0; i < digits; ++i) mod *= 10;
    return bin % mod;
}

/** The 20-byte HMAC key of HOTP and HMAC-SHA1 slots: key(16) || uid[0..3]. */
void hmacKey(const SlotConfig& cfg, uint8_t out[kHmacKeySize]) {
    memcpy(out, cfg.key, kKeySize);
    memcpy(out + kKeySize, cfg.uid, kHmacKeySize - kKeySize);
}
}  // namespace

OtpApplication::OtpApplication(SealedStorage& sealed, ISecureElement& se, TouchGate& touch, uint32_t serial,
                               IKeyboardOut* keyboard, ManagementApplet* mgmt, const DeviceConfig* config)
    : sealed_(sealed), se_(se), touch_(touch), serial_(serial), keyboard_(keyboard), mgmt_(mgmt), config_(config),
      begun_(false), pgmSeq_(0), valid_(), touchTriggered_(), ledInv_(), session_(), tstpReady_(false),
      tstpBase_(0), record_() {}

void OtpApplication::recordName(size_t slot, char out[12]) {
    snprintf(out, 12, "otp/slot%u", static_cast<unsigned>(slot + 1));
}

Status OtpApplication::begin() {
    if (begun_) return Status::Ok;
    uint8_t seq = 0;
    size_t len = 0;
    Status s = sealed_.raw().get(kStateRecord, &seq, 1, len);
    if (s == Status::Ok && len == 1) pgmSeq_ = seq;
    for (size_t i = 0; i < 2; ++i) {
        SlotConfig cfg;
        uint32_t counter = 0;
        valid_[i] = false;
        if (ok(load(i, cfg, counter))) {
            valid_[i] = true;
            refreshFlags(i, cfg);
        }
        cfg.wipe();
    }
    begun_ = true;
    return Status::Ok;
}

void OtpApplication::refreshFlags(size_t slot, const SlotConfig& cfg) {
    touchTriggered_[slot] = cfg.touchTriggered();
    ledInv_[slot] = (cfg.extFlags & kExtLedInv) != 0;
}

uint16_t OtpApplication::touchLevel() const {
    uint16_t level = 0;
    if (valid_[0]) level = static_cast<uint16_t>(level | kStateSlot1Valid | (touchTriggered_[0] ? kStateSlot1Touch : 0));
    if (valid_[1]) level = static_cast<uint16_t>(level | kStateSlot2Valid | (touchTriggered_[1] ? kStateSlot2Touch : 0));
    if ((valid_[0] && ledInv_[0]) || (valid_[1] && ledInv_[1])) level = static_cast<uint16_t>(level | kStateLedInv);
    return level;
}

void OtpApplication::status(uint8_t out[kStatusSize]) {
    begin();
    statusFromRam(out);
}

void OtpApplication::statusFromRam(uint8_t out[kStatusSize]) const {
    out[0] = kCompatVersion[0];
    out[1] = kCompatVersion[1];
    out[2] = kCompatVersion[2];
    out[3] = pgmSeq_;
    uint16_t level = touchLevel();
    out[4] = static_cast<uint8_t>(level);
    out[5] = static_cast<uint8_t>(level >> 8);
}

bool OtpApplication::isDataCommand(uint8_t cmd) {
    switch (cmd) {
        case kCmdDeviceSerial:
        case kCmdYk4Capabilities:
        case kCmdChalOtp1:
        case kCmdChalOtp2:
        case kCmdChalHmac1:
        case kCmdChalHmac2:
            return true;
        default:
            return false;
    }
}

// ---- Persistence ---------------------------------------------------------

Status OtpApplication::load(size_t slot, SlotConfig& cfg, uint32_t& counter) {
    char name[12];
    recordName(slot, name);
    size_t len = 0;
    Status s = sealed_.get(name, record_, sizeof record_, len);
    if (s == Status::Ok) {
        if (len != kRecordSize) {
            s = Status::Corrupted;
        } else {
            s = SlotConfig::parse(ByteView(record_, kConfigSize), cfg);
            if (s != Status::Ok) s = Status::Corrupted;
            counter = loadBe32(record_ + kConfigSize);
        }
    }
    secureZero(record_, sizeof record_);
    return s;
}

Status OtpApplication::store(size_t slot, const SlotConfig& cfg, uint32_t counter) {
    char name[12];
    recordName(slot, name);
    cfg.serialize(record_);
    storeBe32(record_ + kConfigSize, counter);
    Status s = sealed_.put(name, ByteView(record_, kRecordSize));
    secureZero(record_, sizeof record_);
    if (s == Status::Ok) {
        valid_[slot] = true;
        refreshFlags(slot, cfg);
    }
    return s;
}

Status OtpApplication::erase(size_t slot) {
    char name[12];
    recordName(slot, name);
    Status s = sealed_.remove(name);
    if (s != Status::Ok && s != Status::NotFound) return s;
    valid_[slot] = false;
    session_[slot] = Session();
    return Status::Ok;
}

Status OtpApplication::checkAccess(size_t slot, ByteView accCode) {
    if (!valid_[slot]) return Status::Ok;
    SlotConfig cur;
    uint32_t counter = 0;
    Status s = load(slot, cur, counter);
    if (s != Status::Ok) {
        cur.wipe();
        return s;
    }
    bool allowed = !cur.hasAccessCode() || ctEqual(accCode, ByteView(cur.accCode, kAccCodeSize));
    cur.wipe();
    return allowed ? Status::Ok : Status::AuthFailed;
}

Status OtpApplication::bumpSequence(bool slotsChanged) {
    if (slotsChanged && !valid_[0] && !valid_[1]) {
        pgmSeq_ = 0;
    } else {
        pgmSeq_ = static_cast<uint8_t>(pgmSeq_ + 1);
        if (pgmSeq_ == 0) pgmSeq_ = 1;
    }
    return sealed_.raw().put(kStateRecord, ByteView(&pgmSeq_, 1));
}

// ---- Configuration commands ------------------------------------------------

Status OtpApplication::writeConfig(size_t slot, ByteView data) {
    if (data.size() < kConfigSize) return Status::InvalidArgument;
    ByteView raw = data.sub(0, kConfigSize);
    uint8_t zeros[kAccCodeSize] = {0};
    ByteView acc = data.size() >= kConfigSize + kAccCodeSize ? data.sub(kConfigSize, kAccCodeSize)
                                                             : ByteView(zeros, kAccCodeSize);
    AHSM_TRY(checkAccess(slot, acc));

    if (allZero(raw.data(), kConfigSize)) {
        AHSM_TRY(erase(slot));
        return bumpSequence(true);
    }
    SlotConfig cfg;
    Status s = SlotConfig::parse(raw, cfg);
    if (s != Status::Ok) return s;
    if (slot == 1 && valid_[0]) {
        // TKTFLAG_PROTECT_CFG2 on slot 1 blocks writes to slot 2 unless
        // slot 2 is configured and carries the same flag.
        SlotConfig first;
        uint32_t c = 0;
        if (ok(load(0, first, c)) && (first.tktFlags & kTktProtectCfg2) != 0) {
            SlotConfig second;
            bool secondProtected = valid_[1] && ok(load(1, second, c)) && (second.tktFlags & kTktProtectCfg2) != 0;
            second.wipe();
            if (!secondProtected) {
                first.wipe();
                cfg.wipe();
                return Status::Denied;
            }
        }
        first.wipe();
    }
    uint32_t counter = 0;
    if (cfg.mode() == SlotMode::OathHotp) {
        // Initial moving factor: uid[4..5] holds IMF / 16 (yubikit imf()).
        counter = static_cast<uint32_t>(loadBe16(cfg.uid + 4)) << 4;
    }
    s = store(slot, cfg, counter);
    cfg.wipe();
    AHSM_TRY(s);
    session_[slot] = Session();
    return bumpSequence(true);
}

Status OtpApplication::updateConfig(size_t slot, ByteView data) {
    if (data.size() < kConfigSize) return Status::InvalidArgument;
    if (!valid_[slot]) return Status::InvalidState;
    SlotConfig upd;
    AHSM_TRY(SlotConfig::parse(data.sub(0, kConfigSize), upd));
    uint8_t zeros[kAccCodeSize] = {0};
    ByteView acc = data.size() >= kConfigSize + kAccCodeSize ? data.sub(kConfigSize, kAccCodeSize)
                                                             : ByteView(zeros, kAccCodeSize);
    Status s = checkAccess(slot, acc);
    if (s != Status::Ok) {
        upd.wipe();
        return s;
    }
    SlotConfig cur;
    uint32_t counter = 0;
    s = load(slot, cur, counter);
    if (s == Status::Ok && (cur.extFlags & kExtAllowUpdate) == 0) s = Status::Denied;
    if (s == Status::Ok) {
        cur.extFlags = static_cast<uint8_t>((cur.extFlags & ~kExtUpdateMask) | (upd.extFlags & kExtUpdateMask));
        cur.tktFlags = static_cast<uint8_t>((cur.tktFlags & ~kTktUpdateMask) | (upd.tktFlags & kTktUpdateMask));
        cur.cfgFlags = static_cast<uint8_t>((cur.cfgFlags & ~kCfgUpdateMask) | (upd.cfgFlags & kCfgUpdateMask));
        memcpy(cur.accCode, upd.accCode, kAccCodeSize);
        s = store(slot, cur, counter);
    }
    cur.wipe();
    upd.wipe();
    AHSM_TRY(s);
    return bumpSequence(true);
}

Status OtpApplication::swapSlots(ByteView data) {
    uint8_t zeros[kAccCodeSize] = {0};
    ByteView acc = data.size() >= kAccCodeSize ? data.sub(0, kAccCodeSize) : ByteView(zeros, kAccCodeSize);
    AHSM_TRY(checkAccess(0, acc));
    AHSM_TRY(checkAccess(1, acc));
    SlotConfig a, b;
    uint32_t ca = 0, cb = 0;
    bool va = valid_[0], vb = valid_[1];
    Status s = Status::Ok;
    if (va) s = load(0, a, ca);
    if (s == Status::Ok && vb) s = load(1, b, cb);
    if (s == Status::Ok) s = vb ? store(0, b, cb) : erase(0);
    if (s == Status::Ok) s = va ? store(1, a, ca) : erase(1);
    a.wipe();
    b.wipe();
    AHSM_TRY(s);
    session_[0] = Session();
    session_[1] = Session();
    return bumpSequence(true);
}

Status OtpApplication::writeNdef(size_t slot, ByteView data) {
    // No NFC interface: the NDEF record is validated for access and dropped.
    uint8_t zeros[kAccCodeSize] = {0};
    ByteView acc = data.size() >= kNdefSize + kAccCodeSize ? data.sub(kNdefSize, kAccCodeSize)
                                                           : ByteView(zeros, kAccCodeSize);
    AHSM_TRY(checkAccess(slot, acc));
    return bumpSequence(false);
}

// ---- Challenge-response --------------------------------------------------

Status OtpApplication::challengeHmac(size_t slot, ByteView data, ByteWriter& out) {
    if (!valid_[slot]) return Status::InvalidState;
    if (data.size() > kHmacChallengeSize) return Status::InvalidArgument;
    SlotConfig cfg;
    uint32_t counter = 0;
    AHSM_TRY(load(slot, cfg, counter));
    if (cfg.mode() != SlotMode::ChalRespHmac) {
        cfg.wipe();
        return Status::InvalidState;
    }
    size_t len = data.size();
    if (len == kHmacChallengeSize && (cfg.cfgFlags & kCfgHmacLt64) != 0) {
        // Variable-length challenge: the host padded it with a byte that
        // differs from its last byte; strip that padding.
        uint8_t pad = data[len - 1];
        while (len > 0 && data[len - 1] == pad) --len;
    }
    Status s = Status::Ok;
    if ((cfg.cfgFlags & kCfgChalBtnTrig) != 0) {
        uint8_t seconds = config_ != nullptr ? config_->challengeResponseTimeout() : kDefaultChalRespTimeout;
        if (seconds == 0) seconds = kDefaultChalRespTimeout;
        s = touch_.require(static_cast<uint32_t>(seconds) * 1000u);
    }
    if (s == Status::Ok) {
        uint8_t key[kHmacKeySize];
        uint8_t mac[kHmacResponseSize];
        hmacKey(cfg, key);
        hmac(HashAlg::Sha1, ByteView(key, sizeof key), data.sub(0, len), mac);
        out.bytes(mac, sizeof mac);
        secureZero(key, sizeof key);
        secureZero(mac, sizeof mac);
        s = out.status();
    }
    cfg.wipe();
    return s;
}

uint32_t OtpApplication::timestamp() {
    if (!tstpReady_) {
        uint8_t r[3] = {0, 0, 0};
        se_.random(r, sizeof r);
        // Start in the lower half so that the 24-bit counter does not wrap soon.
        tstpBase_ = ((static_cast<uint32_t>(r[0]) << 16) | (static_cast<uint32_t>(r[1]) << 8) | r[2]) & 0x7FFFFF;
        tstpBase_ -= (touch_.clock().millis() / 125u) & 0x7FFFFF;
        tstpReady_ = true;
    }
    return (tstpBase_ + touch_.clock().millis() / 125u) & 0xFFFFFF;  // 8 Hz
}

Status OtpApplication::nextToken(size_t slot, SlotConfig& cfg, uint32_t& counter, const uint8_t* uidOverride,
                                 uint8_t out[16]) {
    Session& ses = session_[slot];
    if (!ses.started) {
        // First use since power-up: new usage counter value, persisted first.
        if (counter >= kMaxUseCounter) return Status::Blocked;
        counter += 1;
        AHSM_TRY(store(slot, cfg, counter));
        ses.started = true;
        ses.counter = 0;
    }
    OtpTokenFields f;
    memcpy(f.uid, uidOverride != nullptr ? uidOverride : cfg.uid, kUidSize);
    f.useCtr = static_cast<uint16_t>(counter);
    f.timestamp = timestamp();
    f.sessionCtr = ses.counter;
    uint8_t rnd[2] = {0, 0};
    AHSM_TRY(se_.random(rnd, sizeof rnd));
    f.random = static_cast<uint16_t>(rnd[0] | (rnd[1] << 8));
    Status s = encryptToken(f, cfg.key, out);
    secureZero(&f, sizeof f);
    AHSM_TRY(s);
    ses.counter = static_cast<uint8_t>(ses.counter + 1);
    if (ses.counter == 0) ses.started = false;  // Session counter wrapped.
    return Status::Ok;
}

Status OtpApplication::challengeOtp(size_t slot, ByteView data, ByteWriter& out) {
    if (!valid_[slot]) return Status::InvalidState;
    if (data.size() < kOtpChallengeSize) return Status::InvalidArgument;
    SlotConfig cfg;
    uint32_t counter = 0;
    AHSM_TRY(load(slot, cfg, counter));
    Status s = cfg.mode() == SlotMode::ChalRespYubico ? Status::Ok : Status::InvalidState;
    if (s == Status::Ok && (cfg.cfgFlags & kCfgChalBtnTrig) != 0) {
        uint8_t seconds = config_ != nullptr ? config_->challengeResponseTimeout() : kDefaultChalRespTimeout;
        if (seconds == 0) seconds = kDefaultChalRespTimeout;
        s = touch_.require(static_cast<uint32_t>(seconds) * 1000u);
    }
    uint8_t token[16];
    if (s == Status::Ok) s = nextToken(slot, cfg, counter, data.data(), token);
    if (s == Status::Ok) {
        out.bytes(token, sizeof token);
        s = out.status();
    }
    secureZero(token, sizeof token);
    cfg.wipe();
    return s;
}

// ---- Dispatch --------------------------------------------------------------

Status OtpApplication::execute(uint8_t cmd, ByteView data, ByteWriter& out) {
    AHSM_TRY(begin());
    switch (cmd) {
        case kCmdConfig1:
            return writeConfig(0, data);
        case kCmdConfig2:
            return writeConfig(1, data);
        case kCmdUpdate1:
            return updateConfig(0, data);
        case kCmdUpdate2:
            return updateConfig(1, data);
        case kCmdSwap:
            return swapSlots(data);
        case kCmdNdef1:
            return writeNdef(0, data);
        case kCmdNdef2:
            return writeNdef(1, data);
        case kCmdDeviceSerial:
            out.u32(serial_);
            return out.status();
        case kCmdYk4Capabilities:
            if (mgmt_ == nullptr) return Status::NotSupported;
            return mgmt_->writeDeviceInfo(data.empty() ? 0 : data[0], out);
        case kCmdYk4SetDeviceInfo: {
            if (mgmt_ == nullptr) return Status::NotSupported;
            if (data.empty() || static_cast<size_t>(data[0]) + 1 > data.size()) return Status::InvalidArgument;
            // HID frames are zero padded: keep only the declared length.
            AHSM_TRY(mgmt_->writeConfig(data.sub(0, static_cast<size_t>(data[0]) + 1)));
            return bumpSequence(false);
        }
        case kCmdChalOtp1:
            return challengeOtp(0, data, out);
        case kCmdChalOtp2:
            return challengeOtp(1, data, out);
        case kCmdChalHmac1:
            return challengeHmac(0, data, out);
        case kCmdChalHmac2:
            return challengeHmac(1, data, out);
        case kCmdNav:
        case kCmdDeviceConfig:
        case kCmdScanMap:
        default:
            return Status::NotSupported;
    }
}

// ---- Typed output ------------------------------------------------------------

Status OtpApplication::generate(size_t slot, KeyboardTyper& typer) {
    AHSM_TRY(begin());
    if (slot > 1 || !valid_[slot]) return Status::InvalidState;
    SlotConfig cfg;
    uint32_t counter = 0;
    AHSM_TRY(load(slot, cfg, counter));
    typer.setNumericKeypad((cfg.extFlags & kExtUseNumericKeypad) != 0);
    const bool tabFirst = (cfg.tktFlags & kTktTabFirst) != 0;
    const bool tab1 = (cfg.tktFlags & kTktAppendTab1) != 0;
    const bool tab2 = (cfg.tktFlags & kTktAppendTab2) != 0;
    const bool cr = (cfg.tktFlags & kTktAppendCr) != 0;
    Status s = Status::Ok;
    char text[2 * (kFixedSize + 16) + 1];

    if (tabFirst) typer.appendKey(0, hid_usage::kTab);
    switch (cfg.mode()) {
        case SlotMode::YubicoOtp: {
            uint8_t token[16];
            s = nextToken(slot, cfg, counter, nullptr, token);
            if (s == Status::Ok) {
                modhexEncode(ByteView(cfg.fixed, cfg.fixedSize), text, sizeof text);
                typer.appendString(text, 2 * cfg.fixedSize);
                if (tab1) typer.appendKey(0, hid_usage::kTab);
                modhexEncode(ByteView(token, 16), text, sizeof text);
                typer.appendString(text, 32);
                if (tab2) typer.appendKey(0, hid_usage::kTab);
            }
            secureZero(token, sizeof token);
            break;
        }
        case SlotMode::OathHotp: {
            // Optional token identifier: the first 0, 1, 2 or all bytes in
            // modhex (OATH_FIXED_MODHEX* flags), the rest as decimal (BCD) nibbles.
            if (cfg.fixedSize > 0) {
                size_t modhexBytes = 0;
                uint8_t fm = cfg.cfgFlags & kCfgOathFixedModhex;
                if (fm == kCfgOathFixedModhex) modhexBytes = cfg.fixedSize;
                else if (fm == kCfgOathFixedModhex2) modhexBytes = 2;
                else if (fm == kCfgOathFixedModhex1) modhexBytes = 1;
                for (size_t i = 0; i < cfg.fixedSize; ++i) {
                    uint8_t b = cfg.fixed[i];
                    for (int shift = 4; shift >= 0; shift -= 4) {
                        uint8_t nib = static_cast<uint8_t>((b >> shift) & 0x0F);
                        char c = (i < modhexBytes || nib > 9) ? kModhexAlphabet[nib] : static_cast<char>('0' + nib);
                        typer.appendChar(c);
                    }
                }
                if (tab1) typer.appendKey(0, hid_usage::kTab);
            }
            unsigned digits = (cfg.cfgFlags & kCfgOathHotp8) != 0 ? 8 : 6;
            uint8_t key[kHmacKeySize];
            hmacKey(cfg, key);
            uint32_t used = counter;
            s = store(slot, cfg, counter + 1);  // Persist before revealing.
            if (s == Status::Ok) {
                uint32_t v = hotpValue(ByteView(key, sizeof key), used, digits);
                snprintf(text, sizeof text, digits == 8 ? "%08lu" : "%06lu", static_cast<unsigned long>(v));
                typer.appendString(text, digits);
                if (tab2) typer.appendKey(0, hid_usage::kTab);
            }
            secureZero(key, sizeof key);
            break;
        }
        case SlotMode::StaticPassword: {
            uint8_t codes[kFixedSize + kUidSize + kKeySize];
            memcpy(codes, cfg.fixed, kFixedSize);
            memcpy(codes + kFixedSize, cfg.uid, kUidSize);
            memcpy(codes + kFixedSize + kUidSize, cfg.key, kKeySize);
            for (size_t i = 0; i < sizeof codes && codes[i] != 0; ++i) typer.appendScanCode(codes[i]);
            secureZero(codes, sizeof codes);
            break;
        }
        case SlotMode::StaticTicket:
            s = Status::NotSupported;
            break;
        case SlotMode::ChalRespHmac:
        case SlotMode::ChalRespYubico:
            s = Status::InvalidState;
            break;
    }
    if (s == Status::Ok && cr) typer.appendKey(0, hid_usage::kEnter);
    secureZero(text, sizeof text);
    cfg.wipe();
    if (s == Status::Ok && typer.overflow()) s = Status::BufferTooSmall;
    if (s != Status::Ok) typer.clear();
    return s;
}

bool OtpApplication::onButton(PressKind kind) {
    if (keyboard_ == nullptr) return false;
    size_t slot = kind == PressKind::Short ? 0 : 1;
    if (!ok(begin()) || !valid_[slot] || !touchTriggered_[slot]) return false;
    KeyboardTyper typer;
    if (!ok(generate(slot, typer))) return false;
    bool typed = typer.flush(*keyboard_);
    return typed;
}

}  // namespace otp
}  // namespace ahsm
