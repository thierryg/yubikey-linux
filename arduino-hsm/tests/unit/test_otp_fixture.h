// SPDX-License-Identifier: MIT
// Shared fixture of the OTP application tests (CCID applet and HID frames).
#pragma once

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <memory>
#include <string>
#include <vector>

#include "ahsm/mgmt/management_applet.h"
#include "ahsm/otp/hid_frame.h"
#include "ahsm/otp/otp_applet.h"
#include "ahsm/otp/otp_application.h"
#include "fakes.h"

namespace ahsm {
namespace test {

typedef std::vector<uint8_t> Bytes;

/** Records what the OTP slots type. */
class FakeKeyboard : public IKeyboardOut {
public:
    bool typeKeys(const uint8_t* modifiers, const uint8_t* usages, size_t count) override {
        std::string s;
        for (size_t i = 0; i < count; ++i) s += decode(modifiers[i], usages[i]);
        typed.push_back(s);
        return true;
    }
    /** Decode a key press back to text (US layout subset used by the tests). */
    static std::string decode(uint8_t mod, uint8_t usage) {
        bool shift = (mod & 0x22) != 0;
        if (usage >= 0x04 && usage <= 0x1D) return std::string(1, static_cast<char>((shift ? 'A' : 'a') + usage - 4));
        if (usage >= 0x1E && usage <= 0x26) return std::string(1, static_cast<char>('1' + usage - 0x1E));
        if (usage == 0x27) return "0";
        if (usage >= 0x59 && usage <= 0x61) return std::string(1, static_cast<char>('1' + usage - 0x59));
        if (usage == 0x62) return "0";
        if (usage == 0x28) return "\n";
        if (usage == 0x2B) return "\t";
        return "?";
    }
    std::vector<std::string> typed;
};

/** Configuration record builder mirroring yubikit _build_config(). */
inline Bytes buildConfig(const Bytes& fixed, const Bytes& uid, const Bytes& key, uint8_t ext, uint8_t tkt, uint8_t cfg,
                         const Bytes& acc = Bytes(6, 0)) {
    otp::SlotConfig c;
    if (!fixed.empty()) memcpy(c.fixed, fixed.data(), fixed.size());
    c.fixedSize = static_cast<uint8_t>(fixed.size());
    if (!uid.empty()) memcpy(c.uid, uid.data(), uid.size());
    if (!key.empty()) memcpy(c.key, key.data(), key.size());
    if (!acc.empty()) memcpy(c.accCode, acc.data(), acc.size());
    c.extFlags = ext;
    c.tktFlags = tkt;
    c.cfgFlags = cfg;
    Bytes out(otp::kConfigSize);
    c.serialize(out.data());
    return out;
}

inline Bytes hmacSha1(const Bytes& key, const Bytes& msg) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), msg.data(), msg.size(), out, &n);
    return Bytes(out, out + n);
}

/** AES-128-ECB decryption of one block (independent implementation). */
inline Bytes aesDecrypt(const Bytes& key, const Bytes& block) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr, key.data(), nullptr);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    Bytes out(32);
    int n = 0, m = 0;
    EVP_DecryptUpdate(ctx, out.data(), &n, block.data(), static_cast<int>(block.size()));
    EVP_DecryptFinal_ex(ctx, out.data() + n, &m);
    EVP_CIPHER_CTX_free(ctx);
    out.resize(static_cast<size_t>(n + m));
    return out;
}

const uint8_t kExtDefault = otp::kExtSerialApiVisible | otp::kExtAllowUpdate;
const uint32_t kSerial = 12345678;

/** OTP application with CCID applet, HID transport, management and keyboard. */
struct OtpFixture : public ::testing::Test {
    OtpFixture() : touch(env.presence, env.clock), config(env.storage) { rebuild(); }

    void rebuild() {
        mgmt.reset(new ManagementApplet(config, env.sealed, kSerial));
        app.reset(new otp::OtpApplication(env.sealed, env.se, touch, kSerial, &keyboard, mgmt.get(), &config));
        app->begin();
        applet.reset(new otp::OtpApplet(*app));
        hid.reset(new otp::OtpHidTransport(*app, touch));
        dispatcher.reset(new ApduDispatcher());
        dispatcher->add(applet.get());
        dispatcher->add(mgmt.get());
    }

    RApdu select() { return transmit(*dispatcher, apdu(0x00, 0xA4, 0x04, 0x00, hex("A0 00 00 05 27 20 01"))); }
    /** INS 01 with the slot command in P1. */
    RApdu cmd(uint8_t slotCmd, const Bytes& data = {}) {
        return transmit(*dispatcher, apdu(0x00, 0x01, slotCmd, 0x00, data));
    }
    /** Write a configuration (52 bytes + current access code). */
    RApdu write(uint8_t slotCmd, const Bytes& record, const Bytes& curAcc = Bytes(6, 0)) {
        Bytes d = record;
        d.insert(d.end(), curAcc.begin(), curAcc.end());
        return cmd(slotCmd, d);
    }

    TestEnv env;
    TouchGate touch;
    DeviceConfig config;
    FakeKeyboard keyboard;
    std::unique_ptr<ManagementApplet> mgmt;
    std::unique_ptr<otp::OtpApplication> app;
    std::unique_ptr<otp::OtpApplet> applet;
    std::unique_ptr<otp::OtpHidTransport> hid;
    std::unique_ptr<ApduDispatcher> dispatcher;
};

}  // namespace test
}  // namespace ahsm
