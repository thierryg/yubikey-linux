// SPDX-License-Identifier: MIT
/**
 * @file oath_applet.h
 * @brief YKOATH applet: OATH HOTP (RFC 4226) and TOTP (RFC 6238) codes.
 *
 * Implements the protocol published by Yubico
 * (https://developers.yubico.com/OATH/YKOATH_Protocol.html) as used by
 * ykman (yubikit/oath.py) and Yubico Authenticator. AID A0 00 00 05 27 21 01.
 *
 * | INS | Command        | Notes                                           |
 * |-----|----------------|-------------------------------------------------|
 * | A4  | SELECT         | 79 version, 71 salt (device id), 74/7B if locked |
 * | 01  | PUT            | 71 name, 73 type/alg/digits/key, 78 prop, 7A IMF |
 * | 02  | DELETE         | 71 name                                         |
 * | 03  | SET CODE       | 73 alg+key (empty: remove), 74 chal, 75 resp     |
 * | 04  | RESET          | P1P2 = DE AD                                    |
 * | 05  | RENAME         | 71 old name, 71 new name (YubiKey 5.3+)         |
 * | A1  | LIST           | 72 (type|alg) name, repeated                    |
 * | A2  | CALCULATE      | P2 bit 0: truncated (76) or full (75) response   |
 * | A3  | VALIDATE       | 75 response to the SELECT challenge, 74 host chal|
 * | A4  | CALCULATE ALL  | 71 name + 76/75, 77 (HOTP), 7C (touch)           |
 * | A5  | SEND REMAINING | rest of a 61xx response                         |
 *
 * Note that the property element of PUT is *not* a TLV: tag 78 is followed
 * by one property byte (0x01 only increasing challenges, 0x02 touch).
 *
 * Storage: every credential is one sealed record "oath/c/NN" (NN = slot,
 * hex), so seeds never reach flash in clear:
 *
 *     01 | typeAlg | digits | props | nameLen | name | keyLen | key |
 *     counter(4, BE) | lastChallenge(8)
 *
 * the access key is the sealed record "oath/key" (alg | key) and the
 * 8-byte random salt (the SELECT "name", used by hosts as device id and
 * as PBKDF2 salt) is the unsealed record "oath/salt". A RAM index of names
 * and attributes avoids unsealing every record for LIST.
 *
 * Capacity: kMaxCredentials = 64 (the YubiKey 5.7 capacity), names up to
 * 64 bytes, keys up to 128 bytes (one SHA-512 block; longer keys are
 * hashed by the host as per RFC 2104).
 *
 * Responses longer than the dispatcher buffer (LIST and CALCULATE ALL with
 * many long names) are produced in pages: the applet answers 61 00 and
 * continues on SEND REMAINING, exactly like a YubiKey.
 */
#pragma once

#include "../apdu/apdu.h"
#include "../crypto/hash.h"
#include "../platform/touch_gate.h"
#include "../storage/sealed_storage.h"

namespace ahsm {

class OathApplet : public IApplet {
public:
    static const uint8_t kAid[7];
    static const size_t kMaxCredentials = 64;
    static const size_t kMaxNameLength = 64;
    static const size_t kMaxKeyLength = 128;
    static const size_t kSaltLength = 8;
    static const size_t kChallengeLength = 8;

    /** Credential types (high nibble of the type/algorithm byte). */
    static const uint8_t kTypeHotp = 0x10;
    static const uint8_t kTypeTotp = 0x20;
    /** Algorithms (low nibble). */
    static const uint8_t kAlgSha1 = 0x01;
    static const uint8_t kAlgSha256 = 0x02;
    static const uint8_t kAlgSha512 = 0x03;
    /** Property bits. */
    static const uint8_t kPropIncreasing = 0x01;
    static const uint8_t kPropTouch = 0x02;

    OathApplet(SealedStorage& sealed, ISecureElement& se, TouchGate& touch);

    const char* name() const override { return "oath"; }
    ByteView aid() const override { return ByteView(kAid, sizeof kAid); }
    uint16_t select(const Apdu& apdu, ByteWriter& out) override;
    void deselect() override;
    uint16_t process(const Apdu& apdu, ByteWriter& out) override;
    uint8_t sendRemainingIns() const override { return 0xA5; }

    /** Number of stored credentials (loads the index if needed). */
    size_t count();

private:
    struct Entry {
        bool used;
        uint8_t typeAlg;
        uint8_t digits;
        uint8_t props;
        uint8_t nameLen;
        uint8_t name[kMaxNameLength];
    };
    /** Full credential, unsealed on demand. Wiped after use. */
    struct Credential {
        uint8_t typeAlg;
        uint8_t digits;
        uint8_t props;
        uint8_t nameLen;
        uint8_t name[kMaxNameLength];
        uint8_t keyLen;
        uint8_t key[kMaxKeyLength];
        uint32_t counter;
        uint8_t lastChallenge[kChallengeLength];
    };
    enum class Pending : uint8_t { None, List, CalculateAll };

    Status ensureLoaded();
    Status loadSalt();
    int find(ByteView name);
    static void recordKey(size_t slot, char out[12]);
    Status readCredential(size_t slot, Credential& c);
    Status writeCredential(size_t slot, const Credential& c);

    uint16_t doPut(const Apdu& apdu);
    uint16_t doDelete(const Apdu& apdu);
    uint16_t doSetCode(const Apdu& apdu);
    uint16_t doReset(const Apdu& apdu);
    uint16_t doRename(const Apdu& apdu);
    uint16_t doList(ByteWriter& out);
    uint16_t doCalculate(const Apdu& apdu, ByteWriter& out);
    uint16_t doValidate(const Apdu& apdu, ByteWriter& out);
    uint16_t doCalculateAll(const Apdu& apdu, ByteWriter& out);
    uint16_t continueList(ByteWriter& out);
    uint16_t continueCalculateAll(ByteWriter& out);

    /**
     * HMAC of the credential over @p challenge (TOTP) or the counter (HOTP),
     * written as tag || len || digits || value (truncated or full).
     */
    Status computeResponse(const Credential& c, ByteView challenge, bool truncate, ByteWriter& out);
    static bool algOf(uint8_t typeAlg, HashAlg& out);

    SealedStorage& sealed_;
    ISecureElement& se_;
    TouchGate& touch_;

    bool loaded_;
    Entry index_[kMaxCredentials];
    uint8_t salt_[kSaltLength];
    bool hasKey_;

    // Session state (reset by SELECT / deselect).
    bool unlocked_;
    uint8_t challenge_[kChallengeLength];

    // Paged LIST / CALCULATE ALL.
    Pending pending_;
    size_t cursor_;
    bool pendingTruncate_;
    uint8_t pendingChallenge_[kChallengeLength];
    size_t pendingChallengeLen_;

    uint8_t record_[256];
};

}  // namespace ahsm
