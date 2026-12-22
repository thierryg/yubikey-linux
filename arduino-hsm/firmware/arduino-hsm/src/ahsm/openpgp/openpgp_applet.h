// SPDX-License-Identifier: MIT
/**
 * @file openpgp_applet.h
 * @brief OpenPGP card application (specification version 3.4.1).
 *
 * Implements "Functional Specification of the OpenPGP application on ISO
 * Smart Card Operating Systems", version 3.4.1 (gnupg.org/ftp/specs/), at the
 * level of a YubiKey 5 OpenPGP applet, so that GnuPG (scdaemon), OpenSSH via
 * gpg-agent, OpenKeychain and `ykman openpgp` work unchanged:
 *
 *  - SELECT, GET DATA / GET NEXT DATA / SELECT DATA (§7.2.6-7.2.8), every
 *    DO of §4.4.1 including 6E, 65, 7A, 7F21 (three certificates), private
 *    DOs 0101-0104, KDF-DO F9, algorithm information FA, 7F66 and 7F74.
 *  - PUT DATA (even and odd INS, §7.2.9), including the private key import
 *    template (§4.4.3.12) and algorithm attribute changes (§4.4.3.9).
 *  - VERIFY (P1 00 and FF), CHANGE REFERENCE DATA, RESET RETRY COUNTER
 *    (§7.2.2-7.2.5), default PINs 123456 / 12345678, retry counters 3/3/3.
 *  - GENERATE ASYMMETRIC KEY PAIR (§7.2.14), PSO:COMPUTE DIGITAL SIGNATURE
 *    (§7.2.10), PSO:DECIPHER (§7.2.11, RSA and ECDH), INTERNAL AUTHENTICATE
 *    (§7.2.13), GET CHALLENGE (§7.2.15).
 *  - Digital signature counter, user interaction flags (touch policies
 *    D6-D8, §4.1.3.2), KDF-DO (§4.3.2), TERMINATE DF / ACTIVATE FILE
 *    factory reset (§7.2.16-7.2.17).
 *  - Yubico extensions used by ykman: GET VERSION (INS F1) and SET PIN
 *    RETRIES (INS F2).
 *
 * Private keys live only in the secure element (oid::kOpenPgpSig/Dec/Aut);
 * imported key material is wiped from RAM right after
 * ISecureElement::importPrivate(). Every other persistent value is stored
 * sealed under "pgp/..." (PINs under "pin/pgp-*" via PinSlot).
 *
 * AID: D2 76 00 01 24 01 | 03 04 (version 3.4) | FF FE (manufacturer) |
 * serial (4 bytes, DeviceIdentity::serial) | 00 00. The manufacturer
 * 0xFFFE lies in the range FF00-FFFE that the specification and GnuPG
 * reserve for cards with an unmanaged (randomly assigned) serial number,
 * which matches our serial derived from the SE050 unique id. No vendor
 * number is claimed.
 */
#pragma once

#include "../apdu/apdu.h"
#include "../device/identity.h"
#include "../platform/touch_gate.h"
#include "../se/secure_element.h"
#include "../storage/pin.h"
#include "../storage/sealed_storage.h"
#include "algorithm_attributes.h"

namespace ahsm {
namespace openpgp {

/** Manufacturer ID in the AID (unmanaged serial number range). */
static const uint16_t kManufacturerId = 0xFFFE;
/** Largest cardholder certificate (7F21) per occurrence. */
static const size_t kMaxCertificate = 3072;
/** Largest special DO (URL, login data, private DOs, KDF-DO). */
static const size_t kMaxSpecialDo = 255;
/** Largest GET CHALLENGE answer. */
static const size_t kMaxChallenge = 2048;
/** Largest PIN (any format) accepted by VERIFY / CHANGE / RESET. */
static const size_t kMaxPinLength = 127;
/** Minimal PW1 length; PW3 and the resetting code need kMinPw3Length. */
static const size_t kMinPw1Length = 6;
static const size_t kMinPw3Length = 8;
/** Touch cache window for the "cached" UIF values 03/04 (YubiKey: 15 s). */
static const uint32_t kUifCacheMs = 15000;

/** User interaction flag values (first byte of D6/D7/D8). */
enum Uif : uint8_t {
    kUifOff = 0x00,
    kUifOn = 0x01,
    kUifFixed = 0x02,        ///< Enabled; can only be cleared by a reset.
    kUifCached = 0x03,       ///< Touch valid for kUifCacheMs (Yubico).
    kUifCachedFixed = 0x04,  ///< Cached and fixed (Yubico).
};

/** Key status in DO DE (key information). */
enum KeyStatus : uint8_t {
    kKeyAbsent = 0x00,
    kKeyGenerated = 0x01,
    kKeyImported = 0x02,
};

/**
 * Persistent card state other than the free-form DOs: stored as one sealed
 * record "pgp/state" (see OpenPgpApplet::saveState for the layout).
 */
struct PgpState {
    bool terminated = false;          ///< TERMINATE DF done, waiting for ACTIVATE.
    bool pw1Multi = true;             ///< C4 byte 1: PW1 valid for several signatures.
    uint32_t sigCount = 0;            ///< Digital signature counter (24 bits).
    uint8_t rcMaxRetries = 3;         ///< Retry budget of the resetting code.
    uint8_t keyStatus[kSlotCount] = {};
    uint8_t uif[kSlotCount] = {};
    AlgorithmAttributes attr[kSlotCount];
    uint8_t fp[kSlotCount][20] = {};     ///< C7, C8, C9.
    uint8_t caFp[kSlotCount][20] = {};   ///< CA, CB, CC.
    uint8_t date[kSlotCount][4] = {};    ///< CE, CF, D0.
};

/** The OpenPGP card applet. */
class OpenPgpApplet : public IApplet {
public:
    /**
     * @param se        secure element holding the three private keys.
     * @param storage   sealed storage for DOs, state and PINs.
     * @param touch     user presence gate used for the UIF policies.
     * @param identity  device identity (serial number in the AID).
     */
    OpenPgpApplet(ISecureElement& se, SealedStorage& storage, TouchGate& touch, const DeviceIdentity& identity);

    /**
     * Load the persistent state, creating the factory defaults (default
     * PINs, RSA 2048 attributes, or NIST P-256 when the SE lacks RSA) on
     * first use. Must be called once before the applet is registered.
     * @return Ok, or the storage / SE error (the applet then answers 6985
     *         to every command).
     */
    Status begin();

    const char* name() const override { return "openpgp"; }
    ByteView aid() const override { return ByteView(aid_, sizeof aid_); }
    uint16_t select(const Apdu& apdu, ByteWriter& out) override;
    void deselect() override;
    uint16_t process(const Apdu& apdu, ByteWriter& out) override;

    /** Current persistent state (tests and diagnostics). */
    const PgpState& state() const { return state_; }

private:
    // Commands.
    uint16_t getData(uint16_t tag, ByteWriter& out);
    uint16_t getNextData(const Apdu& apdu, ByteWriter& out);
    uint16_t selectData(const Apdu& apdu);
    uint16_t putData(uint16_t tag, ByteView data);
    uint16_t putDataOdd(const Apdu& apdu);
    uint16_t verify(const Apdu& apdu);
    uint16_t changeReferenceData(const Apdu& apdu);
    uint16_t resetRetryCounter(const Apdu& apdu);
    uint16_t generate(const Apdu& apdu, ByteWriter& out);
    uint16_t pso(const Apdu& apdu, ByteWriter& out);
    uint16_t internalAuthenticate(const Apdu& apdu, ByteWriter& out);
    uint16_t getChallenge(const Apdu& apdu, ByteWriter& out);
    uint16_t terminate();
    uint16_t activate();
    uint16_t getVersion(ByteWriter& out);
    uint16_t setPinRetries(const Apdu& apdu);

    // Building blocks.
    uint16_t importKey(ByteView data);
    uint16_t putAttributes(KeySlot slot, ByteView data);
    uint16_t putKdf(ByteView data);
    uint16_t putUif(KeySlot slot, ByteView data);
    uint16_t putResettingCode(ByteView data);
    uint16_t sign(KeySlot slot, ByteView data, ByteWriter& out);
    uint16_t decipher(ByteView data, ByteWriter& out);
    uint16_t requireTouch(KeySlot slot);
    uint16_t writePublicKey(KeySlot slot, ByteWriter& out);
    uint16_t writeApplicationData(ByteWriter& out);
    bool writeDiscretionary(ByteWriter& out);
    uint16_t writeCardholder(ByteWriter& out);
    bool writeSecuritySupport(ByteWriter& out);
    bool writeAlgorithmInformation(ByteWriter& out);
    bool writePwStatus(ByteWriter& out);
    bool writeExtendedCapabilities(ByteWriter& out);
    bool writeKeyInformation(ByteWriter& out);
    uint16_t writeDoTlv(uint16_t tag, ByteWriter& out);
    uint16_t readDo(const char* key, ByteWriter& out);
    uint16_t storeDo(const char* key, ByteView value);
    Status saveState(const PgpState& s);
    Status loadState();
    void defaultState(PgpState& s);
    Status factoryReset();
    Status setDefaultPins();
    void clearSession();
    KeyType slotKeyType(KeySlot slot);

    static ObjectId slotOid(KeySlot slot);
    static void doKey(char* out, uint16_t tag);

    ISecureElement& se_;
    SealedStorage& storage_;
    TouchGate& touch_;
    const DeviceIdentity& identity_;

    uint8_t aid_[16];
    PinSlot pw1_;
    PinSlot pw3_;
    PinSlot rc_;
    PgpState state_;
    bool ready_;

    // Session (volatile) access status.
    bool pw1Sign_;   ///< PW1 verified in mode 81 (signature).
    bool pw1Other_;  ///< PW1 verified in mode 82 (decipher, auth, DOs).
    bool pw3Ok_;     ///< PW3 verified.
    uint8_t certOccurrence_;  ///< SELECT DATA occurrence for 7F21.

    // Scratch buffers (kept off the stack; wiped after use).
    uint8_t scratch_[kMaxRsaBytes];
    uint8_t scratch2_[kMaxRsaBytes];
    uint8_t doBuf_[kMaxCertificate + 16];
    PublicKey pub_;
};

}  // namespace openpgp
}  // namespace ahsm
