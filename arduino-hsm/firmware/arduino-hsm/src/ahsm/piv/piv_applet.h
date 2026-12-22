// SPDX-License-Identifier: MIT
/**
 * @file piv_applet.h
 * @brief PIV card application (NIST SP 800-73-4) with the Yubico extensions.
 *
 * Implements the PIV applet selected by AID A0 00 00 03 08 00 00 10 00 01 00
 * so that yubico-piv-tool, ykman (protocol level), OpenSC (piv driver and
 * PKCS#11), libykcs11-style flows, ssh through PKCS#11 and smart-card logon
 * work unchanged.
 *
 * Commands (SP 800-73-4 Part 2 section 3 unless stated):
 *  - SELECT (3.1.1): application property template with the algorithms.
 *  - GET DATA / PUT DATA (3.1.2, 3.3.2), objects of Part 1 Table 3 plus
 *    the vendor range 5FFFxx (admin data, F9 certificate).
 *  - VERIFY (3.2.1, including P1=FF reset and the empty-data status query),
 *    CHANGE REFERENCE DATA (3.2.2), RESET RETRY COUNTER (3.2.3).
 *  - GENERAL AUTHENTICATE (3.2.4): management key mutual or external
 *    authentication (witness / challenge), RSA raw private operation,
 *    ECDSA P-256/P-384, Ed25519, ECDH P-256/P-384 and X25519.
 *  - GENERATE ASYMMETRIC KEY PAIR (3.3.2) with PIN/touch policies.
 *  - Yubico: SET MGMKEY (FF), IMPORT KEY (FE), GET VERSION (FD),
 *    RESET (FB), SET PIN RETRIES (FA), ATTEST (F9), GET SERIAL (F8),
 *    GET METADATA (F7), MOVE / DELETE KEY (F6).
 *
 * Key material never leaves the secure element: each asymmetric slot maps
 * to one SE object in the range oid::kPivBase + 0x00..0xFF (initially
 * kPivBase + slot; MOVE KEY reassigns objects between slots instead of
 * copying keys, which the SE cannot export).
 *
 * Persistence (see docs in piv_applet.cpp):
 *  - "pin/piv-pin", "pin/piv-puk": PinSlot records (sealed).
 *  - "piv/mgm": management key, algorithm, touch flag, default flag (sealed).
 *  - "piv/keys": per-slot algorithm, policies, origin, SE object (sealed,
 *    so a flash attacker cannot downgrade a PIN or touch policy).
 *  - "piv/o/<tag>": data objects. Public objects (certificates, CHUID,
 *    CCC, ...) are stored in plain flash; PIN-protected objects (printed
 *    information, biometrics) are sealed.
 *  - "piv/gen": card generation counter (changes the CHUID GUID on reset).
 */
#pragma once

#include "../apdu/apdu.h"
#include "../device/identity.h"
#include "../platform/touch_gate.h"
#include "../storage/pin.h"
#include "../storage/sealed_storage.h"
#include "piv_types.h"

namespace ahsm {

/**
 * Version reported by GET VERSION (INS FD).
 *
 * Host software gates features on this number, not on capabilities:
 * ykman requires >= 5.3 for GET METADATA, 5.4 for AES management keys,
 * 5.7 for RSA 3072/4096, Ed25519, X25519 and MOVE/DELETE KEY. Reporting our
 * own firmware version (0.1.0) would make those tools refuse features the
 * applet implements, so the PIV applet reports the protocol level it
 * implements (5.7.0). This is protocol compatibility, not branding: the
 * USB descriptors, ATR, CHUID and attestation subject names all identify
 * arduino-hsm. Set to {0, 0, 0} to report DeviceIdentity::version instead.
 */
#ifndef AHSM_PIV_REPORTED_VERSION
#define AHSM_PIV_REPORTED_VERSION {5, 7, 0}
#endif
static const uint8_t kPivReportedVersion[3] = AHSM_PIV_REPORTED_VERSION;

/**
 * Factory management key algorithm. YubiKey firmware < 5.7 uses 3DES,
 * 5.7 switched to AES-192; both keep the well-known bytes 0102..08 x3.
 * Since the applet reports 5.7, it follows 5.7 (AES-192). Tools discover
 * the type through GET METADATA. Override with -DAHSM_PIV_DEFAULT_MGM_ALG=0x03
 * for hosts that assume 3DES (yubico-piv-tool < 2.6).
 */
#ifndef AHSM_PIV_DEFAULT_MGM_ALG
#define AHSM_PIV_DEFAULT_MGM_ALG 0x0A
#endif
static const uint8_t kPivDefaultMgmAlg = AHSM_PIV_DEFAULT_MGM_ALG;

/**
 * When true, GET DATA of CHUID / CCC returns objects synthesized from the
 * serial number while none has been written (the YubiKey returns 6A82 and
 * expects `ykman piv objects generate chuid`). Windows smart-card logon and
 * some middleware need a CHUID, so arduino-hsm provides one out of the box.
 */
#ifndef AHSM_PIV_SYNTHESIZE_CHUID
#define AHSM_PIV_SYNTHESIZE_CHUID 1
#endif

class PivApplet : public IApplet {
public:
    /** Default PIN "123456", PUK "12345678" and retry counters (SP 800-73-4 leaves them to the issuer). */
    static const uint8_t kDefaultPinRetries = 3;
    static const uint8_t kDefaultPukRetries = 3;
    /** PIN/PUK are 6-8 bytes, padded with 0xFF to 8 bytes on the wire. */
    static const size_t kPinBlock = 8;
    static const size_t kPinMin = 6;

    /** Default management key bytes 01..08 repeated three times. */
    static const uint8_t kDefaultMgmKey[24];

    PivApplet(ISecureElement& se, SealedStorage& storage, TouchGate& touch, const DeviceIdentity& identity);

    /**
     * Load or create the persistent state: PIN/PUK with defaults, the
     * management key, slot metadata and, on first boot, the attestation
     * key (P-256 in slot F9) with its self-signed certificate (object
     * 5FFF01). @return storage or secure element errors.
     */
    Status begin();

    const char* name() const override { return "piv"; }
    ByteView aid() const override;
    uint16_t select(const Apdu& apdu, ByteWriter& out) override;
    void deselect() override;
    uint16_t process(const Apdu& apdu, ByteWriter& out) override;

    /** @return true while the PIN is verified in this session. */
    bool pinVerified() const { return pinVerified_; }
    /** @return true while the management key is authenticated. */
    bool mgmtAuthenticated() const { return mgmtAuth_; }

private:
    /** Persistent metadata of one asymmetric key slot. */
    struct SlotState {
        uint8_t alg;       ///< PIV algorithm id, 0 when the slot is empty.
        uint8_t pinPolicy; ///< Resolved (never "default").
        uint8_t touchPolicy;
        uint8_t origin;    ///< kOriginGenerated / kOriginImported.
        uint8_t object;    ///< SE object = oid::kPivBase + object.
    };
    enum class AuthStep : uint8_t { None, Witness, Challenge };

    // Command handlers (piv_applet.cpp).
    uint16_t cmdVerify(const Apdu& apdu);
    uint16_t cmdChangeReference(const Apdu& apdu);
    uint16_t cmdResetRetry(const Apdu& apdu);
    uint16_t cmdGetVersion(const Apdu& apdu, ByteWriter& out);
    uint16_t cmdGetSerial(const Apdu& apdu, ByteWriter& out);
    uint16_t cmdSetPinRetries(const Apdu& apdu);
    uint16_t cmdReset(const Apdu& apdu);
    uint16_t cmdSetMgmKey(const Apdu& apdu);
    uint16_t mgmtAuthenticate(const Apdu& apdu, ByteView dynAuth, ByteWriter& out);
    // Data objects (piv_data.cpp).
    uint16_t cmdGetData(const Apdu& apdu, ByteWriter& out);
    uint16_t cmdPutData(const Apdu& apdu);
    uint16_t writeDiscovery(ByteWriter& out);
    uint16_t writeSynthesized(uint32_t tag, ByteWriter& out);
    // Keys (piv_keys.cpp).
    uint16_t cmdAuthenticate(const Apdu& apdu, ByteWriter& out);
    uint16_t cmdGenerate(const Apdu& apdu, ByteWriter& out);
    uint16_t cmdImport(const Apdu& apdu);
    uint16_t cmdGetMetadata(const Apdu& apdu, ByteWriter& out);
    uint16_t cmdAttest(const Apdu& apdu, ByteWriter& out);
    uint16_t cmdMoveKey(const Apdu& apdu);
    uint16_t privateKeyOperation(uint8_t slot, uint8_t alg, ByteView dynAuth, ByteWriter& out);
    uint16_t checkKeyPolicies(const SlotState& st);
    Status writePublicKeyTemplate(const PublicKey& pub, ByteWriter& out);
    Status createAttestationKey();
    Status buildAttestation(uint8_t slot, ByteWriter& out);
    uint16_t parsePolicies(ByteView data, uint8_t slot, uint8_t& pinPolicy, uint8_t& touchPolicy);
    uint16_t allocateObject(uint8_t slot, uint8_t& object);
    ObjectId objectOf(const SlotState& st) const { return oid::kPivBase + st.object; }

    // State helpers.
    Status loadSlots();
    Status saveSlots();
    Status loadMgmt(uint8_t& alg, uint8_t* key, size_t& keyLen);
    Status saveMgmt(uint8_t alg, ByteView key, bool touch, bool isDefault);
    Status resetPinPuk(uint8_t pinRetries, uint8_t pukRetries);
    void clearSecurityState();
    static void objectKey(uint32_t tag, char* out);
    uint16_t pinStatus(PinSlot& slot, Status s);

    ISecureElement& se_;
    SealedStorage& storage_;
    TouchGate& touch_;
    const DeviceIdentity& identity_;
    PinSlot pin_;
    PinSlot puk_;

    SlotState slots_[piv::kKeySlotCount];
    uint8_t mgmAlg_;
    bool mgmTouch_;
    bool mgmDefault_;
    uint32_t generation_;

    // Volatile security status (cleared on SELECT / deselect).
    bool pinVerified_;
    bool pinFresh_;  ///< VERIFY since the last PIN-always operation.
    bool mgmtAuth_;
    AuthStep authStep_;
    uint8_t authAlg_;
    uint8_t authBuf_[16];  ///< Pending witness or challenge.

    /** Public key scratch (kept off the stack: ~530 bytes). */
    PublicKey pub_;
    /** Scratch for storage records (largest object plus framing). */
    uint8_t scratch_[kMaxStorageValue];
};

}  // namespace ahsm
