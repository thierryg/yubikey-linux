// SPDX-License-Identifier: MIT
/**
 * @file ctap2.h
 * @brief CTAP 2.1 authenticator API (CTAP 2.1 §6).
 *
 * Implemented commands:
 *  - authenticatorMakeCredential (0x01): ES256 and EdDSA, discoverable and
 *    non-discoverable credentials, excludeList, "packed" self attestation,
 *    extensions credProtect, hmac-secret, credBlob, largeBlobKey,
 *    minPinLength; makeCredUvNotRqd.
 *  - authenticatorGetAssertion (0x02) / GetNextAssertion (0x08): allowList
 *    or discoverable credentials (newest first), up=false (silent) probes,
 *    extensions hmac-secret (protocols 1 and 2), credBlob, largeBlobKey.
 *  - authenticatorGetInfo (0x04).
 *  - authenticatorClientPIN (0x06): see client_pin.h.
 *  - authenticatorReset (0x07): only within kResetWindowMs of power-up,
 *    with a touch.
 *  - authenticatorCredentialManagement (0x0A, and the 2.1-PRE 0x41 alias):
 *    getCredsMetadata, enumerateRPs, enumerateCredentials,
 *    deleteCredential, updateUserInformation.
 *  - authenticatorSelection (0x0B).
 *  - authenticatorLargeBlobs (0x0C): serialized array up to
 *    kMaxLargeBlobArray bytes stored in "fido/lb".
 *  - authenticatorConfig (0x0D): toggleAlwaysUv, setMinPINLength.
 *    enableEnterpriseAttestation is not supported ("ep" absent from
 *    getInfo; the subcommand answers CTAP2_ERR_INVALID_SUBCOMMAND).
 *
 * Not implemented: built-in user verification (no fingerprint sensor, so
 * no "uv" option, bioEnrollment, getPinUvAuthTokenUsingUvWithPermissions),
 * enterprise attestation, batch attestation for CTAP2 (self attestation
 * only), the CTAP 2.2 extensions (hmac-secret-mc, thirdPartyPayment).
 *
 * User presence goes through TouchGate::require(); the caller (FidoAuthenticator)
 * installs the transport's IWaitObserver on the gate, so CTAPHID_CANCEL
 * ends a wait with CTAP2_ERR_KEEPALIVE_CANCEL.
 */
#pragma once

#include "../device/identity.h"
#include "../platform/touch_gate.h"
#include "client_pin.h"
#include "credential.h"

namespace ahsm {
namespace fido {

/** Persistent authenticatorConfig settings (sealed record "fido/cfg"). */
struct AuthenticatorConfig {
    bool alwaysUv = false;
    PinPolicy policy;
    uint8_t rpIdCount = 0;
    /** SHA-256 of the RP ids allowed to read minPinLength. */
    uint8_t rpIdHashes[kMaxMinPinLengthRpIds][32] = {};
};

class Ctap2 {
public:
    Ctap2(ISecureElement& se, SealedStorage& storage, TouchGate& touch, IClock& clock, const DeviceIdentity& identity);

    /**
     * Load state, create the wrapping salt and key agreement key, record
     * the power-up time for the reset window.
     */
    Status begin();

    /**
     * Execute one CTAP2 request (command byte || CBOR parameters).
     * @param out receives status byte || CBOR response.
     * @return number of bytes written (>= 1), or 0 when @p cap is 0.
     */
    size_t process(ByteView request, uint8_t* out, size_t cap);

    /** True when authenticatorConfig turned alwaysUv on (U2F is then disabled). */
    bool alwaysUv() const { return config_.alwaysUv; }

    CredentialStore& credentials() { return creds_; }
    ClientPin& clientPin() { return pin_; }

    /** Collect user presence. @return err::kOk, kUserActionTimeout or kKeepaliveCancel. */
    uint8_t requireUp();

    /** Next signature counter value (global counter in the SE). */
    Status nextCounter(uint32_t& value) { return se_.counterIncrement(oid::kFidoCounter, value); }

private:
    // Command handlers: return a CTAP status; on success the response map
    // has been written to @p w.
    uint8_t dispatch(uint8_t command, ByteView params, CborWriter& w);
    uint8_t makeCredential(const CborItem& params, CborWriter& w);
    uint8_t getAssertion(const CborItem& params, CborWriter& w);
    uint8_t getNextAssertion(CborWriter& w);
    uint8_t getInfo(CborWriter& w);
    uint8_t reset();
    uint8_t selection();
    uint8_t credentialManagement(const CborItem& params, CborWriter& w);
    uint8_t largeBlobs(const CborItem& params, CborWriter& w);
    uint8_t config(const CborItem& params);

    /** Answer to a zero-length pinUvAuthParam (§6.1.2 step 1, §6.2.2 step 1). */
    uint8_t zeroLengthPinUvAuthParam();
    /**
     * Sign and write one assertion response for @p info (state in assertion_).
     * @param rec    the record of a discoverable credential, else nullptr.
     * @param credId the credential ID to return (as sent by the platform).
     * @param total  numberOfCredentials to report (only written when > 1).
     */
    uint8_t writeAssertion(const CredentialInfo& info, const ResidentRecord* rec, ByteView credId, size_t total,
                           CborWriter& w);
    /** Write the user entity of @p rec. */
    void writeUser(const ResidentRecord& rec, bool details, CborWriter& w);
    /** Write a public key credential descriptor. */
    static void writeDescriptor(ByteView id, CborWriter& w);

    uint8_t credMgmtEnumerateRps(bool begin, CborWriter& w);
    uint8_t credMgmtEnumerateCreds(bool begin, ByteView rpIdHash, CborWriter& w);
    uint8_t credMgmtWriteCredential(uint8_t slot, bool withTotal, size_t total, CborWriter& w);
    bool findResidentById(ByteView credId, uint8_t& slot);

    Status loadConfig();
    Status saveConfig();
    Status loadLargeBlob(uint8_t* out, size_t cap, size_t& len);

    ISecureElement& se_;
    SealedStorage& storage_;
    TouchGate& touch_;
    IClock& clock_;
    const DeviceIdentity& identity_;
    AuthenticatorConfig config_;
    CredentialStore creds_;
    ClientPin pin_;
    uint32_t powerUpMs_;

    /** State kept between GetAssertion and GetNextAssertion. */
    struct AssertionState {
        bool active = false;
        uint32_t lastMs = 0;
        uint8_t rpIdHash[32];
        uint8_t clientDataHash[32];
        bool up = false;
        bool uv = false;
        uint8_t slots[kMaxResidentCredentials];
        uint8_t count = 0;
        uint8_t next = 0;
        bool wantCredBlob = false;
        bool wantLargeBlobKey = false;
        bool hmacSecret = false;
        uint8_t hsProtocol = 0;
        uint8_t hsShared[64];
        uint8_t salts[64];
        size_t saltLen = 0;
    } assertion_;
    void clearAssertion();

    /** State kept between credentialManagement "begin" and "next" calls. */
    struct CredMgmtState {
        bool rpsActive = false;
        bool credsActive = false;
        uint8_t slots[kMaxResidentCredentials];
        uint8_t count = 0;
        uint8_t next = 0;
    } credMgmt_;

    /** authenticatorLargeBlobs write in progress. */
    struct LargeBlobWrite {
        bool active = false;
        size_t expectedLength = 0;
        size_t expectedOffset = 0;
        uint8_t data[kMaxLargeBlobArray];
    } lbWrite_;

    // Scratch buffers (members, not stack: the M7 main stack is small).
    uint8_t authData_[512];
    uint8_t lbBuffer_[kMaxLargeBlobArray + 32];
    ResidentRecord record_;
};

}  // namespace fido
}  // namespace ahsm
