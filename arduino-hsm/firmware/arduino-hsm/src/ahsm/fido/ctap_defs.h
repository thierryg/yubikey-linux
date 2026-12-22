// SPDX-License-Identifier: MIT
/**
 * @file ctap_defs.h
 * @brief Constants of CTAP 2.1 (commands, status codes, flags) and U2F.
 *
 * References: "Client to Authenticator Protocol (CTAP)", FIDO Alliance,
 * Proposed Standard 2.1 (2021-06-15): §6 (authenticator API), §6.5
 * (PIN/UV auth protocols), §8 (CBOR), §11.2 (USB HID transport), §12
 * (extensions); "FIDO U2F Raw Message Formats" v1.2.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace ahsm {
namespace fido {

/** CTAP2 authenticator commands (first byte of a CTAPHID_CBOR message). */
namespace cmd {
static const uint8_t kMakeCredential = 0x01;
static const uint8_t kGetAssertion = 0x02;
static const uint8_t kGetInfo = 0x04;
static const uint8_t kClientPin = 0x06;
static const uint8_t kReset = 0x07;
static const uint8_t kGetNextAssertion = 0x08;
static const uint8_t kCredentialManagement = 0x0A;
static const uint8_t kSelection = 0x0B;
static const uint8_t kLargeBlobs = 0x0C;
static const uint8_t kConfig = 0x0D;
/** CTAP 2.1-PRE prototype of credentialManagement (still used by some hosts). */
static const uint8_t kCredentialManagementPreview = 0x41;
}  // namespace cmd

/** CTAP status codes (CTAP 2.1 §8.2). */
namespace err {
static const uint8_t kOk = 0x00;
static const uint8_t kInvalidCommand = 0x01;
static const uint8_t kInvalidParameter = 0x02;
static const uint8_t kInvalidLength = 0x03;
static const uint8_t kInvalidSeq = 0x04;
static const uint8_t kTimeout = 0x05;
static const uint8_t kChannelBusy = 0x06;
static const uint8_t kLockRequired = 0x0A;
static const uint8_t kInvalidChannel = 0x0B;
static const uint8_t kCborUnexpectedType = 0x11;
static const uint8_t kInvalidCbor = 0x12;
static const uint8_t kMissingParameter = 0x14;
static const uint8_t kLimitExceeded = 0x15;
static const uint8_t kLargeBlobStorageFull = 0x18;
static const uint8_t kCredentialExcluded = 0x19;
static const uint8_t kProcessing = 0x21;
static const uint8_t kInvalidCredential = 0x22;
static const uint8_t kUserActionPending = 0x23;
static const uint8_t kOperationPending = 0x24;
static const uint8_t kNoOperations = 0x25;
static const uint8_t kUnsupportedAlgorithm = 0x26;
static const uint8_t kOperationDenied = 0x27;
static const uint8_t kKeyStoreFull = 0x28;
static const uint8_t kUnsupportedOption = 0x2B;
static const uint8_t kInvalidOption = 0x2C;
static const uint8_t kKeepaliveCancel = 0x2D;
static const uint8_t kNoCredentials = 0x2E;
static const uint8_t kUserActionTimeout = 0x2F;
static const uint8_t kNotAllowed = 0x30;
static const uint8_t kPinInvalid = 0x31;
static const uint8_t kPinBlocked = 0x32;
static const uint8_t kPinAuthInvalid = 0x33;
static const uint8_t kPinAuthBlocked = 0x34;
static const uint8_t kPinNotSet = 0x35;
static const uint8_t kPuatRequired = 0x36;
static const uint8_t kPinPolicyViolation = 0x37;
static const uint8_t kRequestTooLarge = 0x39;
static const uint8_t kActionTimeout = 0x3A;
static const uint8_t kUpRequired = 0x3B;
static const uint8_t kUvBlocked = 0x3C;
static const uint8_t kIntegrityFailure = 0x3D;
static const uint8_t kInvalidSubcommand = 0x3E;
static const uint8_t kUvInvalid = 0x3F;
static const uint8_t kUnauthorizedPermission = 0x40;
static const uint8_t kOther = 0x7F;
}  // namespace err

/** Authenticator data flags (WebAuthn §6.1). */
namespace flags {
static const uint8_t kUp = 0x01;
static const uint8_t kUv = 0x04;
static const uint8_t kAt = 0x40;
static const uint8_t kEd = 0x80;
}  // namespace flags

/** COSE algorithm identifiers. */
namespace cose {
static const int64_t kEs256 = -7;
static const int64_t kEdDsa = -8;
static const int64_t kEcdhEsHkdf256 = -25;
}  // namespace cose

/** pinUvAuthToken permissions (CTAP 2.1 §6.5.5.7). */
namespace perm {
static const uint8_t kMakeCredential = 0x01;
static const uint8_t kGetAssertion = 0x02;
static const uint8_t kCredentialManagement = 0x04;
static const uint8_t kBioEnrollment = 0x08;
static const uint8_t kLargeBlobWrite = 0x10;
static const uint8_t kAuthenticatorConfig = 0x20;
}  // namespace perm

/** credProtect policy values (CTAP 2.1 §12.1). */
namespace credprotect {
static const uint8_t kUvOptional = 1;
static const uint8_t kUvOptionalWithCredentialIdList = 2;
static const uint8_t kUvRequired = 3;
}  // namespace credprotect

// ---- Device limits (reported in authenticatorGetInfo) ----------------------

/** Largest CTAPHID message (57 + 128 * 59 bytes, CTAP 2.1 §11.2.4). */
static const size_t kMaxMessageSize = 7609;
/** Discoverable credential slots (SE objects oid::kFidoResidentBase + n). */
static const uint8_t kMaxResidentCredentials = 32;
/** maxCredentialCountInList. */
static const uint8_t kMaxCredentialCountInList = 8;
/** maxCredentialIdLength (our IDs are 81 or 113 bytes). */
static const uint8_t kMaxCredentialIdLength = 128;
/** maxCredBlobLength. */
static const uint8_t kMaxCredBlobLength = 32;
/** maxSerializedLargeBlobArray. */
static const size_t kMaxLargeBlobArray = 1024;
/** maxRPIDsForSetMinPINLength. */
static const uint8_t kMaxMinPinLengthRpIds = 4;
/** Default and smallest minimum PIN length (code points). */
static const uint8_t kDefaultMinPinLength = 4;
/** PIN retries (CTAP 2.1 §6.5.2.1: 8). */
static const uint8_t kPinMaxRetries = 8;
/** Consecutive wrong PINs before a power cycle is required. */
static const uint8_t kPinMaxConsecutiveFailures = 3;
/** authenticatorReset is accepted this long after power-up. */
static const uint32_t kResetWindowMs = 10000;
/** pinUvAuthToken lifetime after issuance. */
static const uint32_t kPinTokenLifetimeMs = 10u * 60u * 1000u;
/** authenticatorGetNextAssertion must follow within this delay. */
static const uint32_t kNextAssertionTimeoutMs = 30000;
/** Longest stored relying party id / user name / display name. */
static const size_t kMaxRpIdLength = 128;
static const size_t kMaxUserIdLength = 64;
static const size_t kMaxUserNameLength = 64;

}  // namespace fido
}  // namespace ahsm
