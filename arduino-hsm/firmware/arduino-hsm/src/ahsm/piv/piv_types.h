// SPDX-License-Identifier: MIT
/**
 * @file piv_types.h
 * @brief Constants of the PIV card application and the Yubico extensions.
 *
 * References:
 *  - NIST SP 800-73-4 Part 1 (data model: objects, tags, Table 3 APT,
 *    Table 2 discovery object) and Part 2 (card commands, section 3).
 *  - NIST SP 800-78-4 Table 6-2 (cryptographic mechanism identifiers).
 *  - Yubico PIV extensions as implemented by yubico-piv-tool and
 *    yubikit (yubikey-manager) `yubikit/piv.py`: instructions F6-FF,
 *    algorithm identifiers 05/16/E0/E1, PIN/touch policy tags AA/AB,
 *    GET METADATA tags 01-08.
 *
 * These are protocol identifiers that host tools send; they carry no
 * branding.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "../se/secure_element.h"

namespace ahsm {
namespace piv {

// ---- Instructions (SP 800-73-4 Part 2 section 3, Yubico extensions) -------
static const uint8_t kInsVerify = 0x20;
static const uint8_t kInsChangeReference = 0x24;
static const uint8_t kInsResetRetry = 0x2C;
static const uint8_t kInsGenerate = 0x47;
static const uint8_t kInsAuthenticate = 0x87;
static const uint8_t kInsGetData = 0xCB;
static const uint8_t kInsPutData = 0xDB;
static const uint8_t kInsMoveKey = 0xF6;         ///< Yubico 5.7: move / delete key.
static const uint8_t kInsGetMetadata = 0xF7;     ///< Yubico 5.3.
static const uint8_t kInsGetSerial = 0xF8;       ///< Yubico 5.0.
static const uint8_t kInsAttest = 0xF9;          ///< Yubico 4.3.
static const uint8_t kInsSetPinRetries = 0xFA;   ///< Yubico.
static const uint8_t kInsReset = 0xFB;           ///< Yubico.
static const uint8_t kInsGetVersion = 0xFD;      ///< Yubico.
static const uint8_t kInsImportKey = 0xFE;       ///< Yubico.
static const uint8_t kInsSetMgmKey = 0xFF;       ///< Yubico.

// ---- Key references (SP 800-73-4 Part 1 Table 4b, SP 800-78-4) -------------
static const uint8_t kRefPin = 0x80;       ///< PIV Card Application PIN.
static const uint8_t kRefPuk = 0x81;       ///< PIN Unblocking Key.
static const uint8_t kSlotAuth = 0x9A;     ///< PIV Authentication.
static const uint8_t kSlotMgmt = 0x9B;     ///< PIV Card Application Administration (management key).
static const uint8_t kSlotSign = 0x9C;     ///< Digital Signature.
static const uint8_t kSlotKeyMgmt = 0x9D;  ///< Key Management.
static const uint8_t kSlotCardAuth = 0x9E; ///< Card Authentication.
static const uint8_t kSlotRetiredFirst = 0x82;
static const uint8_t kSlotRetiredLast = 0x95;
static const uint8_t kSlotAttest = 0xF9;   ///< Yubico attestation key.

/** Number of asymmetric key slots: 9A 9C 9D 9E, 82-95, F9. */
static const size_t kKeySlotCount = 25;

// ---- Algorithm identifiers (SP 800-78-4 Table 6-2 + Yubico) ----------------
static const uint8_t kAlg3Des = 0x03;
static const uint8_t kAlg3DesAlt = 0x00;  ///< SP 800-78: "3 Key Triple DES - ECB" legacy value.
static const uint8_t kAlgAes128 = 0x08;
static const uint8_t kAlgAes192 = 0x0A;
static const uint8_t kAlgAes256 = 0x0C;
static const uint8_t kAlgRsa1024 = 0x06;
static const uint8_t kAlgRsa2048 = 0x07;
static const uint8_t kAlgRsa3072 = 0x05;  ///< Yubico 5.7.
static const uint8_t kAlgRsa4096 = 0x16;  ///< Yubico 5.7.
static const uint8_t kAlgEccP256 = 0x11;
static const uint8_t kAlgEccP384 = 0x14;
static const uint8_t kAlgEd25519 = 0xE0;  ///< Yubico 5.7.
static const uint8_t kAlgX25519 = 0xE1;   ///< Yubico 5.7.
static const uint8_t kAlgPin = 0xFF;      ///< GET METADATA algorithm of PIN/PUK.

// ---- PIN and touch policies (Yubico) ----------------------------------------
static const uint8_t kPinPolicyDefault = 0;
static const uint8_t kPinPolicyNever = 1;
static const uint8_t kPinPolicyOnce = 2;
static const uint8_t kPinPolicyAlways = 3;
static const uint8_t kPinPolicyMatchOnce = 4;    ///< Biometric devices only: rejected.
static const uint8_t kPinPolicyMatchAlways = 5;  ///< Biometric devices only: rejected.

static const uint8_t kTouchPolicyDefault = 0;
static const uint8_t kTouchPolicyNever = 1;
static const uint8_t kTouchPolicyAlways = 2;
static const uint8_t kTouchPolicyCached = 3;
/** Window of the "cached" touch policy, as on the YubiKey. */
static const uint32_t kTouchCacheMs = 15000;

static const uint8_t kOriginGenerated = 1;
static const uint8_t kOriginImported = 2;

// ---- TLV tags ---------------------------------------------------------------
static const uint32_t kTagDynAuth = 0x7C;
static const uint32_t kTagWitness = 0x80;
static const uint32_t kTagChallenge = 0x81;
static const uint32_t kTagResponse = 0x82;
static const uint32_t kTagExponentiation = 0x85;
static const uint32_t kTagObjectId = 0x5C;
static const uint32_t kTagObjectData = 0x53;
static const uint32_t kTagGenTemplate = 0xAC;
static const uint32_t kTagGenAlgorithm = 0x80;
static const uint32_t kTagPinPolicy = 0xAA;
static const uint32_t kTagTouchPolicy = 0xAB;
static const uint32_t kTagPublicKey = 0x7F49;
static const uint32_t kTagMetaAlgorithm = 0x01;
static const uint32_t kTagMetaPolicy = 0x02;
static const uint32_t kTagMetaOrigin = 0x03;
static const uint32_t kTagMetaPublicKey = 0x04;
static const uint32_t kTagMetaIsDefault = 0x05;
static const uint32_t kTagMetaRetries = 0x06;

// ---- Data objects (SP 800-73-4 Part 1 Table 3 + Yubico) ---------------------
static const uint32_t kObjCardCapability = 0x5FC107;
static const uint32_t kObjChuid = 0x5FC102;
static const uint32_t kObjCertAuth = 0x5FC105;      ///< Certificate of 9A.
static const uint32_t kObjFingerprints = 0x5FC103;  ///< PIN-protected read.
static const uint32_t kObjSecurity = 0x5FC106;
static const uint32_t kObjFacial = 0x5FC108;        ///< PIN-protected read.
static const uint32_t kObjPrinted = 0x5FC109;       ///< PIN-protected read (holds Yubico's PIN-protected mgmt key).
static const uint32_t kObjCertSign = 0x5FC10A;      ///< Certificate of 9C.
static const uint32_t kObjCertKeyMgmt = 0x5FC10B;   ///< Certificate of 9D.
static const uint32_t kObjCertCardAuth = 0x5FC101;  ///< Certificate of 9E.
static const uint32_t kObjKeyHistory = 0x5FC10C;
static const uint32_t kObjRetiredFirst = 0x5FC10D;  ///< Certificate of 82 ... 0x5FC120 for 95.
static const uint32_t kObjIris = 0x5FC121;          ///< PIN-protected read.
static const uint32_t kObjDiscovery = 0x7E;
static const uint32_t kObjBitGroup = 0x7F61;
static const uint32_t kObjAdminData = 0x5FFF00;     ///< Yubico admin data (ykman).
static const uint32_t kObjAttestCert = 0x5FFF01;    ///< Certificate of F9.

/** Largest object value accepted by PUT DATA (same limit as the YubiKey 5). */
static const size_t kMaxObjectSize = 3052;

// ---- Helpers ----------------------------------------------------------------

/** @return the KeyType of a PIV asymmetric algorithm id, or KeyType::None. */
KeyType keyTypeFromAlg(uint8_t alg);

/** @return the PIV algorithm id of @p t, or 0 when PIV has none. */
uint8_t algFromKeyType(KeyType t);

/** @return true when @p alg is a management key algorithm (03, 08, 0A, 0C). */
bool isMgmtAlg(uint8_t alg);

/** Key length of a management key algorithm (24, 16, 24, 32), 0 if unknown. */
size_t mgmtKeyLength(uint8_t alg);

/** @return the index (0..kKeySlotCount-1) of an asymmetric key slot, -1 if none. */
int slotIndex(uint8_t slot);

/** @return the slot number of index @p i (inverse of slotIndex). */
uint8_t slotFromIndex(size_t i);

/** @return the certificate object of @p slot (0 for slots without one). */
uint32_t certObjectForSlot(uint8_t slot);

/** PIN policy a slot uses when the host asks for the default (Yubico rules). */
uint8_t defaultPinPolicy(uint8_t slot);

/**
 * @return true when @p tag may be read/written with GET/PUT DATA: the
 * SP 800-73-4 objects 5FC101-5FC123, 7E, 7F61 and the vendor range 5FFFxx.
 */
bool isValidObjectTag(uint32_t tag);

/** @return true for objects whose read requires the PIN (SP 800-73-4 Table 3). */
bool isPinProtectedObject(uint32_t tag);

}  // namespace piv
}  // namespace ahsm
