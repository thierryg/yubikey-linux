// SPDX-License-Identifier: MIT AND BSD-3-Clause
/*
 * Copyright 2019,2020,2024 NXP (constant values copied from Plug & Trust
 *   se05x_enums.h, BSD-3-Clause; see NOTICE)
 * Copyright 2026 arduino-hsm contributors (MIT)
 */
/**
 * @file se05x_ext.h
 * @brief SE05x APDU commands missing from Arduino_SE05X v0.0.2.
 *
 * Arduino_SE05X bundles a reduced NXP APDU layer that only knows NIST
 * P-256/P-384 ECDSA/ECDH, AES, HMAC, digests, binary objects and RNG
 * (docs/research/hardware-facts.md section 4.2). The functions below add
 * the commands this firmware needs. Each one is a line-by-line port of the
 * function of the same name in NXP Plug & Trust
 * (hostlib/hostLib/se05x_03_xx_xx/se05x_APDU_impl.h, BSD-3-Clause,
 * https://github.com/NXP/plug-and-trust), rebuilt on the transport helpers
 * the reduced layer exports (tlvSet_*, tlvGet_*, DoAPDUTx, DoAPDUTxRx).
 *
 * Mapping of the NXP transport helpers:
 *  - DoAPDUTx_s_Case3(...)        -> DoAPDUTx(..., 0)
 *  - DoAPDUTxRx_s_Case4(...)      -> DoAPDUTxRx(..., 0)
 *  - DoAPDUTxRx_s_Case4_ext(...)  -> DoAPDUTxRx(..., 1)
 * (both NXP helpers forward to fp_TXn with the same last argument.)
 *
 * Commands are built in the session APDU buffer exactly like the reduced
 * layer does. All values that the reduced layer's enums cannot represent
 * (curve ids >= 0x08, P1_RSA, P1_COUNTER, RSA formats...) are plain
 * uint8_t constants copied from NXP se05x_enums.h.
 *
 * Only compiled for the Portenta H7 (ARDUINO_PORTENTA_H7_M7).
 */
#pragma once

#if defined(ARDUINO_PORTENTA_H7_M7)

#include <Arduino_SE05X.h>
#include <stddef.h>
#include <stdint.h>

namespace portenta {
namespace se05x_ext {

// --- Constants copied from NXP se05x_enums.h (plug-and-trust master) ------
static const uint8_t kP1Rsa = 0x02;      ///< kSE05x_P1_RSA
static const uint8_t kP1Counter = 0x08;  ///< kSE05x_P1_COUNTER
static const uint8_t kP1Ec = 0x01;       ///< kSE05x_P1_EC
static const uint8_t kP1Curve = 0x0B;    ///< kSE05x_P1_CURVE
static const uint8_t kP1Signature = 0x0C;///< kSE05x_P1_SIGNATURE
static const uint8_t kP2Default = 0x00;  ///< kSE05x_P2_DEFAULT
static const uint8_t kP2Create = 0x04;   ///< kSE05x_P2_CREATE
static const uint8_t kP2Sign = 0x09;     ///< kSE05x_P2_SIGN
static const uint8_t kP2Id = 0x36;       ///< kSE05x_P2_ID
static const uint8_t kP2DecryptOneShot = 0x38;  ///< kSE05x_P2_DECRYPT_ONESHOT
static const uint8_t kP2Param = 0x40;    ///< kSE05x_P2_PARAM
static const uint8_t kP2Raw = 0x4F;      ///< kSE05x_P2_RAW

/** Key part, OR-ed into P1 (kSE05x_KeyPart_*). */
static const uint8_t kKeyPartNa = 0x00;
static const uint8_t kKeyPartPair = 0x60;
static const uint8_t kKeyPartPrivate = 0x40;
static const uint8_t kKeyPartPublic = 0x20;

/** SE05x_ECCurve_t identifiers. */
static const uint8_t kCurveNa = 0x00;
static const uint8_t kCurveNistP256 = 0x03;
static const uint8_t kCurveNistP384 = 0x04;
static const uint8_t kCurveNistP521 = 0x05;
static const uint8_t kCurveBrainpool256 = 0x09;
static const uint8_t kCurveBrainpool384 = 0x0B;
static const uint8_t kCurveBrainpool512 = 0x0C;
static const uint8_t kCurveSecp256k1 = 0x10;
static const uint8_t kCurveEd25519 = 0x40;      ///< kSE05x_ECCurve_ECC_ED_25519
static const uint8_t kCurveMontDh25519 = 0x41;  ///< kSE05x_ECCurve_ECC_MONT_DH_25519

/** SE05x_ECCurveParam_t. */
static const uint8_t kCurveParamA = 0x01;
static const uint8_t kCurveParamB = 0x02;
static const uint8_t kCurveParamG = 0x04;
static const uint8_t kCurveParamN = 0x08;
static const uint8_t kCurveParamPrime = 0x10;

/** SE05x_RSAKeyFormat_t (sent in P2 of WriteRSAKey). */
static const uint8_t kRsaFormatCrt = kP2Default;
static const uint8_t kRsaFormatRaw = kP2Raw;
/** SE05x_RSAPubKeyComp_t. */
static const uint8_t kRsaCompMod = 0x00;
static const uint8_t kRsaCompPubExp = 0x01;
/** SE05x_RSAEncryptionAlgo_t: raw RSA, no padding. */
static const uint8_t kRsaAlgoNoPad = 0x0C;
/** SE05x_EDSignatureAlgo_t: pure Ed25519 (RFC 8032). */
static const uint8_t kEdAlgoPureSha512 = 0xA3;
/** SE05x_SetIndicator_t value of a created curve in ReadECCurveList. */
static const uint8_t kCurveSet = 0x02;

/** Generic SM failure (transport error, malformed response). */
static const uint16_t kSmNotOk = 0xFFFF;
/** Success status word. */
static const uint16_t kSmOk = 0x9000;

/**
 * WriteECKey with a raw curve id (Se05x_API_WriteECKey, no policy, no
 * max-attempts). @p keyPart is one of kKeyPart*. Pass null/0 for absent
 * keys; both absent with kKeyPartPair asks the SE to generate the pair.
 * @return the SE status word (0x9000 on success).
 */
uint16_t writeEcKey(Se05xSession_t* s, uint32_t objectId, uint8_t curveId, const uint8_t* priv, size_t privLen,
                    const uint8_t* pub, size_t pubLen, uint8_t keyPart);

/** Se05x_API_CreateECCurve with a raw curve id. */
uint16_t createEcCurve(Se05xSession_t* s, uint8_t curveId);

/** Se05x_API_SetECCurveParam with a raw curve id. */
uint16_t setEcCurveParam(Se05xSession_t* s, uint8_t curveId, uint8_t param, const uint8_t* data, size_t len);

/** Se05x_API_GetECCurveId: curve of an existing EC key object. */
uint16_t getEcCurveId(Se05xSession_t* s, uint32_t objectId, uint8_t* curveId);

/**
 * Se05x_API_EdDSASign (pure Ed25519). The SE returns R and S in reversed
 * byte order (see fsl_sss_se05x_apis.c, sss_se05x_asymmetric_sign); the
 * caller converts.
 */
uint16_t edDsaSign(Se05xSession_t* s, uint32_t objectId, const uint8_t* msg, size_t msgLen, uint8_t* sig,
                   size_t* sigLen);

/**
 * Se05x_API_WriteRSAKey. Absent components are null/0. @p sizeBits is only
 * sent when non-zero (object creation). @p keyPart and @p format follow
 * NXP (kKeyPart*, kRsaFormat*).
 */
struct RsaComponents {
    const uint8_t* p = nullptr;
    size_t pLen = 0;
    const uint8_t* q = nullptr;
    size_t qLen = 0;
    const uint8_t* dp = nullptr;
    size_t dpLen = 0;
    const uint8_t* dq = nullptr;
    size_t dqLen = 0;
    const uint8_t* qInv = nullptr;
    size_t qInvLen = 0;
    const uint8_t* pubExp = nullptr;
    size_t pubExpLen = 0;
    const uint8_t* priv = nullptr;
    size_t privLen = 0;
    const uint8_t* pubMod = nullptr;
    size_t pubModLen = 0;
};
uint16_t writeRsaKey(Se05xSession_t* s, uint32_t objectId, uint16_t sizeBits, const RsaComponents& c, uint8_t keyPart,
                     uint8_t format);

/** Se05x_API_ReadRSA (modulus or public exponent, extended APDU). */
uint16_t readRsa(Se05xSession_t* s, uint32_t objectId, uint8_t component, uint8_t* out, size_t* outLen);

/** Se05x_API_RSADecrypt (extended APDU). */
uint16_t rsaDecrypt(Se05xSession_t* s, uint32_t objectId, uint8_t algo, const uint8_t* in, size_t inLen, uint8_t* out,
                    size_t* outLen);

/** Se05x_API_CreateCounter (no policy). @p sizeBytes is 1..8. */
uint16_t createCounter(Se05xSession_t* s, uint32_t objectId, uint16_t sizeBytes);

/** Se05x_API_IncCounter. */
uint16_t incCounter(Se05xSession_t* s, uint32_t objectId);

/**
 * Largest data field one APDU of the reduced layer can carry, for a
 * command made of a 4-byte object id TLV, one 1-byte TLV and one byte
 * string TLV, sent with an extended header and Le. Used to reject inputs
 * (EdDSA message, HMAC data) that cannot fit instead of truncating them.
 */
size_t maxOneShotInput();

}  // namespace se05x_ext
}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
