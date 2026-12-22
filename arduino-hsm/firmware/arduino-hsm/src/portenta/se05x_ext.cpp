// SPDX-License-Identifier: MIT AND BSD-3-Clause
/*
 * Copyright 2019-2020,2024-2025 NXP (original APDU encodings, Plug & Trust
 *   hostlib/hostLib/se05x_03_xx_xx/se05x_APDU_impl.h, BSD-3-Clause)
 * Copyright 2019,2020,2024 NXP (constant values, se05x_enums.h, BSD-3-Clause)
 * Copyright 2026 arduino-hsm contributors (port to the Arduino_SE05X
 *   reduced transport layer, MIT)
 *
 * See NOTICE and third_party/licenses/NXP-plug-and-trust-BSD-3-Clause.txt.
 */
/**
 * @file se05x_ext.cpp
 * @brief Port of the NXP Plug & Trust APDU builders listed in se05x_ext.h.
 *
 * Every function keeps the TLV order, tags, P1/P2 and case (3, 4, 4-ext)
 * of the NXP original named in its comment. Only the buffer handling
 * changed: like the reduced layer, commands are assembled in
 * session->apdu_buffer and the response comes back in the same buffer.
 */
#if defined(ARDUINO_PORTENTA_H7_M7)

#include "se05x_ext.h"

#include <string.h>

namespace portenta {
namespace se05x_ext {

namespace {

const uint8_t kCla = 0x80;        // kSE05x_CLA
const uint8_t kInsWrite = 0x01;   // kSE05x_INS_WRITE
const uint8_t kInsRead = 0x02;    // kSE05x_INS_READ
const uint8_t kInsCrypto = 0x03;  // kSE05x_INS_CRYPTO

/** Largest RSA component handled (4096-bit modulus) plus the shift byte. */
uint8_t g_shiftBuf[513];

/** Status word of the reduced layer as a plain integer. */
inline uint16_t sw(smStatus_t s) { return static_cast<uint16_t>(s); }

/** Parse "TAG_1 || SW" responses into @p out (NXP pattern). */
uint16_t parseTag1(uint8_t* rsp, size_t rspLen, uint8_t* out, size_t* outLen) {
    size_t idx = 0;
    if (tlvGet_u8buf(rsp, &idx, rspLen, kSE05x_TAG_1, out, outLen) != 0) return kSmNotOk;
    if (idx + 2 != rspLen) return kSmNotOk;
    return static_cast<uint16_t>((rsp[idx] << 8) | rsp[idx + 1]);
}

/**
 * tlvSet_u8bufOptional_ByteShift from NXP se05x_tlv.c: an odd-length
 * component is sent with one leading zero byte.
 */
int setOptionalByteShift(uint8_t** buf, size_t* len, SE05x_TAG_t tag, const uint8_t* data, size_t dataLen) {
    if (dataLen == 0) return 0;
    if ((dataLen & 1u) == 0) return tlvSet_u8buf(buf, len, tag, data, dataLen);
    if (data == nullptr || dataLen + 1 > sizeof(g_shiftBuf)) return 1;
    g_shiftBuf[0] = 0;
    memcpy(g_shiftBuf + 1, data, dataLen);
    int ret = tlvSet_u8buf(buf, len, tag, g_shiftBuf, dataLen + 1);
    memset(g_shiftBuf, 0, dataLen + 1);  // may hold a private component
    return ret;
}

int setOptional(uint8_t** buf, size_t* len, SE05x_TAG_t tag, const uint8_t* data, size_t dataLen) {
    return dataLen == 0 ? 0 : tlvSet_u8buf(buf, len, tag, data, dataLen);
}

}  // namespace

// NXP: Se05x_API_WriteECKey (policy and max attempts omitted), case 3.
uint16_t writeEcKey(Se05xSession_t* s, uint32_t objectId, uint8_t curveId, const uint8_t* priv, size_t privLen,
                    const uint8_t* pub, size_t pubLen, uint8_t keyPart) {
    if (s == nullptr) return kSmNotOk;
    if (priv == nullptr && pub == nullptr && keyPart == kKeyPartPrivate) return kSmNotOk;  // as NXP
    tlvHeader_t hdr = {{kCla, kInsWrite, static_cast<uint8_t>(kP1Ec | keyPart), kP2Default}};
    uint8_t* p = &s->apdu_buffer[0];
    size_t n = 0;
    if (tlvSet_U32(&p, &n, kSE05x_TAG_1, objectId) != 0) return kSmNotOk;
    if (curveId != kCurveNa && tlvSet_U8(&p, &n, kSE05x_TAG_2, curveId) != 0) return kSmNotOk;
    if (setOptional(&p, &n, kSE05x_TAG_3, priv, privLen) != 0) return kSmNotOk;
    if (setOptional(&p, &n, kSE05x_TAG_4, pub, pubLen) != 0) return kSmNotOk;
    return sw(DoAPDUTx(s, &hdr, s->apdu_buffer, n, 0));
}

// NXP: Se05x_API_CreateECCurve, case 3.
uint16_t createEcCurve(Se05xSession_t* s, uint8_t curveId) {
    if (s == nullptr) return kSmNotOk;
    tlvHeader_t hdr = {{kCla, kInsWrite, kP1Curve, kP2Create}};
    uint8_t* p = &s->apdu_buffer[0];
    size_t n = 0;
    if (tlvSet_U8(&p, &n, kSE05x_TAG_1, curveId) != 0) return kSmNotOk;
    return sw(DoAPDUTx(s, &hdr, s->apdu_buffer, n, 0));
}

// NXP: Se05x_API_SetECCurveParam, case 3.
uint16_t setEcCurveParam(Se05xSession_t* s, uint8_t curveId, uint8_t param, const uint8_t* data, size_t len) {
    if (s == nullptr) return kSmNotOk;
    tlvHeader_t hdr = {{kCla, kInsWrite, kP1Curve, kP2Param}};
    uint8_t* p = &s->apdu_buffer[0];
    size_t n = 0;
    if (tlvSet_U8(&p, &n, kSE05x_TAG_1, curveId) != 0) return kSmNotOk;
    if (tlvSet_U8(&p, &n, kSE05x_TAG_2, param) != 0) return kSmNotOk;
    if (setOptional(&p, &n, kSE05x_TAG_3, data, len) != 0) return kSmNotOk;
    return sw(DoAPDUTx(s, &hdr, s->apdu_buffer, n, 0));
}

// NXP: Se05x_API_GetECCurveId, case 4.
uint16_t getEcCurveId(Se05xSession_t* s, uint32_t objectId, uint8_t* curveId) {
    if (s == nullptr || curveId == nullptr) return kSmNotOk;
    tlvHeader_t hdr = {{kCla, kInsRead, kP1Curve, kP2Id}};
    uint8_t* p = &s->apdu_buffer[0];
    size_t n = 0;
    if (tlvSet_U32(&p, &n, kSE05x_TAG_1, objectId) != 0) return kSmNotOk;
    size_t rspLen = sizeof(s->apdu_buffer);
    uint16_t st = sw(DoAPDUTxRx(s, &hdr, s->apdu_buffer, n, s->apdu_buffer, &rspLen, 0));
    if (st != kSmOk) return st;
    size_t idx = 0;
    if (tlvGet_U8(s->apdu_buffer, &idx, rspLen, kSE05x_TAG_1, curveId) != 0) return kSmNotOk;
    if (idx + 2 != rspLen) return kSmNotOk;
    return static_cast<uint16_t>((s->apdu_buffer[idx] << 8) | s->apdu_buffer[idx + 1]);
}

// NXP: Se05x_API_EdDSASign, case 4.
uint16_t edDsaSign(Se05xSession_t* s, uint32_t objectId, const uint8_t* msg, size_t msgLen, uint8_t* sig,
                   size_t* sigLen) {
    if (s == nullptr) return kSmNotOk;
    tlvHeader_t hdr = {{kCla, kInsCrypto, kP1Signature, kP2Sign}};
    uint8_t* p = &s->apdu_buffer[0];
    size_t n = 0;
    if (tlvSet_U32(&p, &n, kSE05x_TAG_1, objectId) != 0) return kSmNotOk;
    if (tlvSet_U8(&p, &n, kSE05x_TAG_2, kEdAlgoPureSha512) != 0) return kSmNotOk;
    if (setOptional(&p, &n, kSE05x_TAG_3, msg, msgLen) != 0) return kSmNotOk;
    size_t rspLen = sizeof(s->apdu_buffer);
    uint16_t st = sw(DoAPDUTxRx(s, &hdr, s->apdu_buffer, n, s->apdu_buffer, &rspLen, 0));
    if (st != kSmOk) return st;
    return parseTag1(s->apdu_buffer, rspLen, sig, sigLen);
}

// NXP: Se05x_API_WriteRSAKey (policy omitted), case 3.
uint16_t writeRsaKey(Se05xSession_t* s, uint32_t objectId, uint16_t sizeBits, const RsaComponents& c, uint8_t keyPart,
                     uint8_t format) {
    if (s == nullptr) return kSmNotOk;
    tlvHeader_t hdr = {{kCla, kInsWrite, static_cast<uint8_t>(kP1Rsa | keyPart), format}};
    uint8_t* p = &s->apdu_buffer[0];
    size_t n = 0;
    uint16_t st = kSmNotOk;
    if (tlvSet_U32(&p, &n, kSE05x_TAG_1, objectId) != 0) goto cleanup;
    if (sizeBits != 0 && tlvSet_U16(&p, &n, kSE05x_TAG_2, sizeBits) != 0) goto cleanup;
    if (setOptionalByteShift(&p, &n, kSE05x_TAG_3, c.p, c.pLen) != 0) goto cleanup;
    if (setOptionalByteShift(&p, &n, kSE05x_TAG_4, c.q, c.qLen) != 0) goto cleanup;
    if (setOptionalByteShift(&p, &n, kSE05x_TAG_5, c.dp, c.dpLen) != 0) goto cleanup;
    if (setOptionalByteShift(&p, &n, kSE05x_TAG_6, c.dq, c.dqLen) != 0) goto cleanup;
    if (setOptionalByteShift(&p, &n, kSE05x_TAG_7, c.qInv, c.qInvLen) != 0) goto cleanup;
    if (setOptional(&p, &n, kSE05x_TAG_8, c.pubExp, c.pubExpLen) != 0) goto cleanup;
    if (setOptionalByteShift(&p, &n, kSE05x_TAG_9, c.priv, c.privLen) != 0) goto cleanup;
    if (setOptionalByteShift(&p, &n, kSE05x_TAG_10, c.pubMod, c.pubModLen) != 0) goto cleanup;
    st = sw(DoAPDUTx(s, &hdr, s->apdu_buffer, n, 0));
cleanup:
    // The command buffer held private key material.
    memset(s->apdu_buffer, 0, sizeof(s->apdu_buffer));
    return st;
}

// NXP: Se05x_API_ReadRSA (offset/length omitted), case 4 extended.
uint16_t readRsa(Se05xSession_t* s, uint32_t objectId, uint8_t component, uint8_t* out, size_t* outLen) {
    if (s == nullptr) return kSmNotOk;
    tlvHeader_t hdr = {{kCla, kInsRead, kP2Default, kP2Default}};  // P1_DEFAULT, P2_DEFAULT
    uint8_t* p = &s->apdu_buffer[0];
    size_t n = 0;
    if (tlvSet_U32(&p, &n, kSE05x_TAG_1, objectId) != 0) return kSmNotOk;
    if (tlvSet_U8(&p, &n, kSE05x_TAG_4, component) != 0) return kSmNotOk;
    size_t rspLen = sizeof(s->apdu_buffer);
    uint16_t st = sw(DoAPDUTxRx(s, &hdr, s->apdu_buffer, n, s->apdu_buffer, &rspLen, 1));
    if (st != kSmOk) return st;
    return parseTag1(s->apdu_buffer, rspLen, out, outLen);
}

// NXP: Se05x_API_RSADecrypt, case 4 extended.
uint16_t rsaDecrypt(Se05xSession_t* s, uint32_t objectId, uint8_t algo, const uint8_t* in, size_t inLen, uint8_t* out,
                    size_t* outLen) {
    if (s == nullptr) return kSmNotOk;
    tlvHeader_t hdr = {{kCla, kInsCrypto, kP1Rsa, kP2DecryptOneShot}};
    uint8_t* p = &s->apdu_buffer[0];
    size_t n = 0;
    uint16_t st = kSmNotOk;
    size_t rspLen = sizeof(s->apdu_buffer);
    if (tlvSet_U32(&p, &n, kSE05x_TAG_1, objectId) != 0) goto cleanup;
    if (tlvSet_U8(&p, &n, kSE05x_TAG_2, algo) != 0) goto cleanup;
    if (setOptional(&p, &n, kSE05x_TAG_3, in, inLen) != 0) goto cleanup;
    st = sw(DoAPDUTxRx(s, &hdr, s->apdu_buffer, n, s->apdu_buffer, &rspLen, 1));
    if (st == kSmOk) st = parseTag1(s->apdu_buffer, rspLen, out, outLen);
cleanup:
    memset(s->apdu_buffer, 0, sizeof(s->apdu_buffer));  // plaintext in the response
    return st;
}

// NXP: Se05x_API_CreateCounter (policy omitted), case 3.
uint16_t createCounter(Se05xSession_t* s, uint32_t objectId, uint16_t sizeBytes) {
    if (s == nullptr || sizeBytes == 0 || sizeBytes > 8) return kSmNotOk;
    tlvHeader_t hdr = {{kCla, kInsWrite, kP1Counter, kP2Default}};
    uint8_t* p = &s->apdu_buffer[0];
    size_t n = 0;
    if (tlvSet_U32(&p, &n, kSE05x_TAG_1, objectId) != 0) return kSmNotOk;
    if (tlvSet_U16(&p, &n, kSE05x_TAG_2, sizeBytes) != 0) return kSmNotOk;
    return sw(DoAPDUTx(s, &hdr, s->apdu_buffer, n, 0));
}

// NXP: Se05x_API_IncCounter, case 3.
uint16_t incCounter(Se05xSession_t* s, uint32_t objectId) {
    if (s == nullptr) return kSmNotOk;
    tlvHeader_t hdr = {{kCla, kInsWrite, kP1Counter, kP2Default}};
    uint8_t* p = &s->apdu_buffer[0];
    size_t n = 0;
    if (tlvSet_U32(&p, &n, kSE05x_TAG_1, objectId) != 0) return kSmNotOk;
    return sw(DoAPDUTx(s, &hdr, s->apdu_buffer, n, 0));
}

size_t maxOneShotInput() {
    // 7 (CLA INS P1 P2 00 Lc Lc) + 2 (Le) + 6 (TAG_1 u32) + 3 (TAG_2 u8)
    // + 4 (TAG_3 tag, 0x82, 2 length bytes).
    const size_t overhead = 7 + 2 + 6 + 3 + 4;
    return MAX_APDU_BUFFER > overhead ? MAX_APDU_BUFFER - overhead : 0;
}

}  // namespace se05x_ext
}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
