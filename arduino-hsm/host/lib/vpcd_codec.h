// SPDX-License-Identifier: MIT
/**
 * @file vpcd_codec.h
 * @brief Framing of the vsmartcard "vpcd" virtual reader protocol.
 *
 * vpcd (https://frankmorgner.github.io/vsmartcard/virtualsmartcard/README.html)
 * is a PC/SC reader driver for pcscd that forwards card traffic to a TCP
 * socket (default port 35963). The simulator plays the card ("vicc" side):
 *
 *     frame   = length (2 bytes, big-endian) || payload
 *     payload = 1 byte control code: 00 power off, 01 power on, 02 reset,
 *               04 get ATR
 *             | any longer payload: a command APDU (answer with the R-APDU)
 *
 * Only "get ATR" and APDUs expect an answer.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace ahsm {
namespace host {

enum class VpcdKind { PowerOff, PowerOn, Reset, GetAtr, Apdu, Invalid };

/** Incremental decoder: feed bytes, pop complete payloads. */
class VpcdDecoder {
public:
    /** Append received bytes. */
    void feed(const uint8_t* data, size_t len);
    /** Extract the next complete payload. @return false when incomplete. */
    bool next(std::vector<uint8_t>& payload);
    void clear() { buf_.clear(); }

private:
    std::vector<uint8_t> buf_;
};

/** Classify a decoded payload. */
VpcdKind vpcdClassify(const std::vector<uint8_t>& payload);

/** Encode an answer frame. Payloads above 65535 bytes are truncated to empty. */
std::vector<uint8_t> vpcdEncode(const uint8_t* data, size_t len);

}  // namespace host
}  // namespace ahsm
