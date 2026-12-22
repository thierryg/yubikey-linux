// SPDX-License-Identifier: MIT
/**
 * @file dispatcher.h
 * @brief Routes command APDUs to applets (SELECT, chaining, GET RESPONSE).
 *
 * The dispatcher is transport-agnostic: the CCID layer (USB smart-card
 * reader) and the simulator both call transmit() with one raw command APDU
 * and send back the raw response (data || SW1 SW2).
 *
 * Responsibilities, so that applets stay simple:
 *  - SELECT by AID (INS A4, P1 04), including partial AIDs.
 *  - Command chaining (CLA bit b5): data is reassembled before process().
 *  - Response chaining: long responses are cut to Le and the rest is
 *    fetched with GET RESPONSE (C0) or the applet's own instruction.
 */
#pragma once

#include "apdu.h"

namespace ahsm {

class ApduDispatcher {
public:
    /** Most applets one device registers (OATH, PGP, PIV, OTP, MGMT, ...). */
    static const size_t kMaxApplets = 8;

    ApduDispatcher();

    /** Register an applet; returns false when the table is full. */
    bool add(IApplet* applet);

    /**
     * Process one command APDU and write the response APDU (data and SW)
     * to @p out. @return the number of bytes written (always >= 2 when
     * @p cap >= 2).
     */
    size_t transmit(ByteView command, uint8_t* out, size_t cap);

    /** Card power off / reset: deselect, drop pending chains. */
    void reset();

    /** Currently selected applet, or nullptr. */
    IApplet* selected() const { return selected_; }

private:
    size_t finish(uint16_t sw, const uint8_t* data, size_t len, uint32_t le, uint8_t* out, size_t cap);
    size_t sendPending(uint32_t le, uint8_t* out, size_t cap);
    size_t status(uint16_t sw, uint8_t* out, size_t cap);
    uint16_t handleSelect(const Apdu& apdu, ByteWriter& w);
    void clearChains();

    IApplet* applets_[kMaxApplets];
    size_t count_;
    IApplet* selected_;

    // Command chaining state.
    uint8_t chainHeader_[4];
    bool chaining_;
    uint8_t chainData_[kMaxApduData];
    size_t chainLen_;

    // Response chaining state.
    uint8_t response_[kMaxApduResponse];
    size_t responseLen_;
    size_t responseOff_;
    uint16_t responseSw_;
};

}  // namespace ahsm
