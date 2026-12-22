// SPDX-License-Identifier: MIT
/**
 * @file kv_storage.h
 * @brief ahsm::IStorage on mbed TDBStore in the STM32H747 internal flash.
 *
 * Region: 0x081C0000 - 0x081FFFFF (256 KiB, bank 2 sectors 6-7, the last
 * two 128 KiB erase units of the 2 MiB flash), see board_config.h.
 *
 * Why there:
 *  - 0x08000000-0x0803FFFF is the Arduino bootloader; the M7 sketch starts
 *    at 0x08040000 and is limited to 768 KiB (split 1MB+1MB) or 1408 KiB
 *    (split 1.5MB+0.5MB) by boards.txt, so the top 256 KiB are outside the
 *    sketch with both of those splits [hardware-facts §1.2; core boards.txt].
 *  - That range belongs to the M4 image slot: the firmware does not use the
 *    M4, and no M4 sketch may be flashed on an arduino-hsm board.
 *  - Do NOT use the "2MB M7 + M4 in SDRAM" split (the sketch may then reach
 *    the region) nor the "Signature + Encryption" security option (the
 *    MCUboot primary slot spans 0x08020000 + 0x1E0000 = the whole flash).
 *    begin() refuses to start when the running image ends inside the region.
 *  - Internal flash (not the QSPI chip) because it is covered by the STM32
 *    readout protection and is much harder to roll back physically, which
 *    matters for PIN retry counters (records are sealed anyway).
 *  - TDBStore needs two areas, each a whole number of erase units: 2 x
 *    128 KiB is the minimum on this flash.
 *
 * Power-loss safety: TDBStore appends records (header + key + data, CRC32)
 * and switches areas through a master record, so a put() interrupted by a
 * power loss leaves either the old or the new value. See the bring-up risk
 * about STM32H7 flash ECC on torn writes in docs/porting/portenta-h7.md.
 *
 * TDBStore allocates its RAM table and work buffers on the heap during
 * init(); this happens once in begin() and is the only heap use of the
 * board layer.
 */
#pragma once

#if defined(ARDUINO_PORTENTA_H7_M7)

// Arduino.h must come before any mbed header: the variant's pinmode_arduino.h
// renames mbed's PinMode values and breaks if mbed's PinNames.h is seen first.
#include <Arduino.h>
#include <FlashIAPBlockDevice.h>
#include <TDBStore.h>

#include "../ahsm/storage/storage.h"

namespace portenta {

class KvStoreStorage : public ahsm::IStorage {
public:
    KvStoreStorage();

    /**
     * Initialise the block device and mount (or format) the store.
     * @return Ok; InvalidState when the firmware image overlaps the region;
     *         IoError when the flash or TDBStore cannot be initialised.
     */
    ahsm::Status begin();

    /** Erase every record (factory reset of the MCU-side state). */
    ahsm::Status format();

    ahsm::Status get(const char* key, uint8_t* out, size_t cap, size_t& len) override;
    ahsm::Status put(const char* key, ahsm::ByteView value) override;
    ahsm::Status remove(const char* key) override;
    bool exists(const char* key) override;
    ahsm::Status list(const char* prefix, ahsm::StorageVisitor visitor, void* context) override;
    ahsm::Status removePrefix(const char* prefix) override;

    /** Map an mbed error code to ahsm::Status (exposed for diagnostics). */
    static ahsm::Status mapError(int err);

private:
    static bool validKey(const char* key);

    FlashIAPBlockDevice bd_;
    mbed::TDBStore store_;
    bool ready_;
};

}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
