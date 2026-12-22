/*
 * API STUB FOR HOST SYNTAX CHECKING ONLY -- never linked, never run.
 * Signatures copied from mbed-os storage/blockdevice/COMPONENT_FLASHIAP/
 * include/FlashIAP/FlashIAPBlockDevice.h and blockdevice/BlockDevice.h
 * (ArduinoCore-mbed copy), reduced to what kv_storage uses.
 */
#pragma once
#include <stdint.h>

#define MBED_CONF_FLASHIAP_BLOCK_DEVICE_BASE_ADDRESS 0xFFFFFFFF
#define MBED_CONF_FLASHIAP_BLOCK_DEVICE_SIZE 0

// From mbed drivers/FlashIAP.h (included by the real FlashIAPBlockDevice.h):
// linker symbols of the application image.
extern uint32_t __etext;
extern uint32_t __data_start__;
extern uint32_t __data_end__;

namespace mbed {
typedef uint64_t bd_addr_t;
typedef uint64_t bd_size_t;
class BlockDevice {
public:
    virtual ~BlockDevice() {}
    virtual int init() = 0;
    virtual int deinit() = 0;
};
}  // namespace mbed

class FlashIAPBlockDevice : public mbed::BlockDevice {
public:
    FlashIAPBlockDevice(uint32_t address = MBED_CONF_FLASHIAP_BLOCK_DEVICE_BASE_ADDRESS,
                        uint32_t size = MBED_CONF_FLASHIAP_BLOCK_DEVICE_SIZE);
    virtual ~FlashIAPBlockDevice();
    virtual int init();
    virtual int deinit();
};
