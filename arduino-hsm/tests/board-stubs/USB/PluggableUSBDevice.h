/*
 * API STUB FOR HOST SYNTAX CHECKING ONLY -- never linked, never run.
 *
 * Declarations copied from ArduinoCore-mbed 4.x:
 *  - cores/arduino/USB/PluggableUSBDevice.h (PluggableUSBModule, PluggableUSBD)
 *  - mbed drivers/usb/include/usb/internal/USBDevice.h, USBDevice_Types.h,
 *    USBDescriptor.h, EndpointResolver.h; hal/usb/include/usb/USBPhyTypes.h
 *  - platform/include/platform/Callback.h (reduced to callback(obj, method))
 *  - variants/PORTENTA_H7_M7/mbed_config.h (MBED_CONF_TARGET_USB_SPEED)
 * reduced to what firmware/arduino-hsm/src/portenta/usb_device.* uses.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "Arduino.h"

// PeripheralPins.h / mbed_config.h
#define USE_USB_NO_OTG 0
#define USE_USB_OTG_FS 1
#define USE_USB_OTG_HS 2
#define MBED_CONF_TARGET_USB_SPEED USE_USB_OTG_HS

// USBPhyTypes.h
typedef uint8_t usb_ep_t;
typedef enum { USB_EP_TYPE_CTRL = 0, USB_EP_TYPE_ISO = 1, USB_EP_TYPE_BULK = 2, USB_EP_TYPE_INT = 3 } usb_ep_type_t;
struct usb_ep_entry_t {
    uint8_t attributes;
    uint8_t byte_cost;
    uint16_t base_cost;
};
struct usb_ep_table_t {
    uint32_t resources;
    usb_ep_entry_t table[16];
};

// USBDescriptor.h
#define DEVICE_DESCRIPTOR (1)
#define CONFIGURATION_DESCRIPTOR (2)
#define STRING_DESCRIPTOR (3)
#define INTERFACE_DESCRIPTOR (4)
#define ENDPOINT_DESCRIPTOR (5)
#define CONFIGURATION_DESCRIPTOR_LENGTH (0x09)
#define INTERFACE_DESCRIPTOR_LENGTH (0x09)
#define ENDPOINT_DESCRIPTOR_LENGTH (0x07)
#define LSB(n) ((n)&0xff)
#define MSB(n) (((n)&0xff00) >> 8)
#define C_RESERVED (1U << 7)
#define C_SELF_POWERED (1U << 6)
#define C_POWER(mA) ((mA) / 2)
#define E_CONTROL (0x00)
#define E_ISOCHRONOUS (0x01)
#define E_BULK (0x02)
#define E_INTERRUPT (0x03)

// USBDevice_Types.h
#define GET_STATUS (0)
#define CLEAR_FEATURE (1)
#define SET_FEATURE (3)
#define SET_ADDRESS (5)
#define GET_DESCRIPTOR (6)
#define SET_DESCRIPTOR (7)
#define GET_CONFIGURATION (8)
#define SET_CONFIGURATION (9)
#define GET_INTERFACE (10)
#define SET_INTERFACE (11)
#define HOST_TO_DEVICE (0)
#define DEVICE_TO_HOST (1)
#define STANDARD_TYPE (0)
#define CLASS_TYPE (1)
#define VENDOR_TYPE (2)
#define DEVICE_RECIPIENT (0)
#define INTERFACE_RECIPIENT (1)
#define ENDPOINT_RECIPIENT (2)
#define DESCRIPTOR_TYPE(wValue) (wValue >> 8)
#define DESCRIPTOR_INDEX(wValue) (wValue & 0xff)

// Callback.h (reduced)
namespace mbed {
template <typename F>
class Callback;
template <typename R, typename... Args>
class Callback<R(Args...)> {
public:
    Callback() {}
    Callback(decltype(nullptr)) {}
    template <typename T>
    Callback(T* obj, R (T::*method)(Args...)) { (void)obj; (void)method; }
};
template <typename T, typename U, typename R, typename... Args>
Callback<R(Args...)> callback(U* obj, R (T::*method)(Args...)) {
    return Callback<R(Args...)>(static_cast<T*>(obj), method);
}
}  // namespace mbed

// EndpointResolver.h
class EndpointResolver {
public:
    EndpointResolver(const usb_ep_table_t* table);
    ~EndpointResolver();
    void endpoint_ctrl(uint32_t size);
    usb_ep_t endpoint_in(usb_ep_type_t type, uint32_t size);
    usb_ep_t endpoint_out(usb_ep_type_t type, uint32_t size);
    usb_ep_t next_free_endpoint(bool in_not_out, usb_ep_type_t type, uint32_t size);
    bool valid();
    void reset();
};

// USBDevice.h (reduced)
class USBDevice {
public:
    enum RequestResult { Receive = 0, Send = 1, Success = 2, Failure = 3, PassThrough = 4 };
    enum DeviceState { Attached, Powered, Default, Address, Configured };
    struct setup_packet_t {
        struct {
            uint8_t dataTransferDirection;
            uint8_t Type;
            uint8_t Recipient;
        } bmRequestType;
        uint8_t bRequest;
        uint16_t wValue;
        uint16_t wIndex;
        uint16_t wLength;
    };
    bool configured();
    bool endpoint_add(usb_ep_t endpoint, uint32_t max_packet, usb_ep_type_t type,
                      mbed::Callback<void()> callback = nullptr);
    void endpoint_remove(usb_ep_t endpoint);
    void endpoint_stall(usb_ep_t endpoint);
    void endpoint_unstall(usb_ep_t endpoint);
    void endpoint_abort(usb_ep_t endpoint);
    bool read_start(usb_ep_t endpoint, uint8_t* buffer, uint32_t size);
    uint32_t read_finish(usb_ep_t endpoint);
    bool write_start(usb_ep_t endpoint, uint8_t* buffer, uint32_t size);
    uint32_t write_finish(usb_ep_t endpoint);
    virtual void lock();
    virtual void unlock();
    virtual void assert_locked();
};

// PluggableUSBDevice.h
namespace arduino {
class PluggableUSBDevice;
namespace internal {
class PluggableUSBModule {
public:
    PluggableUSBModule(uint8_t numIfs) : numInterfaces(numIfs) {}
    virtual ~PluggableUSBModule() {}
    void lock();
    void unlock();
    void assert_locked();
    void endpoint_abort(usb_ep_t endpoint);
    void endpoint_stall(usb_ep_t endpoint);
    bool read_start(usb_ep_t endpoint, uint8_t* buffer, uint32_t size);
    uint32_t read_finish(usb_ep_t endpoint);
    bool write_start(usb_ep_t endpoint, uint8_t* buffer, uint32_t size);
    uint32_t write_finish(usb_ep_t endpoint);

protected:
    virtual const uint8_t* configuration_desc(uint8_t index) = 0;
    virtual void callback_state_change(USBDevice::DeviceState new_state) = 0;
    virtual uint32_t callback_request(const USBDevice::setup_packet_t* setup, USBDevice::RequestResult* result,
                                      uint8_t** data) = 0;
    virtual bool callback_request_xfer_done(const USBDevice::setup_packet_t* setup, bool aborted) = 0;
    virtual bool callback_set_configuration(uint8_t configuration) = 0;
    virtual void callback_set_interface(uint16_t interface, uint8_t alternate) = 0;
    virtual void init(EndpointResolver& resolver) = 0;
    virtual const uint8_t* string_iinterface_desc() = 0;
    virtual uint8_t getProductVersion() = 0;
    virtual void callback_reset();
    uint8_t pluggedInterface;
    const uint8_t numInterfaces;
    arduino::internal::PluggableUSBModule* next = NULL;
    friend class ::arduino::PluggableUSBDevice;
};
}  // namespace internal

class PluggableUSBDevice : public USBDevice {
public:
    PluggableUSBDevice(uint16_t vendor_id = 0x1f00, uint16_t product_id = 0x2012);
    virtual ~PluggableUSBDevice();
    void begin();
    bool plug(internal::PluggableUSBModule* node);
};
}  // namespace arduino

arduino::PluggableUSBDevice& PluggableUSBD();
