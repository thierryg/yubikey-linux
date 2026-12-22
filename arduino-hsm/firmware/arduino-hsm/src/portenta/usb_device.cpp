// SPDX-License-Identifier: MIT
/**
 * @file usb_device.cpp
 * @brief FIDO HID + keyboard HID + CCID PluggableUSBModule (see the header).
 *
 * References: USB 2.0 ch. 9 (descriptors, requests); HID 1.11 sections
 * 6.2.1 (HID descriptor), 7.2 (class requests), appendix B.1 (boot
 * keyboard report); FIDO CTAP 2.1 section 11.2.8.1 (FIDO report
 * descriptor); USB CCID 1.1 sections 5 (descriptors) and 5.3 (class
 * requests). Request handling follows the core's USBCDC.cpp.
 */
#if defined(ARDUINO_PORTENTA_H7_M7)

#include "usb_device.h"

#include <string.h>

#include "../ahsm/ccid/ccid.h"
#include "../ahsm/ccid/descriptor.h"
#include "../ahsm/otp/hid_frame.h"

namespace portenta {

namespace {

// HID class codes (HID 1.11 section 7.2 and 7.1).
const uint8_t kHidClass = 0x03;
const uint8_t kHidDescType = 0x21;
const uint8_t kReportDescType = 0x22;
const uint8_t kHidGetReport = 0x01;
const uint8_t kHidGetIdle = 0x02;
const uint8_t kHidGetProtocol = 0x03;
const uint8_t kHidSetReport = 0x09;
const uint8_t kHidSetIdle = 0x0A;
const uint8_t kHidSetProtocol = 0x0B;
const uint8_t kReportInput = 1;
const uint8_t kReportOutput = 2;
const uint8_t kReportFeature = 3;
// CCID class requests (CCID 1.1 section 5.3).
const uint8_t kCcidClass = 0x0B;
const uint8_t kCcidAbort = 0x01;

/** FIDO CTAPHID report descriptor (CTAP 2.1 section 11.2.8.1). */
const uint8_t kFidoReportDesc[] = {
    0x06, 0xD0, 0xF1,  // Usage Page (FIDO Alliance 0xF1D0)
    0x09, 0x01,        // Usage (CTAPHID)
    0xA1, 0x01,        // Collection (Application)
    0x09, 0x20,        //   Usage (Input Report Data)
    0x15, 0x00,        //   Logical Minimum (0)
    0x26, 0xFF, 0x00,  //   Logical Maximum (255)
    0x75, 0x08,        //   Report Size (8)
    0x95, 0x40,        //   Report Count (64)
    0x81, 0x02,        //   Input (Data, Var, Abs)
    0x09, 0x21,        //   Usage (Output Report Data)
    0x15, 0x00,        //   Logical Minimum (0)
    0x26, 0xFF, 0x00,  //   Logical Maximum (255)
    0x75, 0x08,        //   Report Size (8)
    0x95, 0x40,        //   Report Count (64)
    0x91, 0x02,        //   Output (Data, Var, Abs)
    0xC0,              // End Collection
};

/**
 * Boot keyboard (HID 1.11 appendix B.1 / E.6) plus one 8-byte feature
 * report on a vendor usage for the OTP configuration protocol. No report
 * IDs, so boot-protocol hosts (BIOS) still work.
 */
const uint8_t kKeyboardReportDesc[] = {
    0x05, 0x01,        // Usage Page (Generic Desktop)
    0x09, 0x06,        // Usage (Keyboard)
    0xA1, 0x01,        // Collection (Application)
    0x05, 0x07,        //   Usage Page (Keyboard/Keypad)
    0x19, 0xE0,        //   Usage Minimum (Left Control)
    0x29, 0xE7,        //   Usage Maximum (Right GUI)
    0x15, 0x00,        //   Logical Minimum (0)
    0x25, 0x01,        //   Logical Maximum (1)
    0x75, 0x01,        //   Report Size (1)
    0x95, 0x08,        //   Report Count (8)
    0x81, 0x02,        //   Input (Data, Var, Abs): modifiers
    0x95, 0x01,        //   Report Count (1)
    0x75, 0x08,        //   Report Size (8)
    0x81, 0x01,        //   Input (Const): reserved
    0x95, 0x05,        //   Report Count (5)
    0x75, 0x01,        //   Report Size (1)
    0x05, 0x08,        //   Usage Page (LEDs)
    0x19, 0x01,        //   Usage Minimum (Num Lock)
    0x29, 0x05,        //   Usage Maximum (Kana)
    0x91, 0x02,        //   Output (Data, Var, Abs): LEDs
    0x95, 0x01,        //   Report Count (1)
    0x75, 0x03,        //   Report Size (3)
    0x91, 0x01,        //   Output (Const): padding
    0x95, 0x06,        //   Report Count (6)
    0x75, 0x08,        //   Report Size (8)
    0x15, 0x00,        //   Logical Minimum (0)
    0x25, 0x65,        //   Logical Maximum (101)
    0x05, 0x07,        //   Usage Page (Keyboard/Keypad)
    0x19, 0x00,        //   Usage Minimum (0)
    0x29, 0x65,        //   Usage Maximum (101)
    0x81, 0x00,        //   Input (Data, Array): keys
    0x06, 0x00, 0xFF,  //   Usage Page (Vendor 0xFF00)
    0x09, 0x01,        //   Usage (0x01): OTP configuration
    0x15, 0x00,        //   Logical Minimum (0)
    0x26, 0xFF, 0x00,  //   Logical Maximum (255)
    0x75, 0x08,        //   Report Size (8)
    0x95, 0x08,        //   Report Count (8)
    0xB1, 0x02,        //   Feature (Data, Var, Abs)
    0xC0,              // End Collection
};

const size_t kFidoBlockLen = 9 + 9 + 7 + 7;
const size_t kKbdBlockLen = 9 + 9 + 7;

/** Highest IN endpoint index with a TX FIFO in the core's USBPhyHw (STM32 OTG). */
const uint8_t kMaxInEndpointIndex = 5;

uint8_t* putHidDescriptor(uint8_t* p, size_t reportLen) {
    const uint8_t d[9] = {9,    kHidDescType, 0x11, 0x01,  // bcdHID 1.11
                          0x00,                            // bCountryCode
                          0x01,                            // bNumDescriptors
                          kReportDescType, static_cast<uint8_t>(reportLen & 0xFF),
                          static_cast<uint8_t>(reportLen >> 8)};
    memcpy(p, d, sizeof(d));
    return p + sizeof(d);
}

uint8_t* putInterface(uint8_t* p, uint8_t number, uint8_t endpoints, uint8_t cls, uint8_t sub, uint8_t proto) {
    const uint8_t d[9] = {9, INTERFACE_DESCRIPTOR, number, 0x00, endpoints, cls, sub, proto, 0x00};
    memcpy(p, d, sizeof(d));
    return p + sizeof(d);
}

uint8_t* putEndpoint(uint8_t* p, usb_ep_t ep, uint8_t type, uint32_t mps, uint8_t interval) {
    const uint8_t d[7] = {7,   ENDPOINT_DESCRIPTOR, ep, type, static_cast<uint8_t>(mps & 0xFF),
                          static_cast<uint8_t>((mps >> 8) & 0xFF), interval};
    memcpy(p, d, sizeof(d));
    return p + sizeof(d);
}

uint32_t clampLen(uint32_t len, uint16_t wLength) { return len < wLength ? len : wLength; }

/** Packet handed to CcidSlot::onBulkOut() by pollCcid(). */
uint8_t g_ccidPacket[UsbDevice::kBulkPacketSize];

}  // namespace

UsbDevice::UsbDevice()
    : arduino::internal::PluggableUSBModule(3),
      epFidoIn_(0),
      epFidoOut_(0),
      epKbdIn_(0),
      epCcidIn_(0),
      epCcidOut_(0),
      epCcidInt_(0),
      endpointsValid_(false),
      configured_(false),
      ccidSlot_(nullptr),
      otp_(nullptr),
      fidoRxHead_(0),
      fidoRxTail_(0),
      fidoRxPaused_(false),
      fidoTxHead_(0),
      fidoTxTail_(0),
      fidoTxBusy_(false),
      keyHead_(0),
      keyTail_(0),
      kbdBusy_(false),
      kbdReleasePending_(false),
      kbdIdle_(0),
      kbdProtocol_(1),
      fidoIdle_(0),
      ccidRxHead_(0),
      ccidRxTail_(0),
      ccidRxPaused_(false),
      ccidTxBusy_(false),
      ccidIntBusy_(false),
      ccidResetPending_(false),
      ccidNotifyPending_(false) {
    memset(kbdReport_, 0, sizeof(kbdReport_));
    memset(featureRx_, 0, sizeof(featureRx_));
    memset(featureTx_, 0, sizeof(featureTx_));
    memset(ccidIntBuf_, 0, sizeof(ccidIntBuf_));
    memset(hidDesc_, 0, sizeof(hidDesc_));
    PluggableUSBD().plug(this);
}

size_t UsbDevice::configDescriptorLength() {
    return 9 + kFidoBlockLen + kKbdBlockLen + 9 + ahsm::ccid::kClassDescriptorSize + 7 + 7 + (kCcidInterrupt ? 7 : 0);
}

// ------------------------------------------------------------- descriptors --
void UsbDevice::init(EndpointResolver& resolver) {
    epFidoIn_ = resolver.endpoint_in(USB_EP_TYPE_INT, ahsm::kHidReportSize);
    epFidoOut_ = resolver.endpoint_out(USB_EP_TYPE_INT, ahsm::kHidReportSize);
    epKbdIn_ = resolver.endpoint_in(USB_EP_TYPE_INT, kKeyboardReportSize);
    epCcidOut_ = resolver.endpoint_out(USB_EP_TYPE_BULK, kBulkPacketSize);
    epCcidIn_ = resolver.endpoint_in(USB_EP_TYPE_BULK, kBulkPacketSize);
    if (kCcidInterrupt) epCcidInt_ = resolver.endpoint_in(USB_EP_TYPE_INT, 8);
    bool ok = resolver.valid();
    // The resolver does not know that only EP1..EP5 have a TX FIFO;
    // endpoint_add() would MBED_ASSERT on a higher IN endpoint.
    const usb_ep_t ins[] = {epFidoIn_, epKbdIn_, epCcidIn_, kCcidInterrupt ? epCcidInt_ : epCcidIn_};
    for (size_t i = 0; i < sizeof(ins) / sizeof(ins[0]); ++i) {
        if ((ins[i] & 0x7F) == 0 || (ins[i] & 0x7F) > kMaxInEndpointIndex) ok = false;
    }
    endpointsValid_ = ok;
}

const uint8_t* UsbDevice::configuration_desc(uint8_t index) {
    (void)index;
    const size_t total = configDescriptorLength();
    uint8_t* p = configDesc_;
    const uint8_t header[9] = {9, CONFIGURATION_DESCRIPTOR, static_cast<uint8_t>(total & 0xFF),
                               static_cast<uint8_t>(total >> 8), 3, 1, 0, C_RESERVED, C_POWER(100)};
    memcpy(p, header, sizeof(header));  // stripped by PluggableUSBDevice, kept for wTotalLength
    p += sizeof(header);
    const uint8_t base = pluggedInterface;
    // FIDO HID.
    p = putInterface(p, base, 2, kHidClass, 0, 0);
    p = putHidDescriptor(p, sizeof(kFidoReportDesc));
    p = putEndpoint(p, epFidoIn_, E_INTERRUPT, ahsm::kHidReportSize, kHidInterval);
    p = putEndpoint(p, epFidoOut_, E_INTERRUPT, ahsm::kHidReportSize, kHidInterval);
    // Keyboard HID (boot).
    p = putInterface(p, static_cast<uint8_t>(base + 1), 1, kHidClass, 1, 1);
    p = putHidDescriptor(p, sizeof(kKeyboardReportDesc));
    p = putEndpoint(p, epKbdIn_, E_INTERRUPT, kKeyboardReportSize, kHidInterval);
    // CCID.
    p = putInterface(p, static_cast<uint8_t>(base + 2), kCcidInterrupt ? 3 : 2, kCcidClass, 0, 0);
    memcpy(p, ahsm::ccid::kCcidClassDescriptor, ahsm::ccid::kClassDescriptorSize);
    p += ahsm::ccid::kClassDescriptorSize;
    p = putEndpoint(p, epCcidOut_, E_BULK, kBulkPacketSize, 0);
    p = putEndpoint(p, epCcidIn_, E_BULK, kBulkPacketSize, 0);
    if (kCcidInterrupt) p = putEndpoint(p, epCcidInt_, E_INTERRUPT, 8, kCcidIntInterval);
    return configDesc_;
}

const uint8_t* UsbDevice::string_iinterface_desc() {
    // The core converts the first non-null module string (a C string) for
    // every iInterface; never return NULL (the core would dereference it).
    return reinterpret_cast<const uint8_t*>("arduino-hsm");
}

uint8_t UsbDevice::getProductVersion() { return 0; }  // bcdDevice stays at the core's base value

// ------------------------------------------------------------ state changes --
void UsbDevice::dropState() {
    configured_ = false;
    fidoRxHead_ = fidoRxTail_ = 0;
    fidoRxPaused_ = false;
    fidoTxHead_ = fidoTxTail_ = 0;
    fidoTxBusy_ = false;
    keyHead_ = keyTail_ = 0;
    kbdBusy_ = false;
    kbdReleasePending_ = false;
    ccidRxHead_ = ccidRxTail_ = 0;
    ccidRxPaused_ = false;
    ccidTxBusy_ = false;
    ccidIntBusy_ = false;
    ccidNotifyPending_ = false;
    ccidResetPending_ = true;
    if (ccidSlot_ != nullptr) ccidSlot_->cancel();
}

void UsbDevice::callback_reset() { dropState(); }

void UsbDevice::callback_state_change(USBDevice::DeviceState newState) {
    if (newState != USBDevice::Configured) dropState();
}

bool UsbDevice::callback_set_configuration(uint8_t configuration) {
    (void)configuration;
    if (!endpointsValid_) return false;
    arduino::PluggableUSBDevice& dev = PluggableUSBD();
    dev.endpoint_add(epFidoIn_, ahsm::kHidReportSize, USB_EP_TYPE_INT, mbed::callback(this, &UsbDevice::fidoInIsr));
    dev.endpoint_add(epFidoOut_, ahsm::kHidReportSize, USB_EP_TYPE_INT,
                     mbed::callback(this, &UsbDevice::fidoOutIsr));
    dev.endpoint_add(epKbdIn_, kKeyboardReportSize, USB_EP_TYPE_INT, mbed::callback(this, &UsbDevice::kbdInIsr));
    dev.endpoint_add(epCcidOut_, kBulkPacketSize, USB_EP_TYPE_BULK, mbed::callback(this, &UsbDevice::ccidOutIsr));
    dev.endpoint_add(epCcidIn_, kBulkPacketSize, USB_EP_TYPE_BULK, mbed::callback(this, &UsbDevice::ccidInIsr));
    if (kCcidInterrupt) {
        dev.endpoint_add(epCcidInt_, 8, USB_EP_TYPE_INT, mbed::callback(this, &UsbDevice::ccidIntIsr));
    }
    dropState();
    ccidResetPending_ = true;
    dev.read_start(epFidoOut_, fidoRxBuf_, ahsm::kHidReportSize);
    dev.read_start(epCcidOut_, ccidRxBuf_, kBulkPacketSize);
    configured_ = true;
    ccidNotifyPending_ = kCcidInterrupt;
    return true;
}

void UsbDevice::callback_set_interface(uint16_t interface, uint8_t alternate) {
    (void)interface;
    (void)alternate;  // single alternate setting everywhere
}

// ---------------------------------------------------------- control pipe --
bool UsbDevice::ownsInterface(uint16_t wIndex) const {
    const uint16_t itf = wIndex & 0xFF;
    return itf >= pluggedInterface && itf < pluggedInterface + numInterfaces;
}

uint32_t UsbDevice::callback_request(const USBDevice::setup_packet_t* setup, USBDevice::RequestResult* result,
                                     uint8_t** data) {
    *result = USBDevice::PassThrough;
    if (setup->bmRequestType.Recipient != INTERFACE_RECIPIENT || !ownsInterface(setup->wIndex)) return 0;
    const uint8_t itf = static_cast<uint8_t>((setup->wIndex & 0xFF) - pluggedInterface);
    const uint8_t hi = static_cast<uint8_t>(setup->wValue >> 8);

    if (setup->bmRequestType.Type == STANDARD_TYPE) {
        if (setup->bRequest != GET_DESCRIPTOR || itf > 1) return 0;  // CCID: nothing class specific here
        const uint8_t* report = itf == 0 ? kFidoReportDesc : kKeyboardReportDesc;
        const size_t reportLen = itf == 0 ? sizeof(kFidoReportDesc) : sizeof(kKeyboardReportDesc);
        if (hi == kReportDescType) {
            *data = const_cast<uint8_t*>(report);
            *result = USBDevice::Send;
            return clampLen(static_cast<uint32_t>(reportLen), setup->wLength);
        }
        if (hi == kHidDescType) {
            putHidDescriptor(hidDesc_, reportLen);
            *data = hidDesc_;
            *result = USBDevice::Send;
            return clampLen(sizeof(hidDesc_), setup->wLength);
        }
        return 0;
    }
    if (setup->bmRequestType.Type != CLASS_TYPE) return 0;

    *result = USBDevice::Failure;
    if (itf == 0) {  // FIDO
        switch (setup->bRequest) {
            case kHidSetIdle:
                fidoIdle_ = hi;
                *result = USBDevice::Success;
                return 0;
            case kHidGetIdle:
                *data = &fidoIdle_;
                *result = USBDevice::Send;
                return clampLen(1, setup->wLength);
            default:
                return 0;  // reports only travel on the interrupt endpoints
        }
    }
    if (itf == 1) {  // keyboard + OTP feature reports
        switch (setup->bRequest) {
            case kHidGetReport:
                if (hi == kReportFeature) {
                    memset(featureTx_, 0, sizeof(featureTx_));
                    if (otp_ != nullptr) otp_->getFeature(featureTx_);
                    *data = featureTx_;
                } else if (hi == kReportInput) {
                    memset(kbdReport_, 0, sizeof(kbdReport_));  // nothing pressed
                    *data = kbdReport_;
                } else {
                    return 0;
                }
                *result = USBDevice::Send;
                return clampLen(kFeatureReportSize, setup->wLength);
            case kHidSetReport:
                if (setup->wLength > kFeatureReportSize) return 0;
                if (hi == kReportFeature) {
                    if (setup->wLength != kFeatureReportSize) return 0;
                    *data = featureRx_;
                } else if (hi == kReportOutput) {
                    *data = ctrlScratch_;  // keyboard LEDs: accepted and ignored
                } else {
                    return 0;
                }
                *result = USBDevice::Receive;
                return setup->wLength;
            case kHidSetIdle:
                kbdIdle_ = hi;
                *result = USBDevice::Success;
                return 0;
            case kHidGetIdle:
                *data = &kbdIdle_;
                *result = USBDevice::Send;
                return clampLen(1, setup->wLength);
            case kHidGetProtocol:
                *data = &kbdProtocol_;
                *result = USBDevice::Send;
                return clampLen(1, setup->wLength);
            case kHidSetProtocol:
                kbdProtocol_ = static_cast<uint8_t>(setup->wValue & 1);
                *result = USBDevice::Success;
                return 0;
            default:
                return 0;
        }
    }
    // CCID (itf == 2). GET_CLOCK_FREQUENCIES / GET_DATA_RATES are refused:
    // bNumClockSupported and bNumDataRatesSupported are 0.
    if (setup->bRequest == kCcidAbort) {
        if (ccidSlot_ != nullptr) ccidSlot_->cancel();
        *result = USBDevice::Success;
    }
    return 0;
}

bool UsbDevice::callback_request_xfer_done(const USBDevice::setup_packet_t* setup, bool aborted) {
    if (aborted || setup->bmRequestType.Recipient != INTERFACE_RECIPIENT || !ownsInterface(setup->wIndex)) {
        return false;
    }
    const uint8_t itf = static_cast<uint8_t>((setup->wIndex & 0xFF) - pluggedInterface);
    if (setup->bmRequestType.Type == CLASS_TYPE && itf == 1 && setup->bRequest == kHidSetReport &&
        (setup->wValue >> 8) == kReportFeature && otp_ != nullptr) {
        otp_->onSetFeature(featureRx_);
    }
    return true;
}

// --------------------------------------------------------- endpoint ISRs --
void UsbDevice::fidoOutIsr() {
    const uint32_t n = read_finish(epFidoOut_);
    if (n == ahsm::kHidReportSize) {
        const size_t nxt = (fidoRxHead_ + 1) % kFidoRxDepth;
        if (nxt != fidoRxTail_) {  // always true: reads are only armed with room left
            memcpy(fidoRx_[fidoRxHead_], fidoRxBuf_, ahsm::kHidReportSize);
            fidoRxHead_ = nxt;
        }
    }
    if ((fidoRxHead_ + 1) % kFidoRxDepth == fidoRxTail_) {
        fidoRxPaused_ = true;  // NAK the host until the main loop drains
    } else {
        read_start(epFidoOut_, fidoRxBuf_, ahsm::kHidReportSize);
    }
}

void UsbDevice::fidoInIsr() {
    write_finish(epFidoIn_);
    fidoTxTail_ = (fidoTxTail_ + 1) % kFidoTxDepth;
    if (fidoTxTail_ != fidoTxHead_) {
        write_start(epFidoIn_, fidoTx_[fidoTxTail_], ahsm::kHidReportSize);
    } else {
        fidoTxBusy_ = false;
    }
}

void UsbDevice::kbdSendNextLocked() {
    if (kbdReleasePending_) {
        memset(kbdReport_, 0, sizeof(kbdReport_));
        kbdReleasePending_ = false;
    } else if (keyTail_ != keyHead_) {
        memset(kbdReport_, 0, sizeof(kbdReport_));
        kbdReport_[0] = keyMod_[keyTail_];
        kbdReport_[2] = keyUsage_[keyTail_];
        keyTail_ = (keyTail_ + 1) % kMaxKeys;
        kbdReleasePending_ = true;
    } else {
        kbdBusy_ = false;
        return;
    }
    kbdBusy_ = true;
    if (!write_start(epKbdIn_, kbdReport_, kKeyboardReportSize)) kbdBusy_ = false;
}

void UsbDevice::kbdInIsr() {
    write_finish(epKbdIn_);
    kbdSendNextLocked();
}

void UsbDevice::ccidOutIsr() {
    const uint32_t n = read_finish(epCcidOut_);
    const size_t nxt = (ccidRxHead_ + 1) % kCcidRxDepth;
    if (nxt != ccidRxTail_ && n <= kBulkPacketSize) {
        memcpy(ccidRx_[ccidRxHead_], ccidRxBuf_, n);
        ccidRxLen_[ccidRxHead_] = n;
        ccidRxHead_ = nxt;
    }
    if ((ccidRxHead_ + 1) % kCcidRxDepth == ccidRxTail_) {
        ccidRxPaused_ = true;
    } else {
        read_start(epCcidOut_, ccidRxBuf_, kBulkPacketSize);
    }
}

void UsbDevice::ccidInIsr() {
    write_finish(epCcidIn_);
    ccidTxBusy_ = false;
}

void UsbDevice::ccidIntIsr() {
    write_finish(epCcidInt_);
    ccidIntBusy_ = false;
}

// -------------------------------------------------------- main-loop side --
bool UsbDevice::pollReport(uint8_t report[ahsm::kHidReportSize]) {
    lock();
    if (fidoRxTail_ == fidoRxHead_) {
        unlock();
        return false;
    }
    memcpy(report, fidoRx_[fidoRxTail_], ahsm::kHidReportSize);
    fidoRxTail_ = (fidoRxTail_ + 1) % kFidoRxDepth;
    if (fidoRxPaused_ && configured_) {
        fidoRxPaused_ = false;
        read_start(epFidoOut_, fidoRxBuf_, ahsm::kHidReportSize);
    }
    unlock();
    return true;
}

bool UsbDevice::pollCcidPacket(uint8_t* out, size_t cap, size_t& len) {
    lock();
    if (ccidRxTail_ == ccidRxHead_) {
        unlock();
        return false;
    }
    const size_t n = ccidRxLen_[ccidRxTail_];
    if (n > cap) {
        unlock();
        return false;
    }
    memcpy(out, ccidRx_[ccidRxTail_], n);
    len = n;
    ccidRxTail_ = (ccidRxTail_ + 1) % kCcidRxDepth;
    if (ccidRxPaused_ && configured_) {
        ccidRxPaused_ = false;
        read_start(epCcidOut_, ccidRxBuf_, kBulkPacketSize);
    }
    unlock();
    return true;
}

void UsbDevice::pollCcid() {
    if (ccidSlot_ == nullptr) return;
    if (ccidResetPending_) {
        ccidResetPending_ = false;
        ccidSlot_->reset();
    }
    if (kCcidInterrupt && ccidNotifyPending_ && configured_) {
        lock();
        if (!ccidIntBusy_) {
            ahsm::ccid::CcidSlot::slotChangeNotification(ccidIntBuf_);
            ccidIntBusy_ = true;
            ccidNotifyPending_ = false;
            if (!write_start(epCcidInt_, ccidIntBuf_, 2)) ccidIntBusy_ = false;
        }
        unlock();
    }
    size_t len = 0;
    while (pollCcidPacket(g_ccidPacket, sizeof(g_ccidPacket), len)) {
        ccidSlot_->onBulkOut(g_ccidPacket, len);
    }
}

bool UsbDevice::waitIdle(volatile bool& busy, usb_ep_t ep) {
    const uint32_t start = static_cast<uint32_t>(millis());
    while (busy) {
        if (!configured_) return false;
        if (static_cast<uint32_t>(millis()) - start >= kTxTimeoutMs) {
            endpoint_abort(ep);
            busy = false;
            return false;
        }
    }
    return configured_;
}

bool UsbDevice::sendReport(const uint8_t report[ahsm::kHidReportSize]) {
    const uint32_t start = static_cast<uint32_t>(millis());
    for (;;) {
        if (!configured_) return false;
        lock();
        const size_t nxt = (fidoTxHead_ + 1) % kFidoTxDepth;
        if (nxt != fidoTxTail_) {
            memcpy(fidoTx_[fidoTxHead_], report, ahsm::kHidReportSize);
            fidoTxHead_ = nxt;
            if (!fidoTxBusy_) {
                fidoTxBusy_ = true;
                if (!write_start(epFidoIn_, fidoTx_[fidoTxTail_], ahsm::kHidReportSize)) {
                    fidoTxBusy_ = false;
                    fidoTxHead_ = fidoTxTail_;
                    unlock();
                    return false;
                }
            }
            unlock();
            return true;
        }
        unlock();
        if (static_cast<uint32_t>(millis()) - start >= kTxTimeoutMs) return false;  // host stopped polling
    }
}

bool UsbDevice::send(const uint8_t* data, size_t len) {
    if (!configured_ || (data == nullptr && len != 0)) return false;
    size_t off = 0;
    do {
        const size_t chunk = len - off < kBulkPacketSize ? len - off : kBulkPacketSize;
        if (!waitIdle(ccidTxBusy_, epCcidIn_)) return false;
        if (chunk != 0) memcpy(ccidTx_, data + off, chunk);  // DMA-safe copy (AXI SRAM, not DTCM)
        lock();
        ccidTxBusy_ = true;
        const bool started = write_start(epCcidIn_, ccidTx_, static_cast<uint32_t>(chunk));
        if (!started) ccidTxBusy_ = false;
        unlock();
        if (!started) return false;
        off += chunk;
        // A transfer that ends on a full packet needs a zero-length packet.
        if (off == len && chunk == kBulkPacketSize) {
            if (!waitIdle(ccidTxBusy_, epCcidIn_)) return false;
            lock();
            ccidTxBusy_ = true;
            const bool zlp = write_start(epCcidIn_, ccidTx_, 0);
            if (!zlp) ccidTxBusy_ = false;
            unlock();
            return zlp;
        }
    } while (off < len);
    return true;
}

bool UsbDevice::typeKeys(const uint8_t* modifiers, const uint8_t* usages, size_t count) {
    if (!configured_ || usages == nullptr) return false;
    lock();
    const size_t used = (keyHead_ + kMaxKeys - keyTail_) % kMaxKeys;
    if (count > kMaxKeys - 1 - used) {
        unlock();
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        keyMod_[keyHead_] = modifiers != nullptr ? modifiers[i] : 0;
        keyUsage_[keyHead_] = usages[i];
        keyHead_ = (keyHead_ + 1) % kMaxKeys;
    }
    if (!kbdBusy_) kbdSendNextLocked();
    unlock();
    return true;
}

}  // namespace portenta

#endif  // ARDUINO_PORTENTA_H7_M7
