// SPDX-License-Identifier: MIT
/**
 * @file arduino-hsm.ino
 * @brief Firmware entry point for the Arduino Portenta H7 (ABX00042, M7 core).
 *
 * Builds the board services (SE050C2, flash storage, button, RGB LED, USB
 * composite device) and hands them to ahsm::Device, the portable
 * composition root that is also unit tested on the host.
 *
 * Build: make firmware   (arduino-cli, FQBN arduino:mbed_portenta:envie_m7)
 * See docs/porting/portenta-h7.md for the USB identity, the flash map and the
 * hardware bring-up checklist.
 */
#if !defined(ARDUINO_PORTENTA_H7_M7)
#error "arduino-hsm targets the Portenta H7 M7 core (FQBN arduino:mbed_portenta:envie_m7)"
#endif

#include "src/ahsm/device/device.h"
#include "src/portenta/board.h"
#include "src/portenta/kv_storage.h"
#include "src/portenta/se05x_secure_element.h"
#include "src/portenta/usb_device.h"

namespace {

// The USB module must exist before main() starts the USB stack: it plugs
// itself into the core's PluggableUSBDevice from its constructor.
portenta::UsbDevice usb;

portenta::ArduinoClock clock;
portenta::RgbIndicator led(clock);
portenta::ButtonPresence button(clock, &led);
portenta::KvStoreStorage storage;
portenta::Se05xSecureElement secureElement;

ahsm::DevicePorts makePorts() {
    ahsm::DevicePorts p;
    p.fidoOut = &usb;
    p.ccidOut = &usb;
    p.keyboard = &usb;
    p.fidoSource = &usb;
    p.ccidPacketSize = portenta::UsbDevice::kBulkPacketSize;
    return p;
}

// Large object (protocol buffers): static storage, never on the stack.
ahsm::Device device(secureElement, storage, clock, button, &led, makePorts());

}  // namespace

void setup() {
    led.begin();
    button.begin();

    ahsm::Status s = storage.begin();
    if (!ahsm::ok(s)) {
        portenta::fatalError("flash storage", s);
    }
    s = device.begin();
    if (!ahsm::ok(s)) {
        // Secure element missing (wrong SKU: the Lite boards have no SE050),
        // or storage unusable: never fall back to software keys.
        portenta::fatalError("device begin (secure element or storage)", s);
    }

    usb.setCcidSlot(&device.ccidSlot());
    usb.setOtpTransport(&device.otpHid());
}

void loop() {
    // FIDO OUT reports queued by the USB interrupt handler.
    uint8_t report[ahsm::kHidReportSize];
    while (usb.pollReport(report)) {
        device.onFidoReport(report);
    }

    // CCID packets queued by the USB interrupt handler (may block on a touch).
    usb.pollCcid();

    // CTAPHID timeouts, OTP commands received through HID feature reports.
    device.poll();

    // Button gestures while idle: OTP slot 1 (short) or slot 2 (long).
    switch (button.pollEvent()) {
        case portenta::ButtonEvent::ShortPress:
            device.onButton(ahsm::otp::PressKind::Short);
            break;
        case portenta::ButtonEvent::LongPress:
            device.onButton(ahsm::otp::PressKind::Long);
            break;
        case portenta::ButtonEvent::None:
            break;
    }

    if (device.rebootRequested()) {
        // Applications were enabled or disabled through the management
        // applet: restart so that the host re-enumerates the interfaces.
        device.clearRebootRequest();
        delay(100);
        NVIC_SystemReset();
    }

    led.tick();
}
