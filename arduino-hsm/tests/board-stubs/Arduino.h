/*
 * API STUB FOR HOST SYNTAX CHECKING ONLY -- never linked, never run.
 *
 * Declarations copied from the ArduinoCore-mbed 4.x core for the Portenta
 * H7 M7 (cores/arduino/api/Common.h, variants/PORTENTA_H7_M7/pinmode_arduino.h,
 * variants/PORTENTA_H7_M7/pins_arduino.h, cores/arduino/Serial.h), reduced
 * to what firmware/arduino-hsm/src/portenta uses.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint32_t pin_size_t;  // Common.h, EXTENDED_PIN_MODE
typedef enum { LOW = 0, HIGH = 1, CHANGE = 2, FALLING = 3, RISING = 4 } PinStatus;
typedef enum {
    INPUT = 0x0,
    OUTPUT = 0x1,
    INPUT_PULLUP = 0x2,
    INPUT_PULLDOWN = 0x3,
} PinMode;
typedef uint8_t byte;

// mbed PinNames.h (TARGET_PORTENTA_H7): only the pins used here.
typedef enum { PI_12 = 0x8C, PK_1 = 0xA1, PK_5 = 0xA5, PK_6 = 0xA6, PK_7 = 0xA7, NC = -1 } PinName;

// pins_arduino.h
#define LEDR (23u)
#define LEDG (24u)
#define LEDB (25u)
#define D0 (0u)
#define D1 (1u)
#define SERIAL_CDC 1
#define BOARD_NAME "Envie M7"
#define BOARD_VENDORID 0x2341
#define BOARD_PRODUCTID 0x025b

void pinMode(pin_size_t pinNumber, PinMode pinMode);
void digitalWrite(pin_size_t pinNumber, PinStatus status);
PinStatus digitalRead(pin_size_t pinNumber);
// overloads.h
void pinMode(PinName pinNumber, PinMode pinMode);
void digitalWrite(PinName pinNumber, PinStatus status);
PinStatus digitalRead(PinName pinNumber);

unsigned long millis(void);
unsigned long micros(void);
void delay(unsigned long);
void delayMicroseconds(unsigned int us);

// CMSIS core_cm7.h (reached from Arduino.h through the mbed target headers;
// sketches such as RPC.cpp and the Nano33BLE_System examples call it directly).
[[noreturn]] void __NVIC_SystemReset(void);
#define NVIC_SystemReset __NVIC_SystemReset

#ifdef __cplusplus
namespace arduino {
class String;
class UART {
public:
    void begin(unsigned long baud);
    size_t print(const char* s);
    size_t print(int v);
    size_t println(const char* s);
    size_t println(int v);
    size_t println();
    operator bool();
};
}  // namespace arduino
using namespace arduino;
extern arduino::UART _UART_USB_;
extern arduino::UART _UART1_;
#if defined(SERIAL_CDC)
#define Serial _UART_USB_
#else
#define Serial _UART1_
#endif
#endif
