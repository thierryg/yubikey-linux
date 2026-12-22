/*
 * API STUB FOR HOST SYNTAX CHECKING ONLY -- never linked, never run.
 * Values and macros copied from mbed-os platform/include/platform/mbed_error.h
 * (ArduinoCore-mbed copy), reduced to what kv_storage.cpp uses.
 */
#pragma once
#include <stdint.h>

typedef int mbed_error_status_t;
#define MBED_SUCCESS 0
#define MBED_ERROR_TYPE_POSIX 3
#define MBED_ERROR_STATUS_TYPE_POS 29
#define MBED_ERROR_STATUS_TYPE_MASK (0x60000000)
#define MBED_ERROR_STATUS_CODE_POS 0
#define MBED_ERROR_STATUS_CODE_MASK (0x0000FFFF)
#define MBED_GET_ERROR_TYPE(error_status) ((error_status & MBED_ERROR_STATUS_TYPE_MASK) >> MBED_ERROR_STATUS_TYPE_POS)
#define MBED_GET_ERROR_CODE( error_status )         (int)((MBED_GET_ERROR_TYPE( error_status ) == MBED_ERROR_TYPE_POSIX)?(-error_status):((error_status & MBED_ERROR_STATUS_CODE_MASK) >> MBED_ERROR_STATUS_CODE_POS))

typedef enum _mbed_error_code {
    MBED_ERROR_CODE_INVALID_ARGUMENT = 257,
    MBED_ERROR_CODE_INVALID_DATA_DETECTED = 258,
    MBED_ERROR_CODE_INVALID_SIZE = 261,
    MBED_ERROR_CODE_ITEM_NOT_FOUND = 263,
    MBED_ERROR_CODE_MEDIA_FULL = 267,
    MBED_ERROR_CODE_WRITE_PROTECTED = 274,
} mbed_error_code_t;
