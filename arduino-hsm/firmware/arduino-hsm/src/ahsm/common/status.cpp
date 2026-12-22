// SPDX-License-Identifier: MIT
#include "status.h"

namespace ahsm {

const char* toString(Status s) {
    switch (s) {
        case Status::Ok: return "ok";
        case Status::InvalidArgument: return "invalid-argument";
        case Status::BufferTooSmall: return "buffer-too-small";
        case Status::NotFound: return "not-found";
        case Status::AlreadyExists: return "already-exists";
        case Status::NoSpace: return "no-space";
        case Status::CryptoError: return "crypto-error";
        case Status::IoError: return "io-error";
        case Status::NotSupported: return "not-supported";
        case Status::AuthFailed: return "auth-failed";
        case Status::Blocked: return "blocked";
        case Status::Timeout: return "timeout";
        case Status::Denied: return "denied";
        case Status::Cancelled: return "cancelled";
        case Status::InvalidState: return "invalid-state";
        case Status::Corrupted: return "corrupted";
    }
    return "unknown";
}

}  // namespace ahsm
