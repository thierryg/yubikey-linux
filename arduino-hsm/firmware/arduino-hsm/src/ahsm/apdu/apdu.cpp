// SPDX-License-Identifier: MIT
#include "apdu.h"

namespace ahsm {

Status parseApdu(ByteView raw, Apdu& out) {
    out = Apdu();
    if (raw.size() < 4) {
        return Status::InvalidArgument;
    }
    out.cla = raw[0];
    out.ins = raw[1];
    out.p1 = raw[2];
    out.p2 = raw[3];
    ByteView body = raw.sub(4);
    const size_t n = body.size();

    if (n == 0) {  // Case 1.
        return Status::Ok;
    }
    if (n == 1) {  // Case 2S.
        out.hasLe = true;
        out.le = body[0] == 0 ? 256 : body[0];
        return Status::Ok;
    }
    if (body[0] != 0) {  // Short Lc.
        size_t lc = body[0];
        if (n == 1 + lc) {  // Case 3S.
            out.data = body.sub(1, lc);
            return Status::Ok;
        }
        if (n == 2 + lc) {  // Case 4S.
            out.data = body.sub(1, lc);
            out.hasLe = true;
            out.le = body[1 + lc] == 0 ? 256 : body[1 + lc];
            return Status::Ok;
        }
        return Status::InvalidArgument;
    }
    // body[0] == 0 and n >= 2: extended length.
    out.extended = true;
    if (n == 3) {  // Case 2E.
        size_t le = loadBe16(body.data() + 1);
        out.hasLe = true;
        out.le = le == 0 ? 65536 : static_cast<uint32_t>(le);
        return Status::Ok;
    }
    if (n < 3) {
        return Status::InvalidArgument;
    }
    size_t lc = loadBe16(body.data() + 1);
    if (lc == 0) {
        return Status::InvalidArgument;
    }
    if (n == 3 + lc) {  // Case 3E.
        out.data = body.sub(3, lc);
        return Status::Ok;
    }
    if (n == 5 + lc) {  // Case 4E.
        out.data = body.sub(3, lc);
        size_t le = loadBe16(body.data() + 3 + lc);
        out.hasLe = true;
        out.le = le == 0 ? 65536 : static_cast<uint32_t>(le);
        return Status::Ok;
    }
    return Status::InvalidArgument;
}

namespace sw {

uint16_t fromStatus(Status s) {
    switch (s) {
        case Status::Ok: return kOk;
        case Status::InvalidArgument: return kIncorrectData;
        case Status::BufferTooSmall: return kWrongLength;
        case Status::NotFound: return kReferenceNotFound;
        case Status::AlreadyExists: return kConditionsNotSatisfied;
        case Status::NoSpace: return kNotEnoughMemory;
        case Status::NotSupported: return kFunctionNotSupported;
        case Status::AuthFailed: return kSecurityNotSatisfied;
        case Status::Blocked: return kAuthMethodBlocked;
        case Status::Timeout:
        case Status::Denied:
        case Status::Cancelled:
        case Status::InvalidState: return kConditionsNotSatisfied;
        case Status::Corrupted:
        case Status::IoError: return kMemoryFailure;
        case Status::CryptoError: return kUnknown;
    }
    return kUnknown;
}

}  // namespace sw
}  // namespace ahsm
