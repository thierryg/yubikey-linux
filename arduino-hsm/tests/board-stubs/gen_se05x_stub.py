#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regenerate tests/board-stubs/Arduino_SE05X.h from an Arduino_SE05X checkout.

Usage: gen_se05x_stub.py <Arduino_SE05X>/src/lib/apdu  > Arduino_SE05X.h

Copies the type definitions of se05x_types.h, the prototypes of se05x_tlv.h
and every Se05x_API_* prototype of se05x_APDU_apis.h (NXP, Apache-2.0) and
appends a reduced SE05XClass. API stub for syntax checking only.
Run with `python3 -I`.
"""
import re
import sys

S = sys.argv[1]
types = open(S + "/se05x_types.h").read()
tlv = open(S + "/se05x_tlv.h").read()
apis = open(S + "/se05x_APDU_apis.h").read()
CONST = "/* ********************** Constants ********************** */"
body = types.split(CONST, 1)[1].rsplit("#endif", 1)[0]
tlvbody = tlv.split(CONST, 1)[1].split("/* ********************** Defines", 1)[0]
protos = [m.group(0) for m in re.finditer(r"^smStatus_t Se05x_API_\w+\(.*?\);", apis, re.S | re.M)]
sys.stdout.write(
    "/*\n * API STUB FOR HOST SYNTAX CHECKING ONLY -- never linked, never run.\n"
    " *\n * Stand-in for Arduino_SE05X (https://github.com/arduino-libraries/Arduino_SE05X).\n"
    " * The SE05x type definitions and prototypes below are copied verbatim from\n"
    " * the library's reduced NXP Plug & Trust Nano layer\n"
    " * (src/lib/apdu/se05x_types.h, se05x_tlv.h, se05x_APDU_apis.h):\n"
    " *   Copyright 2021,2022,2024,2026 NXP\n *   SPDX-License-Identifier: Apache-2.0\n"
    " * The SE05XClass declaration is reduced to the members arduino-hsm uses,\n"
    " * with the signatures of src/SE05X.h. Regenerate with gen_se05x_stub.py\n"
    " * when the library changes.\n */\n#pragma once\n#include <stddef.h>\n#include <stdint.h>\n"
    "#include <string.h>\n\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n/* ---- se05x_types.h ---- */\n"
    + body + "\n/* ---- se05x_tlv.h (prototypes) ---- */\n" + tlvbody
    + "\n/* ---- se05x_APDU_apis.h (prototypes) ---- */\n" + "\n".join(protos)
    + "\n\n#ifdef __cplusplus\n}\n\n/* ---- SE05X.h (reduced) ---- */\nclass SE05XClass {\npublic:\n"
    "    SE05XClass();\n    virtual ~SE05XClass();\n    int begin();\n    void end();\n"
    "    inline Se05xSession_t* getSession() { return &_se05x_session; }\nprivate:\n"
    "    Se05xSession_t _se05x_session;\n};\nextern SE05XClass SE05X;\n#endif\n"
)
