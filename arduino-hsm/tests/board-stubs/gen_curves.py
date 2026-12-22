#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regenerate the curve tables of firmware/.../portenta/se05x_curves.h.

Usage: gen_curves.py <plug-and-trust>/hostlib/hostLib/inc/se05x_ecc_curves_values.h

Prints the array definitions and kCurveTable to stdout; paste them between
the "clang-format off/on" markers of se05x_curves.h. The input file is NXP
Plug & Trust (BSD-3-Clause). Run with `python3 -I`.
"""
import re, sys
src = open(sys.argv[1]).read()
curves = [("prime256v1", "kCurveNistP256", 0x03), ("secp384r1", "kCurveNistP384", 0x04),
          ("secp521r1", "kCurveNistP521", 0x05), ("brainpoolP256r1", "kCurveBrainpool256", 0x09),
          ("brainpoolP384r1", "kCurveBrainpool384", 0x0B), ("brainpoolP512r1", "kCurveBrainpool512", 0x0C),
          ("secp256k1", "kCurveSecp256k1", 0x10)]
def get(name, part):
    m = re.search(r"#define EC_PARAM_%s_%s\s*\\\n((?:\s*(?:0x[0-9A-Fa-f]{2},?\s*)+\\?\n)+)" % (name, part), src)
    vals = re.findall(r"0x[0-9A-Fa-f]{2}", m.group(1))
    return vals
out = []
for name, cname, cid in curves:
    parts = {p: get(name, p) for p in ("prime", "a", "b", "x", "y", "order")}
    n = len(parts["prime"])
    for p in ("a", "b", "x", "y", "order"):
        assert len(parts[p]) == n, (name, p, len(parts[p]), n)
    def arr(label, vals):
        lines = []
        for i in range(0, len(vals), 12):
            lines.append("    " + ", ".join(v.upper().replace("0X", "0x") for v in vals[i:i+12]) + ",")
        return "static const uint8_t k_%s_%s[] = {\n%s\n};\n" % (name, label, "\n".join(lines))
    out.append("/* %s (SE05x curve id 0x%02X), %d-byte field */\n" % (name, cid, n))
    out.append(arr("prime", parts["prime"]))
    out.append(arr("a", parts["a"]))
    out.append(arr("b", parts["b"]))
    out.append(arr("g", ["0x04"] + parts["x"] + parts["y"]))
    out.append(arr("order", parts["order"]))
    out.append("\n")
tbl = ["static const CurveParams kCurveTable[] = {"]
for name, cname, cid in curves:
    tbl.append("    {0x%02X, k_%s_prime, k_%s_a, k_%s_b, k_%s_g, k_%s_order, sizeof(k_%s_prime)}," % (cid, name, name, name, name, name, name))
tbl.append("};")
print("".join(out) + "\n".join(tbl))
