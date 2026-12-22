#!/usr/bin/env python3
"""Check translation catalogs against the English reference (read-only).

Every ``i18n/locales/<lang>.json`` must have exactly the keys of ``en.json``
and, for each key, the same ``{placeholder}`` fields; menu items ending in
"..." must keep the suffix. Exit status 1 on any difference.
"""

import json
import pathlib
import string
import sys

LOCALES = pathlib.Path(__file__).resolve().parent.parent / "src" / "yubikey_linux" / "i18n" / "locales"


def placeholders(text: str):
    return sorted(f for _, f, _, _ in string.Formatter().parse(text) if f is not None)


def main() -> int:
    en = json.loads((LOCALES / "en.json").read_text(encoding="utf-8"))
    failed = False
    for path in sorted(LOCALES.glob("*.json")):
        if path.stem == "en":
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        errors = []
        # extra plural forms (Russian ``.few`` / ``.many``) are allowed where English has ``.other``
        extra = {k for k in set(data) - set(en)
                 if not (k.rsplit(".", 1)[-1] in ("few", "many") and k.rsplit(".", 1)[0] + ".other" in en)}
        if set(en) - set(data) or extra:
            errors.append(f"missing={sorted(set(en) - set(data))} extra={sorted(extra)}")
        for key in set(data) - set(en) - extra:
            ref = en[key.rsplit(".", 1)[0] + ".other"]
            if placeholders(data[key]) != placeholders(ref):
                errors.append(f"{key}: placeholders {placeholders(data[key])} != {placeholders(ref)}")
        for key, ref in en.items():
            if key in data:
                if placeholders(data[key]) != placeholders(ref):
                    errors.append(f"{key}: placeholders {placeholders(data[key])} != {placeholders(ref)}")
                if ref.endswith("...") and not data[key].endswith("..."):
                    errors.append(f"{key}: lost the '...' suffix")
        print(f"{path.stem:6} {len(data):4} keys  {'OK' if not errors else 'FAIL'}")
        for e in errors:
            print("   ", e)
        failed |= bool(errors)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
