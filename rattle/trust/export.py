"""Build-time export of the three trusted, total comparison chains only.

Never accept a path or source text from a caller. This translator neither runs
AnTT nor establishes a proof. Fail on every unsupported construct.
"""

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEST = ROOT.parents[1] / "src/trust/policy.py"
SIGNATURES = {
    "price": "quote: u64, cap: u64, charge: u64",
    "delivery": "billing: u8, risk: u8, pending: u8, defects: u8, age: u64, limit: u64",
    "admit": "size: u64, used: u64",
}


def emit():
    raw = (ROOT / "src/lib.rt").read_bytes()
    src = re.sub(r"//[^\n]*", "", raw.decode()).split()
    out = [
        "# Generated from rattle/trust/src/lib.rt. Run export.py to update.",
        'SOURCE_SHA256 = "' + hashlib.sha256(raw).hexdigest() + '"',
    ]

    def take(literal):
        tokens = literal.split()
        if src[: len(tokens)] != tokens:
            raise ValueError(f"expected {literal}")
        del src[: len(tokens)]

    def number():
        value = src.pop(0)
        if not re.fullmatch(r"0|[1-9][0-9]{0,2}", value):
            raise ValueError("expected small unsigned literal")
        return value

    take('#![targets("x86_64-linux")]')
    for name, signature in SIGNATURES.items():
        args = [s.split(":")[0] for s in signature.split(", ")]
        take(f"#[total] pub fn {name}({signature}) -> u8")
        take("ensures { result ≡ specs." + name + " " + " ".join(args) + " } {")
        out.extend(["", "", f"def {name}({', '.join(args)}):"])
        while src[0] == "if":
            take("if")
            left = src.pop(0) if src[0] in args else number()
            take("<")
            right = src.pop(0) if src[0] in args else number()
            take("{")
            out.extend([f"    if {left} < {right}:", "        return " + number()])
            take("} else")
        take("{")
        out.append("    return " + number())
        take("} }")
    if src:
        raise ValueError("unexpected trailing tokens")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        if DEST.read_text() != emit():
            raise SystemExit("policy export is stale")
    elif len(sys.argv) == 1:
        DEST.write_text(emit())
    else:
        raise SystemExit("usage: export.py [--check]")
