#!/usr/bin/env python3
"""The reader: Safe Signer's own (clawdbotatg/wedgie-safe), copied and renamed. One reader, never a second one.
Run after a Safe Signer release, then bump this app's version:
    python3 tools/sync.py [../wedgie-safe]
It copies the files below as pqsafe_*, points their imports at pqsafe, and compiles the big ones (.mpy)."""
import os, re, subprocess, sys

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "wedgie-safe")
MODS = ("read", "7730", "8362", "book", "wire", "roots", "icons", "blockie", "key")
MPY = ("pqsafe", "pqsafe_addr", "pqsafe_key", "pqsafe_read", "pqsafe_7730", "pqsafe_8362", "pqsafe_book", "pqsafe_wire")
NAME = re.compile(r"\bsafe_(%s|keccak)\b" % "|".join(MODS))

sha = subprocess.run(["git", "-C", SRC, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
for m in MODS:
    s = open(os.path.join(SRC, "safe_%s.py" % m)).read()
    s = NAME.sub(r"pqsafe_\1", s)
    s = re.sub(r"\bfrom safe import\b", "from pqsafe import", s)
    s = re.sub(r"\bimport safe as A\b", "import pqsafe as A", s)
    if re.search(r"\b(import safe\b|from safe\b)", s):
        sys.exit("safe_%s.py: an import of safe this script doesn't know" % m)
    with open(os.path.join(HERE, "pqsafe_%s.py" % m), "w") as f:
        f.write("# Copied from clawdbotatg/wedgie-safe %s (safe_%s.py) by tools/sync.py. Don't edit here.\n" % (sha, m) + s)
with open(os.path.join(SRC, "safe_icons.bin"), "rb") as a, open(os.path.join(HERE, "pqsafe_icons.bin"), "wb") as b:
    b.write(a.read())
import mpy_cross
for m in MPY:
    subprocess.run([mpy_cross.mpy_cross, "-s", m + ".py", "-o", os.path.join(HERE, m + ".mpy"), os.path.join(HERE, m + ".py")], check=True)
print("from wedgie-safe", sha)
# a reader that asks the app for a name it doesn't have (audit 12-10, A1: "signer") stops here
sys.exit(subprocess.run([sys.executable, os.path.join(HERE, "tools", "test_copies.py")]).returncode)
