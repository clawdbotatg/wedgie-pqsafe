#!/usr/bin/env python3
"""The copies this app carries still match where they come from (audit 12-10: A1 was a copy that didn't fit).
  1. Every name the reader (copied from wedgie-safe) takes from the app is in pqsafe.py.
  2. pqsafe_lsp.mpy is, byte for byte, wedgie-pq's mp/lsp/lsp.mpy.
  3. The contract code and the verifier's address in pqsafe_addr.py are the ones wedgie-pq's tests pin.
  4. wedgie.dev's copy of them (src/safe/pqaddr.ts) is the same.
    python3 tools/test_copies.py        wedgie-pq and wedgie-dev beside this repo, or WEDGIE_PQ= / WEDGIE_DEV=
A checkout that isn't there is a FAIL for wedgie-pq and a "skipped" line for wedgie-dev."""
import ast, glob, os, re, sys

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, HERE)
bad = 0


def check(ok, what):
    global bad
    bad += not ok
    print("ok  " if ok else "FAIL", what)


def beside(env, name):
    for p in (os.environ.get(env), os.path.join(HERE, "..", name)):
        if p and os.path.isdir(p):
            return p


# 1. the reader's names
app = ast.parse(open(os.path.join(HERE, "pqsafe.py")).read())
have = set()
for n in app.body:
    if isinstance(n, (ast.FunctionDef, ast.ClassDef)):
        have.add(n.name)
    elif isinstance(n, ast.Assign):
        have.update(t.id for t in n.targets if isinstance(t, ast.Name))
    elif isinstance(n, (ast.Import, ast.ImportFrom)):
        have.update((a.asname or a.name).split(".")[0] for a in n.names)
want = {}
for f in sorted(glob.glob(os.path.join(HERE, "pqsafe_*.py"))):
    t = ast.parse(open(f).read())
    alias = {a.asname or a.name for n in ast.walk(t) if isinstance(n, ast.Import) for a in n.names if a.name == "pqsafe"}
    for n in ast.walk(t):
        if isinstance(n, ast.ImportFrom) and n.module == "pqsafe":
            for a in n.names:
                want.setdefault(a.name, os.path.basename(f))
        elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in alias:
            want.setdefault(n.attr, os.path.basename(f))
        elif isinstance(n, ast.Call) and getattr(n.func, "id", "") == "getattr" and len(n.args) > 1 \
                and isinstance(n.args[0], ast.Name) and n.args[0].id in alias and isinstance(n.args[1], ast.Constant):
            want.setdefault(n.args[1].value, os.path.basename(f))
miss = sorted("%s (%s)" % (k, v) for k, v in want.items() if k not in have)
check(not miss, "every name the reader takes from the app is in pqsafe.py (%d names)%s" % (len(want), ": missing " + ", ".join(miss) if miss else ""))
check("signer" in want, 'the reader still asks for "signer" (if not, this test reads the reader wrongly)')

# 2, 3. wedgie-pq
import pqsafe_addr as A
from pqsafe_keccak import keccak256
pq = beside("WEDGIE_PQ", "wedgie-pq")
if not pq:
    check(False, "a wedgie-pq checkout beside this repo, or WEDGIE_PQ=<one>")
else:
    rd = lambda *p: open(os.path.join(pq, *p), "rb").read()
    check(rd("mp", "lsp", "lsp.mpy") == open(os.path.join(HERE, "pqsafe_lsp.mpy"), "rb").read(),
          "pqsafe_lsp.mpy is wedgie-pq's mp/lsp/lsp.mpy, byte for byte")
    pin = rd("contracts", "test", "Pin.t.sol").decode()
    m = re.search(r"type\(BothSigner\)\.creationCode\),\s*0x([0-9a-f]{64})", pin)
    check(bool(m) and keccak256(A.BOTH_CODE).hex() == m.group(1), "BothSigner's code here is the one wedgie-pq pins (Pin.t.sol)")
    sph = rd("contracts", "test", "Sphincs.t.sol").decode()
    m = re.search(r"type\(LeanKey\)\.creationCode\),[^;]*?bytes16\(0x([0-9a-f]{32})\),\s*bytes16\(0x([0-9a-f]{32})\)", sph)
    check(bool(m) and keccak256(A.KEY_CODE).hex() == m.group(1) + m.group(2), "LeanKey's code here is the one wedgie-pq pins (Sphincs.t.sol)")
    check(("verifier(), 0x" + A.VERIFIER.hex()) in rd("contracts", "test", "AuditCheck.t.sol").decode().lower(),
          "the verifier's address here is the one wedgie-pq's factory gives (AuditCheck.t.sol)")

# 4. wedgie.dev
dev = beside("WEDGIE_DEV", "wedgie-dev")
if not dev:
    print("     skipped: no wedgie-dev checkout beside this repo (WEDGIE_DEV=<one>): its src/safe/pqaddr.ts not compared")
else:
    ts = open(os.path.join(dev, "src", "safe", "pqaddr.ts")).read()
    g = lambda name: (re.search(r"const %s = \"0x([0-9a-fA-F]+)\"" % name, ts) or [None, ""])[1].lower()
    for name, mine in (("KEY_CODE", A.KEY_CODE), ("BOTH_CODE", A.BOTH_CODE), ("VERIFIER", A.VERIFIER)):
        check(g(name) == mine.hex(), "wedgie.dev's %s (src/safe/pqaddr.ts) is this app's" % name)
print("FAILED" if bad else "all ok")
sys.exit(1 if bad else 0)
