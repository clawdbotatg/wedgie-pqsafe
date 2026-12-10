#!/usr/bin/env python3
"""new_owners() in pqsafe.py finds every address an owner call puts in (audit 12-10, A1): alone, in a MultiSend
batch, in a batch inside a batch, and it never breaks on cut or odd data.
    python3 tools/test_owner.py"""
import ast, binascii, os, sys

src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pqsafe.py")).read()
fn = [n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == "new_owners"][0]
env = {"hx": lambda b: "0x" + binascii.hexlify(bytes(b)).decode()}
exec(compile(ast.Module([fn], []), "pqsafe.py", "exec"), env)
new_owners = env["new_owners"]

A, B, C = "0x" + "aa" * 20, "0x" + "bb" * 20, "0x" + "cc" * 20
w = lambda n: n.to_bytes(32, "big")
aw = lambda a: bytes(12) + bytes.fromhex(a[2:])
add = lambda a: bytes.fromhex("0d582f13") + aw(a) + w(1)
swap = lambda old, new: bytes.fromhex("e318b52b") + aw("0x" + "00" * 19 + "01") + aw(old) + aw(new)
remove = lambda a: bytes.fromhex("f8dc5dd9") + aw("0x" + "00" * 19 + "01") + aw(a) + w(1)
one = lambda to, data, op=0: bytes([op]) + bytes.fromhex(to[2:]) + w(0) + w(len(data)) + data


def multi(*calls):
    b = b"".join(calls)
    return bytes.fromhex("8d80ff0a") + w(32) + w(len(b)) + b + bytes(-len(b) % 32)


SAFE, ZERO = "0x" + "11" * 20, "0x" + "00" * 20
cases = [
    ("add", add(A), [A]),
    ("swap", swap(A, B), [B]),
    ("remove", remove(A), []),
    ("a token send", bytes.fromhex("a9059cbb") + aw(A) + w(5), []),
    ("no data", b"", []),
    ("add, cut short", add(A)[:30], []),
    ("batch: add then remove", multi(one(SAFE, add(A)), one(SAFE, remove(B))), [A]),
    ("batch: target 0", multi(one(ZERO, add(C))), [C]),
    ("batch: a send, then a swap", multi(one(A, b""), one(SAFE, swap(A, B))), [B]),
    ("batch in a batch", multi(one(A, multi(one(SAFE, add(B))), 1), one(SAFE, add(C))), [B, C]),
    ("batch, a length too long", bytes.fromhex("8d80ff0a") + w(32) + w(10 ** 9) + one(SAFE, add(A)), [A]),
    ("batch, an inner length too long", multi(bytes([0]) + bytes.fromhex(SAFE[2:]) + w(0) + w(2 ** 255) + add(A)), [A]),
    ("batch, offset past the end", bytes.fromhex("8d80ff0a") + w(2 ** 200) + w(4), []),
    ("batch, moved offset", bytes.fromhex("8d80ff0a") + w(64) + w(0) + w(len(one(SAFE, add(A)))) + one(SAFE, add(A)), [A]),
]
bad = 0
for name, data, want in cases:
    for d in (data, bytearray(data), memoryview(data)):
        got = new_owners(d)
        if got != want:
            bad += 1
            print("FAIL", name, got, "want", want)
for i in range(2000):                   # random bytes after each selector: never an error
    for sel in ("0d582f13", "e318b52b", "8d80ff0a"):
        new_owners(bytes.fromhex(sel) + os.urandom(i % 300))
print("FAIL" if bad else "ok", "new_owners:", len(cases), "cases")
sys.exit(1 if bad else 0)
