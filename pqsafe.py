# PQ Safe Signer: signs Safe transactions with a post-quantum key: leanSPHINCS, the Ethereum Foundation's
# (github.com/ethereum/lean-sphincs). Hashes only (keccak). Checked on chain by their verifier, byte for byte.
# A test: small money only. The page: wedgie.dev/pqsafe. The contracts and the signer's C source:
# github.com/clawdbotatg/wedgie-pq (mp/lsp).
#
# The key: 32 bytes the secure chip (Trust M) derives from a seed in its data slot 9. The seed never leaves
# the chip and is locked there for good. The derived key is in this wedgie's memory while it signs, then wiped
# (done()). Saved (/saves/pqsafe): the public key (spk), 1,024 leaves of its top tree (t.bin, 18 KB, nothing
# secret: signing takes 40 seconds with them, 2 minutes more without), and how many times it signed (signed).
# Never version 13's names (lpk, n0..n15, count): its key's files stay as they are, so version 13 can still sign
# for an old Safe that was not emptied.
# The key is good for 340,000 signatures (their "standard users" profile, proven). The count is on the home
# screen. Past 300,000 every signing warns; past 340,000 the warning is red. It warns, it never refuses.
# A signature is checked on the wedgie, the way the contract checks it, before any byte of it leaves.
#
# Its questions are black, not white, so they can't be taken for Safe Signer's.
# It works out the Safe transaction hash itself from the fields it is sent.
# What a transaction does is read by Safe Signer's own reader (pqsafe_read, pqsafe_7730, ...: copies made by
# tools/sync.py, never edited here): the same ERC-7730 descriptors, proven against the same roots (pqsafe_roots).
# It warns, it never refuses (Austin, 11-30). Nothing red: one press per page. A small red line (not audited,
# ETH with a call, an unknown chain): hold green 3 seconds on the last page. A red page (can't read it, a
# delegatecall, an unlimited approval, a gas refund): hold green 6 seconds. Nothing is ever under the buttons.
#
# USB (one JSON line each way; everything else goes to the slot, so hello/shot/jobs still work):
#   {"id":1,"type":"pq_key"} -> {"id":1,"type":"pq_key","pk":"<72 hex: P, the root>","count":n} (pk null: no key yet)
#   {"id":2,"type":"pq_make"} -> asks, makes the seed if the chip has none, locks it for good, works the key out
#     (3 minutes; lines '@making <n>' on the way, n of 1024), then pq_key ("locked": true).
#     Or {"type":"refused"}.
#     From version 15 a wedgie with no key says "No key yet, press green" and starts the same thing on a real
#     press, with no request (Austin, 12-10: a key isn't started from a website). Its answer then has "id": null.
#   {"id":3,"type":"pq_lock"} -> a key from before version 6: asks (hold 3 s), locks its secret in the chip for
#     good -> {"type":"pq_lock","locked":true}. Already locked: the same answer, no question.
#   {"type":"pq_clear","at":0,"n":<bytes>,"hex":".."} (or "raw": k and k bytes after the line) -> {"type":"pq_clear",
#     "have":n}: the next transaction's clear-signing bundle, in pieces (Safe Signer's safe_clear).
#   {"type":"pq_data","at":0,"hex":".."} -> {"type":"pq_data","have":n}: its data in pieces, when it's long; the
#     pq_sign then says "data":"@".
#   {"type":"pq_pre","call":i,"chainId":c,"safe":"0x.."} -> {"type":"pq_pre","call":i,"read":true|false}: call i of
#     a MultiSend batch, read now from the bundle just sent (version 20). Order: the data (pq_data), then for each
#     call its own bundle (pq_clear) and a pq_pre, then pq_sign with "data":"@" and no bundle. For a batch whose
#     descriptors together are more than one bundle holds. hello says "pq_pre": 1.
#   {"type":"pq_review","round":n,"registry":"..","root":"..","signature":".."} -> {"type":"pq_review","round":n}:
#     a signed clear-review round (Safe Signer's safe_review).
#   {"id":3,"type":"pq_sign","tx":{"chainId":1,"safe":"0x..","to":"0x..","value":"1000","data":"0x","operation":0,
#     "safeTxGas":"0","baseGas":"0","gasPrice":"0","gasToken":"0x..","refundReceiver":"0x..","nonce":0}}
#   -> on a real green press: lines '@sig "<hex>"' (the 5,646-byte signature, in order), then
#      {"id":3,"type":"pq_sig","safeTxHash":"0x..","pk":"..","bytes":5646,"count":n}
#   -> {"id":3,"type":"refused"} (red, or no answer in 2 minutes) or {"type":"error","error":".."}
#   Both keys (version 8): the chip's P-256 key (Safe Signer's own: KEY2, locked for good) signs too, and a Safe
#   whose owner is wedgie-pq's BothSigner needs both. pq_key, pq_make and hello carry "curve": {"x","y"} or null.
#   pq_make makes the P-256 key too when the chip has none (it asks). A pq_sign with "both": true signs with
#   both: the P-256 key signs the Safe tx hash as a WebAuthn message (as Safe Signer does), the post-quantum key
#   signs keccak256(DOMAIN, chainId, the owner contract, the Safe tx hash) and four zero bytes (LeanKey.sol). The pq_sig then carries "curve":
#   {"r","s","authenticatorData","clientDataFields"} and "slhHash".
#   hello answers also carry "pq": the public key or null, "pq_scheme": "leansphincs", "pq_count", "pq_owner": its owner contract's address or null,
#   "pq_clear": the clear-signing data it trusts, "pq_chunk", "pq_raw": hex chars and raw bytes per piece,
#   "pq_review": the review round saved.
import sys, select, json, time, gc, binascii
import lcd as L
import wedgie as W
import save
import ui
from ui import WHITE, INK, MUTED, GREY, GREEN, GREEN_D, RED

FW = "pqsafe-21"
ASK_MS = 120000
SIG = 5646
SCHEME = "leansphincs"
GOOD = 340000           # signatures this key is good for (leanSPHINCS, standard users: proven in Lean)
SOON = 300000           # from here every signing says so
LABEL = b"leansphincs safe owner 0"     # never the labels of version 12's or 13's keys: another key
PAD = bytes(4)          # the key signs 36 bytes: the hash, then these (wedgie-pq LeanKey.sol)
# as Safe Signer's: the reader says a chain's name and its coin from these
CHAINS = {1: "Ethereum", 10: "Optimism", 56: "BNB Chain", 100: "Gnosis", 137: "Polygon", 146: "Sonic", 999: "HyperEVM",
          4663: "Robinhood", 5042: "Arc", 8453: "Base", 9745: "Plasma", 42161: "Arbitrum", 42220: "Celo",
          43114: "Avalanche", 84532: "Base Sepolia", 11155111: "Sepolia"}
NATIVE = {56: "BNB", 100: "XDAI", 137: "POL", 146: "S", 999: "HYPE", 5042: "USDC", 9745: "XPL", 42220: "CELO",
          43114: "AVAX"}
DOMAIN = binascii.unhexlify("47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218")
SAFE_TX = binascii.unhexlify("bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8")
BOTH_DOMAIN = binascii.unhexlify("1cc5aff5f16cbaebd16e1a5896134bf4a78dd2f0b7c8a9b9560e9eeef201c686")   # keccak256("wedgie-pq BothSigner v1")
RP_ID = b"wedgie.dev"   # the P-256 half is a WebAuthn message, as Safe Signer's
FIELDS = '"origin":"https://wedgie.dev"'
CHUNK = 500             # hex chars per piece. Was 2000: the firmware's line reader copies a whole line, and after
                        # a signing no heap had 2 KB in one piece for it: the app died reading the next bundle
                        # (tools/pqreal.mjs, 12-09). A 560-byte line fits where that one did not.
RAW = 4096              # bytes per raw piece
MAX_DATA = 8000         # bytes of tx data
LINE_DATA = 4096        # bytes of it a pq_sign line may carry itself
CLEAR_BUF = 6600        # the bundle's block, taken at start while the heap is whole (Safe Signer's lesson)
CLEAR_MAX = 10000
BIG = "big"             # a line kind: big text
ADDR = "addr"           # a line kind: an address in full, its blockie beside it
ROOM = 94               # px of lines a page has, under the Safe and the title


# ---- what the reader takes from its app (Safe Signer's safe.py has the same) ----

def coin(tx):
    """The chain's coin, or "coins" on a chain this app has no name for: never ETH by guess (the reader's pages
    use this too)."""
    c = tx["chainId"]
    return NATIVE.get(c, "ETH") if c in CHAINS else "coins"


def unhex(s):
    s = str(s or "")
    if s[:2] in ("0x", "0X"):
        s = s[2:]
    if len(s) % 2:
        raise ValueError("odd hex")
    return binascii.unhexlify(s)


def word(n):
    return n.to_bytes(32, "big")


def aword(a):
    return bytes(12) + unhex(a)


def short(a):
    return a[:6] + ".." + a[-4:]


def amount(n, dec):
    """n / 10**dec, cut (not rounded) to 6 decimals, or to 4 digits past the zeros when under 1 (0.0009026)."""
    s = "-" if n < 0 else ""
    n = abs(n)
    if not dec:
        return s + str(n)
    w, f = divmod(n, 10 ** dec)
    f = ("%0" + str(dec) + "d") % f
    k = 6 if w else max(6, len(f) - len(f.lstrip("0")) + 4)
    f = f[:k].rstrip("0")
    return s + ("%d.%s" % (w, f) if f else str(w))


def hx(b):
    return "0x" + binascii.hexlify(b).decode()


d = None
keys = None
_poll = None
key = None          # the public key, 72 hex, or None
curve = None        # the chip's P-256 key, {"x": "0x..", "y": "0x.."}, or None: with it a Safe's owner needs both
owner = None        # the owner contract's address, "0x.." checksummed (pqsafe_addr.py), or None: what owns a Safe.
                    # With a P-256 key it is the one that needs both keys; without, the post-quantum key's alone
signer = None       # owner, under the name the reader looks for (pqsafe_book.name: "THIS wedgie"). Set in confirm.
                    # Version 15 and before had no such name: the label never showed (audit 12-10, A1)
count = 0           # how many times this key signed (saved before each signing starts)
locked = False      # its secret is locked in the chip for good (what was saved when it was locked)
note = ""
dirty = True


# ---- the key ------------------------------------------------------------------------------------

def _chip():
    import optiga
    return optiga.Chip(), optiga.DATA[9]


def _unload():
    """The chip's driver out of memory: the reader needs the room for the next transaction. Version 11 kept it
    loaded (14 KB) and the reader then had no room on a real wedgie: "add an owner" came up as the red "can't
    read this" (Austin, 12-06). Not pqsafe_lsp: machine code is never given back."""
    for m in ("optiga", "trustm", "pqsafe_key"):
        sys.modules.pop(m, None)
    gc.collect()


def seeded():
    c, slot = _chip()
    m = c.metadata(slot)
    return m.get(0xE8) == b"\x21" and m.get(0xD1) == b"\xff"


def make_seed():
    c, slot = _chip()
    c.write(slot, c.random(64), erase=True)
    c.set_metadata(slot, {0xE8: b"\x21", 0xD1: b"\xff", 0xD3: b"\x00"})     # a secret to derive from; read: never


OPEN = b"\xe1\xfc\x07"     # a change rule: only while the object's lifecycle is below 07


def _sealed(m):
    """This metadata is a secret of this app's, locked for good: the lifecycle is 07 AND the change rule closes
    at 07 (the lifecycle alone protects nothing), read never, derive always, and no update rule that could
    reset it (D8). Review 12-02, P1-P3."""
    return (m.get(0xC0) == b"\x07" and m.get(0xD0) in (OPEN, b"\xff") and m.get(0xE8) == b"\x21"
            and m.get(0xD1) == b"\xff" and m.get(0xD3) == b"\x00" and 0xD8 not in m)


def is_locked():
    """The chip's own word. True, False."""
    c, slot = _chip()
    return _sealed(c.metadata(slot))


def lock_seed():
    """FOR GOOD. The seed can never be written, erased or made readable again, by anything: its change rule is
    "while the lifecycle is below 07", then the lifecycle goes to 07 and only ever goes up (audit 11-30, F4).
    The way Safe Signer locks its key (safe_key._lock; tried on a real Trust M, 10-15). Deriving stays open:
    that is how it signs, so that rule is checked (and set) before the lock, never after. Only a secret this
    app set up is locked."""
    c, slot = _chip()
    m = c.metadata(slot)
    if _sealed(m):
        return
    if m.get(0xC0) == b"\x07":          # fixed already, by something else, in a state that isn't ours: no repair
        raise OSError("the chip's slot is fixed in a state this app can't lock: make a new key on another wedgie")
    if m.get(0xE8) != b"\x21" or m.get(0xD1) != b"\xff":
        raise OSError("no secret of this app's in the chip")
    if 0xD8 in m:
        raise OSError("the chip's slot takes updates from outside: not locked")
    for tag, want, what in ((0xD3, b"\x00", "keep deriving open"), (0xD0, OPEN, "take the rule")):
        if m.get(tag) != want:
            c.set_metadata(slot, {tag: want})
            if c.metadata(slot).get(tag) != want:
                raise OSError("the chip didn't %s: not locked" % what)
    c.set_metadata(slot, {0xC0: b"\x07"})
    if not _sealed(c.metadata(slot)):
        raise OSError("the chip didn't lock")


def parts():
    """The secret: 32 bytes, one derive (a size every Trust M does). A bytearray, so it can be zeroed: whoever
    asks for it calls done() when finished, whatever happens. One seed makes one key of one kind."""
    c, slot = _chip()
    p = bytearray(32)
    p[0:32] = c.derive(slot, 32, LABEL, method="prf256")
    return p


def done(p, st):
    """The secret is not needed any more: zeros over it, over the signer's state, and over all free memory.
    The chip's answers and the driver's copies were plain bytes: they can't be zeroed where they are, so every
    freed block is taken once (new memory comes zeroed) and let go."""
    if p:
        for i in range(len(p)):
            p[i] = 0
    if st:
        try:
            import pqsafe_lsp as S
            S.wipe(st)
        except Exception as e:
            print("pqsafe: wipe:", e)
            for i in range(len(st)):
                st[i] = 0
    gc.collect()
    held = []
    for n in (2048, 256, 32, 16):
        try:
            while True:
                held.append(bytearray(n))
        except MemoryError:
            pass
    held = None
    gc.collect()


def same_key():
    """The chip still gives the saved key's secret: its P (the public key's first half) is worked out again."""
    import pqsafe_lsp as S
    p = None
    try:
        p = parts()
        P = bytearray(18)
        S.param(p, P)
        return bool(key) and binascii.hexlify(P).decode() == key[:36]
    finally:
        done(p, None)


def _tree():
    return "%s/%s/t.bin" % (save.ROOT, save.game)


def _sign_once(S, st, p, kb, msg, node, f, bar, a, b):
    """One whole signature of msg (36 bytes), left in st's first 5,646 bytes. The bar goes from a to b.
    f: the saved leaves (t.bin), open. Opened once, before the signing: an open takes 1.1 KB in one piece,
    and a heap in the middle of a signing did not always have it (tools/pqreal.mjs, 12-09).
    ValueError "fault": it did not check. ValueError "...kept leaves...": the saved tree is not this key's."""
    import loader
    S.begin(st, p, kb[:18], kb[18:], msg)
    while not S.grind(st, 500):
        pass
    for i in range(35):                 # 16 trees, 18 steps of the two lower layers, the top layer; then the leaves
        if i < 16:
            S.fors(st)
        elif i < 34:
            S.low(st)
        else:
            S.top(st)
        if bar:
            bar.to(a + (b - a) * (i + 1) / 36)
        else:
            loader.what("part %d of 36" % (i + 1))
    gc.collect()
    f.seek(0)
    for i in range(16):                 # the saved leaves, in order. The signer checks they are this key's
        if f.readinto(node) != 1152:
            raise ValueError("the kept leaves are not this key's")
        S.feed(st, node)
    gc.collect()
    S.finish(st, st)                    # checked as the contract checks it. Not good: ValueError "fault"
    if bar:
        bar.to(b)


def make_key(mid):
    """The public key, 72 hex (P, the root), and the 1,024 kept leaves saved (t.bin, 18,432 bytes). 3 minutes:
    every one of the 1,024 one-time keys is worked out. The chip must give the same secret twice."""
    global room
    import pqsafe_lsp as S
    p = q = f = None
    hold()                              # room (9 KB, held from the start) is the test signature's state: after
    st = room if room and len(room) >= S.size() + 1152 else None    # two minutes of work no heap had 7.5 KB
    gc.collect()                        # in one piece for it (tools/pqreal.mjs, 12-09)
    bar = ui.progress("Making the key", "about 3 minutes")
    try:
        p = parts()
        q = parts()
        if p != q:
            return None
        P = bytearray(18)
        S.param(p, P)
        fo = bytearray(198)
        part = bytearray(1152)
        m = memoryview(part)
        save.store("t", b"")            # the folder, and an empty t.bin: the leaves are added to it, 64 at a time
        f = open(_tree(), "r+b")
        for j in range(1024):
            a = (j & 63) * 18
            S.kept(P, p, j, m[a:a + 18])
            S.fold(P, fo, j, m[a:a + 18])
            if j & 63 == 63:
                f.write(part)
                f.flush()
                if bar:
                    bar.to((j + 1) / 1200)
                print("@making %d" % (j + 1))
        root = bytearray(18)
        S.root(P, p, fo, root)
        # The new key signs once and the signature is checked, before anyone sees its address: a wrong root or
        # a wrong saved leaf (a fault, a bad write) would lock a Safe's money for good (review, 12-09). The
        # message ends in "test": no contract takes it (they all check a hash followed by four zero bytes).
        fo = m = part = None
        gc.collect()
        if st is None:
            st = bytearray(S.size() + 1152)
        try:
            _sign_once(S, st, p, bytes(P) + root, bytes(32) + b"test", memoryview(st)[S.size():S.size() + 1152], f, bar, 1024 / 1200, 1)
        except ValueError as e:
            print("pqsafe: key test:", e)
            return None
        finally:
            S.wipe(st)
            st = None
        return binascii.hexlify(bytes(P) + root).decode()
    finally:
        m = bar = None
        if f:
            f.close()
        f = None
        done(p, None)
        done(q, None)
        _keep()


def find_curve(make=False):
    """The chip's P-256 key: Safe Signer's own (KEY2, its public half kept in the chip, both locked for good:
    pqsafe_key.py is Safe Signer's code). The chip is asked at every start. make: the chip has none, so one is
    made and locked. A chip whose key is locked by something else has none for us: the post-quantum key alone then.
    Only "Make the key" comes here: its public half is saved, and a start reads the save (find_key), never the
    chip. Loading the chip's driver at every start left the heap in pieces: no room for the signing bar after a
    long transaction (tools/pqchip.mjs, 12-05). A saved key that isn't the chip's signs nothing a Safe takes:
    wedgie.dev checks the signature against it."""
    global curve, owner
    was = curve
    curve = None
    try:
        import pqsafe_key
        state, k = pqsafe_key.start(None)
        if state == "none" and make:
            k = pqsafe_key.make()
            state = "ok"
        if state == "ok":
            curve = {"x": k["x"], "y": k["y"]}
        save.store("curve", curve)
        return state
    finally:
        if curve != was:
            owner = None                # another owner contract: worked out again
        _unload()


def _curve_sign(dg):
    import optiga
    return optiga.Chip().sign(optiga.KEY2, dg)


def webauthn_digest(h):
    """What the chip's P-256 key signs: the WebAuthn message Safe's signer contract rebuilds, the Safe tx hash
    as its challenge (Safe Signer's safe.py, the same bytes)."""
    import hashlib
    auth = hashlib.sha256(RP_ID).digest() + b"\x05\x00\x00\x00\x00"     # user present + verified
    ch = binascii.b2a_base64(h).decode().strip().rstrip("=").replace("+", "-").replace("/", "_")
    cdj = '{"type":"webauthn.get","challenge":"' + ch + '",' + FIELDS + "}"
    return auth, hashlib.sha256(auth + hashlib.sha256(cdj.encode()).digest()).digest()


def find_key():
    """The saved public key. A secret already in the chip with no key saved is never taken up here: only
    "Make the key" does that, after its question says the secret was there already (audit 11-30, F7)."""
    global key, locked, owner, curve, count
    key = save.load("spk", None)        # not "pk" or "lpk": version 12's and 13's keys, which this app can't sign for
    count = save.load("signed", 0) if key else 0
    owner = None
    locked = bool(key) and bool(save.load("locked", False))    # for the screen and the page; pq_lock asks the chip
    curve = save.load("curve", None) if key else None


# ---- the screen: black ---------------------------------------------------------------------------

def head():
    d.fill(INK)
    ui.band(d)
    d.center_text("PQ SAFE SIGNER", 46, GREEN)


def find_owner():
    """Its owner contract's address, worked out once per key (keccak in plain Python, a few seconds) and saved.
    It can't be worked out (no memory): None, and the home screen shows the key instead."""
    global owner
    if not key:
        owner = None
        return
    if owner is not None:
        return
    s = save.load("owner", None)
    cx = curve["x"] if curve else None
    if s and s.get("pk") == key and s.get("x") == cx:
        owner = s["address"]
        return
    owner = ""                          # tried: not again on every draw
    ui.progress("Finding your address", "Safe owner", False)
    try:
        gc.collect()
        import pqsafe_addr
        owner = pqsafe_addr.both(key, curve["x"], curve["y"]) if curve else pqsafe_addr.address(key)
        save.store("owner", {"pk": key, "x": cx, "address": owner})
    except Exception as e:
        sys.print_exception(e)
    finally:
        sys.modules.pop("pqsafe_addr", None)
        gc.collect()


def draw_home():
    """The title, its owner contract's address (the same on every chain) as a big blockie and big text: what
    wedgie.dev/pqsafe shows as this wedgie, to compare."""
    find_owner()
    head()
    if key and owner:
        import pqsafe_blockie
        pqsafe_blockie.draw(d, owner, 88, 60, 8, GREY)
        for i in range(3):
            d.center_text(owner[i * 14:i * 14 + 14], 130 + i * 20, WHITE, 2)
    elif key:
        d.center_text("key", 84, GREY)
        d.center_text(key[:18], 100, WHITE)
        d.center_text(key[18:36], 114, WHITE)
        d.center_text("wedgie.dev/pqsafe", 150, GREY)
    else:
        d.center_text("No key yet", 84, WHITE, 2)      # made here, on a real press of green (version 15: it
        d.center_text("Press green", 124, GREEN, 2)    # was a button on the website; Austin, 12-10)
        d.center_text("to make one", 150, GREY)
    if key and not locked:
        d.center_text("key not locked", 194, RED)
    elif key and owner:
        d.center_text("needs both keys" if curve else "one key: add the chip key", 194, GREY)
    if key and not note:
        d.center_text("signed %d of %d" % (count, GOOD), 208, RED if count >= SOON else GREY)
    if note:
        d.center_text(note[:28], 208, RED if note.startswith("!") else GREEN)
    d.center_text("test: small money only", 222, GREY)
    d.show()


def ask(q, lines, yes, hold=0, look=0):
    """A yes/no question. Only real presses count. q: the big words (a string, or lines of at most 15).
    lines: small text, or (text, color). hold: ms green must stay down for a yes (a white line grows on it).
    look 0: black. 1: black, the big words red. 2: a red screen, "! WARNING !".
    Nothing is ever drawn under the buttons: too much to show is an error, not a question."""
    k = L.Keys(physical=True)
    k.pressed()
    if look == 2:
        d.fill(RED)
        d.center_text("! WARNING !", 14, WHITE, 2)
        y = 42
    else:
        d.fill(INK)
        ui.band(d)
        d.center_text("PQ SAFE SIGNER", 40, GREEN)
        y = 56
    big = ui.wrap(q, 15) if isinstance(q, str) else q
    if y + 24 * len(big) + (6 if big else 0) + 13 * len(lines) > 187 or max([len(s) for s in big] + [0]) > 15:
        raise ValueError("too much to show")
    for s in big:
        d.center_text(s, y, RED if look == 1 else WHITE, 2)
        y += 24
    if big:
        y += 6
    for s in lines:
        c = WHITE if look else GREY
        if isinstance(s, tuple):
            s, c = s
        if len(s) > 28:
            raise ValueError("too much to show")
        d.center_text(s, y, c)
        y += 13
    return _answer(k, yes, hold, look == 2)


def _answer(k, yes, hold=0, red=False):
    """The two bars, then the answer. hold: ms green must stay down for a yes (a white line grows on it)."""
    ui.buttons(d, yes, "no")
    if red:                             # the no bar is red on red: a white line keeps it a button
        d.fill_rect(0, 212, 240, 2, WHITE)
    d.show()
    ui.drawn = time.ticks_ms()
    if not hold:
        return ui.wait(k, ASK_MS)

    def fill(e):
        if e:
            d.fill_rect(0, 184, e * 240 // hold, 4, WHITE)
        else:
            d.fill_rect(0, 184, 240, 4, GREEN)
        d.show_rect(0, 184, 240, 4)
    return ui.wait(k, ASK_MS, hold=hold, fill=fill)


# ---- a Safe transaction: its pieces -----------------------------------------------------------------
# All of this is Safe Signer's (safe.py), with its lessons: bytes not hex, one block for the bundle taken at
# start while the heap is whole, and given back only when memory runs out.

pieces = []             # a big tx's data, sent ahead in pq_data lines (bytes, one per piece)
have = 0
room = None             # the block the joined data lands in
clear = []              # the clear-signing bundle: pieces, or a view of clear_buf
clear_buf = None
clear_have = 0
pre = None              # a batch read call by call, ahead of pq_sign (on_pre): {"c": chain, "s": Safe, "d": its data,
                        # "p": {the call's place: its page, or why not}}


def hold():
    global room
    if room is None:
        gc.collect()
        try:
            room = bytearray(9216)      # more than MAX_DATA + 64, and more than the progress bar's one block
                                        # (8,980 bytes): given back before signing, the bar then has a hole to fit
        except MemoryError:
            pass


def _piece(m):
    """A piece's bytes: {"raw": k} and k bytes after the line, else its "hex". None for a bad one."""
    k = m.get("raw")
    if k is None:
        try:
            return binascii.unhexlify(str(m.get("hex") or ""))
        except Exception:
            return None
    if not isinstance(k, int) or not 0 < k <= RAW:
        return None
    b = bytearray(k)
    W.lines().raw(memoryview(b), _poll)
    return b


def on_data(mid, m):
    global pieces, have, pre
    at = m.get("at")
    b = _piece(m)
    if at == 0:
        pieces, have, pre = [], 0, None
        hold()
    if b is not None and have + len(b) > MAX_DATA:
        pieces, have = [], 0
        W.send({"id": mid, "type": "error", "error": "too big: a wedgie takes up to %d bytes of tx data" % MAX_DATA})
        return
    if b is None or at != have or len(b) > (CHUNK // 2 if m.get("raw") is None else RAW):
        pieces, have = [], 0
        W.send({"id": mid, "type": "error", "error": "bad piece"})
        return
    m = None
    pieces.append(b)
    have += len(b)
    W.send({"id": mid, "type": "pq_data", "have": have})


def _lend():
    """On a MemoryError: a block kept for later back to the heap. room first, clear_buf the next time."""
    global clear_buf, room
    if room is not None and not have:
        room = None
    elif clear_buf and not clear_have and not isinstance(clear, memoryview):
        clear_buf = None
    gc.collect()


def _keep():
    """room and clear_buf again once nothing big is in flight."""
    global clear_buf
    if have or clear_have:
        return
    hold()
    if clear_buf is None:
        gc.collect()
        try:
            clear_buf = bytearray(CLEAR_BUF)
        except MemoryError:
            pass


def _join(parts):
    gc.collect()
    try:
        return b"".join(parts)
    except MemoryError:
        _lend()
        return b"".join(parts)


def review_round():
    v = save.load("review", None)
    return v["round"] if v else 0


def clear_tag():
    try:
        import pqsafe_roots
        return pqsafe_roots.TAG
    except ImportError:
        return None


def on_clear(mid, m):
    global clear, clear_have
    at = m.get("at")
    if at == 0:
        clear, clear_have = [], 0
        n = m.get("n")
        if isinstance(n, int) and 0 < n <= CLEAR_MAX:
            if clear_buf and n <= len(clear_buf):
                clear = memoryview(clear_buf)[:n]
            else:
                gc.collect()
                try:
                    clear = memoryview(bytearray(n))
                except MemoryError:
                    pass
    k, mv = m.get("raw"), isinstance(clear, memoryview)
    if mv and at == clear_have and isinstance(k, int) and 0 < k <= RAW and clear_have + k <= len(clear):
        W.lines().raw(clear[clear_have:clear_have + k], _poll)
        clear_have += k
        W.send({"id": mid, "type": "pq_clear", "have": clear_have})
        return
    b = _piece(m)
    if b is None or at != clear_have or len(b) > (CHUNK // 2 if k is None else RAW) or clear_have + len(b) > (len(clear) if mv else CLEAR_MAX):
        clear, clear_have = [], 0
        W.send({"id": mid, "type": "error", "error": "bad clear piece (a bundle is up to %d bytes)" % CLEAR_MAX})
        return
    m = None
    if isinstance(clear, memoryview):
        clear[clear_have:clear_have + len(b)] = b
    else:
        clear.append(b)
    clear_have += len(b)
    W.send({"id": mid, "type": "pq_clear", "have": clear_have})


busy_at = 0             # when "Reading the transaction" went up (0: it isn't up)


def _reading():
    """The busy screen for a read, drawn once: every call of a batch and every retry drew it again, and with
    the home screen back between them a real wedgie flashed through a Uniswap sell (Austin, 12-10)."""
    global busy_at
    if not busy_at:
        ui.progress("Reading the transaction", "", False)
    busy_at = time.ticks_ms() or 1


def _reader():
    """All of the reader loaded now, on a clean heap, before a call is read. Loaded when first needed, in the
    middle of a read, a part found no room: the heap was in pieces by then (tools/pqchip.mjs --sell, 12-10: a
    swap's read failed on 1,148 bytes with 25 KB free). pqsafe_keccak is source: it compiles here."""
    gc.collect()
    import pqsafe_keccak, pqsafe_7730, pqsafe_book, pqsafe_8362
    gc.collect()


def on_pre(mid, m):
    """One call of a MultiSend batch, read now from the bundle just sent; the bundle's block is then free for the
    next call's. All of a batch's descriptors at once can be more than a wedgie holds: a Uniswap sell (approve,
    Permit2, swap) is 7.3 KB against 6.6, and the swap came up "Unknown" (Austin, 12-10). The data comes first
    (pq_data), then for each call its bundle (pq_clear) and this. The page says the chain and the Safe: on_sign
    takes these pages only for that chain, that Safe and this very data."""
    global pre, pieces, have, clear, clear_have, room
    i = m.get("call")
    parts, n, clear, clear_have = clear, clear_have, [], 0
    try:
        c, a = _num(m.get("chainId"), "chainId"), _adr(m.get("safe"), "safe")
        if type(i) is not int or not 0 <= i < 64:
            raise ValueError("bad call")
        if pre is None:
            if not have:
                raise ValueError("the data first")
            d, pieces, have = pieces, [], 0
            room = None
            pre = {"c": c, "s": a, "d": _join(d), "p": {}}
            d = None
        elif pre["c"] != c or pre["s"] != a:
            raise ValueError("another Safe")
    except (ValueError, MemoryError) as e:
        pre = None
        W.send({"id": mid, "type": "error", "error": "bad pre: %s" % (e or "no memory")})
        return
    r = cb = None
    try:
        cb = (parts if n == len(parts) else None) if isinstance(parts, memoryview) else _join(parts) if parts else None
    except MemoryError:
        pass
    parts = None
    for left in (2, 1, 0):              # out of memory: what's kept goes back to the heap, as on_sign does. Then this
        try:                            # call is read without its descriptor, never an error
            d = pre["d"]
            b = memoryview(d)[68:68 + int.from_bytes(d[36:68], "big")]      # the batch, as pqsafe_7730.reads walks it
            j = k = 0
            while j + 85 <= len(b):
                ln = int.from_bytes(bytes(b[j + 53:j + 85]), "big")
                if k == i:
                    if cb and not b[j] and ln >= 4:
                        _reading()
                        _reader()
                        import pqsafe_7730
                        r = pqsafe_7730.read({"chainId": c, "safe": a, "operation": 0, "data": b[j + 85:j + 85 + ln],
                                              "to": hx(b[j + 1:j + 21]), "value": int.from_bytes(bytes(b[j + 21:j + 53]), "big")}, cb)
                    break
                j += 85 + ln
                k += 1
            break
        except MemoryError as e:
            print("pqsafe: pre: no memory, tries left:", left, e)
            r = b = e = pqsafe_7730 = None      # the name too: a reader still held here isn't unloaded
            _unclear()
            _unload()
            _lend()
        except Exception as e:          # a bundle that breaks the reader: read without it
            print("pqsafe: pre:", e)
            r = None
            break
    b = cb = pqsafe_7730 = None
    _unclear()
    pre["p"][i] = r
    W.send({"id": mid, "type": "pq_pre", "call": i, "read": isinstance(r, tuple)})


# ---- its fields ---------------------------------------------------------------------------------------

def _num(v, what):
    """A whole number: an int, or a string of digits. No floats, no true/false."""
    if type(v) is str and v.isdigit() and len(v) <= 78:
        v = int(v)
    if type(v) is not int or v < 0 or v >= 1 << 256:
        raise ValueError("bad " + what)
    return v


def _adr(v, what):
    if not isinstance(v, str) or len(v) != 42 or v[:2] != "0x":
        raise ValueError("bad " + what)
    return hx(binascii.unhexlify(v[2:]))


def parse(t):
    """The fields, checked, the way the reader takes them. data "@": the pieces sent ahead. A bundle sent ahead
    comes along as tx["clear"]. Both are used up, whatever happens."""
    global pieces, have, room, clear, clear_have, pre
    if t.get("data") == "@":
        room = None
    parts, n, clear, clear_have = clear, clear_have, [], 0
    try:
        cb = (parts if n == len(parts) else None) if isinstance(parts, memoryview) else _join(parts) if parts else None
    except MemoryError:                 # no block for it: the pages without it, never an error
        cb = None
    parts, pieces, have = pieces, [], 0
    was, pre = pre, None
    data = t.get("data") or "0x"
    if data == "@":
        if not was and not parts:
            raise ValueError("no data")     # "@" with nothing sent ahead: never an empty transaction in its place
        data = was["d"] if was and not parts else _join(parts)      # read call by call already (on_pre): that data
        parts = None
        gc.collect()
    else:
        parts = None
        if not isinstance(data, str) or data[:2] != "0x" or len(data) > 2 + 2 * LINE_DATA:
            raise ValueError("bad data")
        data = binascii.unhexlify(data[2:])
    z = "0x" + "0" * 40
    tx = {"chainId": _num(t["chainId"], "chainId"), "safe": _adr(t["safe"], "safe"), "to": _adr(t["to"], "to"),
          "value": _num(t.get("value", 0), "value"), "data": data, "operation": _num(t.get("operation", 0), "operation"),
          "safeTxGas": _num(t.get("safeTxGas", 0), "safeTxGas"), "baseGas": _num(t.get("baseGas", 0), "baseGas"),
          "gasPrice": _num(t.get("gasPrice", 0), "gasPrice"), "gasToken": _adr(t.get("gasToken") or z, "gasToken"),
          "refundReceiver": _adr(t.get("refundReceiver") or z, "refundReceiver"), "nonce": _num(t["nonce"], "nonce")}
    if tx["operation"] > 1:
        raise ValueError("bad operation")
    tx["clear"] = cb
    tx["sim"] = None
    if was and data is was["d"] and tx["operation"] == 1 and was["c"] == tx["chainId"] and was["s"] == tx["safe"]:
        tx["pre"] = was["p"]            # its calls' pages, read ahead: only for this chain, this Safe, this data
    return tx


def safe_tx_hash(tx):
    """EIP-712, as Safe 1.3+ computes getTransactionHash."""
    from pqsafe_keccak import keccak256 as k
    dom = k(DOMAIN + word(tx["chainId"]) + aword(tx["safe"]))
    st = k(b"".join((SAFE_TX, aword(tx["to"]), word(tx["value"]), k(tx["data"]), word(tx["operation"]),
                     word(tx["safeTxGas"]), word(tx["baseGas"]), word(tx["gasPrice"]), aword(tx["gasToken"]),
                     aword(tx["refundReceiver"]), word(tx["nonce"]))))
    return k(b"\x19\x01" + dom + st)


def eth(wei):
    s = "%019d" % wei
    w, f = s[:-18], s[-18:].rstrip("0")
    return w + ("." + f if f else "")          # all of it: nothing rounded away


def _rows(s):
    return [s[i:i + 28] for i in range(0, len(s), 28)]


# ---- its pages: Safe Signer's, on black ---------------------------------------------------------------

def _h(line, big=False):
    k = line[2] if len(line) > 2 else None
    return (30 if len(line[0]) <= 10 else 22) if k == BIG else (52 if big else 38) if k == ADDR else 6 if k == "gap" else 12


def _on_black(c):
    return WHITE if c == INK else GREY if c == MUTED else GREEN if c == GREEN_D else c


def _iconed(s, c, i, y):
    sc = 3 if len(s) <= 10 else 2 if len(s) <= ui.COLS_BIG else 1
    for n in (24, 16) if sc == 3 else (16,):
        w = 8 * len(s) * sc + n + 4
        if w <= d.width - 4:
            import pqsafe_icons
            x, ty = (d.width - w) // 2, y + 5 - sc
            pqsafe_icons.draw(d, i, x, ty + (8 * sc - n) // 2, n)
            if sc == 1:
                d.text(s, x + n + 4, ty, c)
            else:
                d.big_text(s, x + n + 4, ty, c, sc)
            return True
    return False


def _draw(lines, y, bottom=182, big=False):
    import pqsafe_blockie
    for l in lines:
        if y + _h(l, big) > bottom:
            break
        s, c, k = l[0], _on_black(l[1]), (l[2] if len(l) > 2 else None)
        if k == BIG and len(l) > 3 and l[3] is not None and _iconed(s, c, l[3], y):
            pass
        elif k == BIG and len(s) <= 10:
            d.center_text(s, y + 3, c, 3)
        elif k == BIG and len(s) <= ui.COLS_BIG:
            d.center_text(s, y + 2, c, 2)
        elif k == ADDR and big:
            pqsafe_blockie.draw(d, s, 30, y + 2, 6, GREY)
            for i in range(3):
                d.text(s[i * 14:i * 14 + 14], 94, y + 4 + i * 15, c)
        elif k == ADDR:
            pqsafe_blockie.draw(d, s, 12, y + 2, 4, GREY)
            d.text(s[:22], 54, y + 6, c)
            d.text(s[22:], 54, y + 20, c)
        elif s:
            d.center_text(s, y + (4 if k == BIG else 0), c)
        y += _h(l, big)
    return y


def _checksum(a):
    from pqsafe_keccak import keccak256
    h = a[2:].lower()
    kh = binascii.hexlify(keccak256(h.encode())).decode()
    return "0x" + "".join(c.upper() if int(kh[i], 16) >= 8 else c for i, c in enumerate(h))


def _card(safe):
    """Which Safe: its blockie and its whole address, the first 6 and last 4 in white. A green line under it."""
    import pqsafe_blockie
    pqsafe_blockie.draw(d, safe, 9, 5, 5, GREY)
    a = _checksum(safe)
    for i in range(3):
        s = a[i * 14:i * 14 + 14]
        for j, ch in enumerate(s):
            n = i * 14 + j
            d.text(ch, 60 + 8 * j, 7 + i * 13, WHITE if n < 6 or n >= 38 else GREY)
    d.fill_rect(0, 48, 240, 2, GREEN)


def _fit(lines):
    """The lines in parts that each fit a page."""
    parts, part, h = [], [], 0
    for l in lines:
        if part and h + _h(l) > ROOM:
            parts.append(part)
            part, h = [], 0
        part.append(l)
        h += _h(l)
    return parts + [part] if part or not parts else parts


def _page(head, lines, yes, k, foot, safe, hold=0):
    """One page of the question. True on a real green (held, if hold), False on red or no answer."""
    if sum(_h(l) for l in lines) > ROOM or any(len(l[0]) > (42 if len(l) > 2 and l[2] == ADDR else 28) for l in lines):
        raise ValueError("too much to show")
    k.pressed()                         # a press from the page before is not this page's
    d.fill(INK)
    _card(safe)
    ui.title(d, head, 54, 1, RED if any(l[1] == RED and len(l) > 2 for l in lines) else WHITE)
    _draw(lines, 76, 170, sum(_h(l, True) for l in lines) <= ROOM)
    d.center_text(foot[:ui.COLS_SMALL], 172, WHITE)   # the chain and the nonce: the same Safe is on each chain
    return _answer(k, yes, hold)


def _send(tx):
    """A plain send, the whole amount: nothing rounded away."""
    a = "%s %s" % (eth(tx["value"]), coin(tx))
    big = [(a, INK, BIG)] if len(a) <= ui.COLS_BIG else [(r, INK) for r in _rows(a)]
    return "Send", big + ([("to this Safe", GREEN_D)] if tx["to"] == tx["safe"] else [("to", MUTED), (tx["to"], INK, ADDR)])


def _plain(tx):
    """What this app can say with no reader loaded (no memory for it, or a batch it can't take apart)."""
    t, lines = _bare(tx)
    return t, lines + ([("no memory to read it", MUTED)] if tx.get("plain") else [])


def _bare(tx):
    if tx["operation"]:
        return "Danger", [("can take all", RED, BIG), ("runs this code as the Safe", RED), (tx["to"], RED, ADDR)]
    if tx["to"] == tx["safe"]:          # owners, modules, the guard: it changes who controls the Safe
        return "Danger", [("can take all", RED, BIG), ("changes this Safe:", RED), ("can't read how", RED)]
    out = [(r, RED) for r in _rows("+ %s %s" % (eth(tx["value"]), coin(tx)))] if tx["value"] else []
    return "Unknown", out + [("can't read this", RED, BIG), ("on", MUTED), (tx["to"], RED, ADDR)]


def _unclear():
    for m in ("pqsafe_8362", "pqsafe_7730", "pqsafe_wire", "pqsafe_book"):     # loaded only while reading one
        sys.modules.pop(m, None)
    gc.collect()


def read(tx):
    """[(title, lines)]: what the transaction does, a page per action in a batch. Safe Signer's confirm, but it
    never refuses: a delegatecall is its red "Danger" page, a batch it can't take apart too."""
    if tx.get("plain"):
        return [_plain(tx) if tx["data"] or tx["operation"] else _send(tx)]
    if not tx["data"] and not tx["operation"]:
        return [_send(tx)]
    pages = None
    if tx.get("clear"):                 # descriptors came along: read before pqsafe_read takes the heap
        try:
            _reader()
            import pqsafe_7730
            if tx["operation"]:
                tx["pre"] = pqsafe_7730.reads(tx)
            else:
                c = pqsafe_7730.read(tx, tx["clear"])
                if isinstance(c, tuple):
                    pages = [c]
                else:
                    tx["why"] = c
            tx["clear"] = None
        except MemoryError:             # the bundle stays for the next try (on_sign)
            raise
        except Exception as e:          # a bundle that breaks the reader: its own red page, never an error
            print("pqsafe: bundle:", e)
            pages = tx["clear"] = None
            tx.pop("pre", None)
        finally:
            _unclear()
    if pages is None:
        try:
            import pqsafe_read
        except MemoryError:
            sys.modules.pop("pqsafe_read", None)
            _lend()
            import pqsafe_read
        acts = None
        try:
            if tx["operation"] and tx.get("pre"):
                # its calls are read already: the batch is walked in place, not copied. A copy is one block the
                # size of the batch, and with the reader loaded no heap had 4 KB in one piece (tools/pqchip.mjs
                # --sell, 12-10: a 3.5 KB swap). A long call whose page is made stays in place too
                v = dict(tx)
                v["data"] = memoryview(tx["data"])
                acts = pqsafe_read.batch(v)
                v = None
                for a in acts or ():
                    if not (isinstance(a["pre"], tuple) and len(a["data"]) > 256):
                        a["data"] = bytes(a["data"])
            else:
                acts = pqsafe_read.batch(tx)
            pages = [pqsafe_read.describe(tx)] if acts is None else pqsafe_read.fold(acts)
        except ValueError:              # a bad batch
            pages = None
        finally:
            del acts
            sys.modules.pop("pqsafe_read", None)
            _unclear()
    return pages or [_plain(tx)]


def risks(tx):
    """What no page of the reader says: (level, groups of lines). A gas refund can take everything (2).
    A chain this app has no name for (1)."""
    lv, g, z = 0, [], "0x" + "0" * 40
    if tx["gasPrice"]:                  # the Safe pays (gas used + baseGas) x price to refundReceiver
        lv = 2
        t = ["Pays a gas refund: up to"]
        if tx["gasToken"] != z:
            t += ["all of its token"] + _rows(tx["gasToken"]) + ["to"]
        else:
            t.append("all its %s, to" % coin(tx))
        g.append(t + (_rows(tx["refundReceiver"]) if tx["refundReceiver"] != z else ["whoever runs it."]))
    if count >= GOOD:                   # the key's one-time keys are used more than they should be
        lv = 2
        g.append(["This key has signed", "%d times: more than the" % count, "%d it is good for." % GOOD, "Move to a new key."])
    elif count >= SOON:
        lv = lv or 1
        g.append(["This key has signed", "%d times. It is good" % count, "for %d. Move to a new" % GOOD, "key soon."])
    if tx["chainId"] not in CHAINS:
        lv = lv or 1
        g.append(["A chain this app doesn't", "know:"] + _rows(str(tx["chainId"])))
    me, seen = (owner or "").lower(), []
    for a in new_owners(tx["data"]) if tx["data"] else ():      # a new owner that isn't this wedgie's (audit 12-10, A1)
        if a != me and a not in seen:
            seen.append(a)
            lv = 2
            g.append(["New owner is not", "this wedgie:"] + _rows(a) + ["It can take all."])
    return lv, g


def new_owners(data, deep=0):
    """The addresses a Safe owner call puts in: addOwnerWithThreshold's, swapOwner's new one. Inside a MultiSend
    batch too, whatever each call's target (MultiSend 1.5.0 reads a target of 0 as the Safe)."""
    m = memoryview(data)
    s = bytes(m[:4])
    if s == b"\x0d\x58\x2f\x13" and len(m) >= 36:
        return [hx(m[16:36])]
    if s == b"\xe3\x18\xb5\x2b" and len(m) >= 100:
        return [hx(m[80:100])]
    out = []
    if s == b"\x8d\x80\xff\x0a" and deep < 3 and len(m) >= 68:
        i = 4 + int.from_bytes(bytes(m[4:36]), "big")
        if i + 32 > len(m):
            return out
        end = min(i + 32 + int.from_bytes(bytes(m[i:i + 32]), "big"), len(m))
        i += 32
        while i + 85 <= end:
            n = int.from_bytes(bytes(m[i + 53:i + 85]), "big")
            out.extend(new_owners(m[i + 85:min(i + 85 + n, end)], deep + 1))
            i += 85 + n
    return out


def pages(groups, n):
    """Groups of lines onto pages of at most n lines, a blank line between groups. No group is split."""
    out = [[]]
    for g in groups:
        if out[-1] and len(out[-1]) + 1 + len(g) > n:
            out.append([])
        if out[-1]:
            out[-1].append("")
        out[-1] += g
    return out


def level(lines):
    """What a page's red asks of green: 0 a press, 1 a 3 s hold, 2 a 6 s hold. Only two red lines are small:
    "not audited" and ETH sent with a call ("+ 1 ETH"). Any other red is 6 s (audit 12-10, A5: a delegatecall
    inside a read call, "N bytes it didn't read" and an unknown token were small lines, 3 s)."""
    lv = 0
    for l in lines:
        if l[1] == RED:
            lv = max(lv, 1 if len(l) == 2 and (l[0] == "not audited" or l[0][:2] == "+ ") else 2)
    return lv


def confirm(tx):
    """Every page, in order: green goes on, red says no. The last one signs: a press if nothing is red, green
    held 3 seconds for a small red line or an unknown chain, 6 for anything else red or a gas refund."""
    global signer
    signer = owner or None              # the reader calls this address "THIS wedgie"
    k = L.Keys(physical=True)
    pp = [(h, part) for h, lines in read(tx) for part in _fit(lines)]
    gc.collect()
    rlv, g = risks(tx)
    warn = pages(g, 9 if rlv == 2 else 5) if g else []      # two lines less: the chain and the nonce go under
    lvs = [level(lines) for h, lines in pp] + [rlv] * len(warn)
    n = len(lvs)
    lvs = [0] * (n - 1) + [max(lvs)]    # one hold, on the last page. Version 17 and 18 held every red page (audit
                                        # A7): a Uniswap sell was five pages and four holds (Austin, 12-10: no)
    cn = CHAINS.get(tx["chainId"], "unknown chain")     # its number is on the warning page, whole

    def foot(i):
        p = "%d/%d " % (i + 1, n) if n > 1 else ""
        for f in ("%s%s, nonce %d", "%s%s #%d"):
            f = f % (p, cn, tx["nonce"])
            if len(f) <= ui.COLS_SMALL:
                return f
        raise ValueError("too much to show")    # never a chain or a nonce cut short

    def ms(i):
        return (0, 3000, 6000)[lvs[i]]

    def yes(i):
        return "hold %d seconds" % (ms(i) // 1000) if ms(i) else "next" if i < n - 1 else "sign"
    for i, (h, lines) in enumerate(pp):
        if not _page(h, lines, yes(i), k, foot(i), tx["safe"], ms(i)):
            return False
    for j, p in enumerate(warn):
        i = len(pp) + j
        if not ask([] if rlv == 2 else ["Careful"], p + ["", (foot(i), WHITE)], yes(i), ms(i), rlv):
            return False
    return True


def on_sign(mid, t):
    global note, room, clear_buf, busy_at
    if not key:
        W.send({"id": mid, "type": "error", "error": "no key yet"})
        return
    two = t.get("both") is True         # the Safe's owner needs both keys: the page says so, it read the chain
    if two and not (curve and owner):
        W.send({"id": mid, "type": "error", "error": "this wedgie has no second key yet: add the chip key first"})
        return
    try:
        tx = parse(t)
    except Exception as e:
        W.send({"id": mid, "type": "error", "error": "bad tx: %s" % e})
        return
    chain = tx["chainId"]
    try:
        for left in (3, 2, 1, 0):       # out of memory: what's kept back to the heap, twice; then the page this
            try:                        # app makes with no reader. Never an error for want of memory
                _reading()
                h = safe_tx_hash(tx)
                gc.collect()
                ok = confirm(tx)
                break
            except MemoryError as e:
                print("pqsafe: no memory, tries left:", left, e)
                if not left:
                    raise
                if left < 3:            # the first time the bundle stays: only a kept block goes back
                    tx["clear"] = None
                _unclear()
                _unload()
                _lend()
                if left == 1:
                    tx["plain"] = True
    except ValueError as e:             # it didn't fit on the screen: never sign what wasn't shown
        W.send({"id": mid, "type": "error", "error": str(e)})
        return
    finally:
        tx["data"] = tx["clear"] = None
        busy_at = 0
    hx_ = hx(h)
    if not ok:
        note = "! not signed"
        _keep()
        W.send({"id": mid, "type": "refused", "safeTxHash": hx_})
        return
    tx = None
    gc.collect()
    cv = None
    if two:                             # the chip's own key first: it signs the Safe tx hash, as Safe Signer does.
        # Its driver (14 KB) loads here and goes again. room is still held: it is the bar's block, and what the
        # chip step leaves behind (its answer) must not land in it. Kept loaded from the start (version 11) the
        # reader had 14 KB less.
        ui.progress("Signing", "starting", False)
        try:
            auth, dg = webauthn_digest(h)
            cr, cs = _curve_sign(dg)
            cv = {"r": "0x%064x" % cr, "s": "0x%064x" % cs, "authenticatorData": hx(auth), "clientDataFields": FIELDS}
            from pqsafe_keccak import keccak256
            # the post-quantum key signs the hash tied to the chain and the owner contract (BothSigner.slhHash)
            h = keccak256(BOTH_DOMAIN + word(chain) + aword(owner) + h)
        except BaseException:
            _unload()
            _keep()
            raise
        auth = dg = keccak256 = cr = cs = None
        _unload()
    # The signer's state (6.3 KB, the whole signature in it) lives in room, the 9 KB block kept from the start: a
    # real heap has no other block that big after a transaction is read. clear_buf goes back: its 6.6 KB is where
    # the bar's 3 KB lands (firmware 0.3.92). Before 0.3.92 the bar took 9 KB in one block and no heap had it
    # (tools/pqreal.mjs, 12-07 and 12-08: 35 KB free, the biggest piece 6.7 KB): there the bar stays empty and
    # the line under it says the part.
    import pqsafe_lsp as S
    import loader
    import hashlib
    clear_buf = None
    gc.collect()
    p = sig = part = None
    hold()                              # room again, if it was lent or used for a long transaction
    st = room if room and len(room) >= S.size() else bytearray(S.size())
    # Saved leaves are read into the end of the same block, never a new one: save.load made 1.3 KB for each,
    # and half the signings found no piece that big once the bar was up (tools/pqreal.mjs, 12-08).
    node = memoryview(st)[S.size():S.size() + 1152] if len(st) >= S.size() + 1152 else bytearray(1152)
    bar = ui.progress("Signing")
    f = None
    try:
        try:
            f = open(_tree(), "rb")     # once, now: see _sign_once
        except OSError:
            raise ValueError("the kept leaves are not this key's")
        _count()                        # first, and saved: a signing that breaks half way is still counted
        p = parts()
        part = bytearray(18)
        kb = binascii.unhexlify(key)
        S.param(p, part)
        if part != kb[:18]:
            note = "! the chip's key changed"
            W.send({"id": mid, "type": "error", "error": "the chip's key is not the saved one: its seed was rewritten"})
            return
        # Signed twice, and both must be the same bytes. One signature that checks is not enough: a fault
        # in a tree off the signed path changes a root and its proof together, the signature still checks,
        # and a one-time key has signed a wrong value. Seen signing two values, it can be forged (review,
        # 12-09: 353 of 400 one-bit faults got through one check). The same message always gives the same
        # bytes, so a fault shows as a difference. Costs the time twice.
        _sign_once(S, st, p, kb, h + PAD, node, f, bar, 0, 0.5)
        first = hashlib.sha256(memoryview(st)[:SIG]).digest()
        _sign_once(S, st, p, kb, h + PAD, node, f, bar, 0.5, 1)
        if hashlib.sha256(memoryview(st)[:SIG]).digest() != first:
            raise ValueError("fault")
        f.close()                       # the file's 1.1 KB and the bar's 3 KB back first: a line of the
        f = bar = first = None          # signature takes 0.5 KB three times, and a heap had no such piece
        gc.collect()                    # (tools/pqreal.mjs, 12-09: "allocating 1048 bytes")
        sig = memoryview(st)            # in place: the signature is now the state's first 5,646 bytes
        for i in range(0, SIG, 256):
            print('@sig "%s"' % binascii.hexlify(sig[i:min(i + 256, SIG)]).decode())
    except ValueError as e:
        print("pqsafe: sign:", e)
        if str(e) == "fault":           # a glitch, a bad bit: the signature didn't check. No byte of it was sent
            note = "! fault: not signed"
            W.send({"id": mid, "type": "error", "error": "the wedgie found a fault while signing and stopped: nothing was signed. Try again."})
            return
        if "kept leaves" in str(e):
            note = "! key data damaged"
            W.send({"id": mid, "type": "error", "error": "the key's saved tree (/saves/pqsafe/t.bin) is missing or damaged: nothing was signed"})
            return
        raise
    finally:                            # signed, refused by the chip, or broke: the secret is wiped
        S = None
        if f:
            f.close()
        f = sig = part = bar = node = None
        _unload()                       # the driver first: what it held is then free memory, and done() takes it all
        done(p, st)
        p = st = None
        _keep()
    note = "signed"
    m = {"id": mid, "type": "pq_sig", "safeTxHash": hx_, "pk": key, "bytes": SIG, "count": count}
    if cv:
        m["curve"] = cv
        m["slhHash"] = hx(h)
    W.send(m)


def _count():
    global count
    count += 1
    save.store("signed", count)


def on_make(mid):
    global key, note, count
    if not key:
        have = seeded()
        # ours: this app put the secret there (version 12's key, or a "Make the key" that was cut short)
        ours = have and (save.load("mine", False) or (save.load("pk", None) and save.load("locked", False)))
        if not ask("Make a new key?", ["It takes 3 minutes.", "Keep the wedgie plugged in."] + (["", "From this wedgie's own", "secret, locked in the chip."] if ours else ["", "It writes a new secret", "into the secure chip and", "locks it there for good."] if not have else ["", "From a secret that is", "already in the secure chip.", "Not put there by you? It", "may be known. Press no."]), "make it"):
            W.send({"id": mid, "type": "refused"})
            return
        ui.progress("Making the key", "", False)
        if not have:
            make_seed()
            save.store("mine", True)
        lock_seed()                     # before the long part: nothing can ever replace or erase it
        k = make_key(mid)
        if not k:
            note = "! no key: the chip"
            W.send({"id": mid, "type": "error", "error": "the chip gave two different keys, or the new key's test signature did not check: no key was made. Try again."})
            return
        count = 0
        save.store("signed", 0)
        save.store("spk", k)            # last: a saved key always has its leaves
        key = k
        _locked(True)
        note = "key made, locked"
        if not same_key():
            note = "! locked, key changed"
            W.send({"id": mid, "type": "error", "error": "locked, but the chip now gives another key: don't use this key"})
            return
    err = None
    if not curve:                       # the second key: the chip's own P-256 key, Safe Signer's if it has one
        try:
            state = find_curve()
            if state == "none":
                if ask("Add the chip key?", ["Made in the secure chip,", "locked for good.", "", "It replaces a Safe Signer", "key from before version 13."], "make it"):
                    ui.progress("Making the key", "in the chip", False)
                    find_curve(True)
                    note = "both keys made"
                else:
                    err = "refused"
            elif state != "ok":
                err = "the chip's P-256 key is locked by something else: this wedgie signs with one key"
        except Exception as e:
            sys.print_exception(e)
            err = "the chip key: %s" % e
    m = {"id": mid, "type": "pq_key", "pk": key, "scheme": SCHEME, "count": count, "locked": locked, "curve": curve}
    if err:
        m["curve_error"] = err
    W.send(m)


def _locked(v):
    global locked
    locked = v
    save.store("locked", v)


def on_lock(mid):
    """A key from before version 6: its secret can still be rewritten (the key and its Safe's money gone).
    The chip is asked, not the save. Locking is for good: a 3 second hold."""
    global note
    if not key:
        W.send({"id": mid, "type": "error", "error": "no key yet"})
        return
    ui.progress("Asking the chip", "", False)
    if not same_key():                  # before anything else: never "locked" for a key the chip doesn't hold
        W.send({"id": mid, "type": "error", "error": "the chip's key is not the saved one: not locked"})
        return
    if not is_locked():
        if not ask("Lock the key?", ["For good. Nothing can ever", "change or erase it after:", "no app, no computer,", "not you."], "hold 3 seconds", 3000):
            W.send({"id": mid, "type": "refused"})
            return
        ui.progress("Locking the key", "", False)
        lock_seed()
        if not same_key():
            note = "! locked, key changed"
            W.send({"id": mid, "type": "error", "error": "locked, but the chip now gives another key"})
            return
        note = "key locked"
    _locked(True)
    W.send({"id": mid, "type": "pq_lock", "locked": True})


# ---- USB -------------------------------------------------------------------------------------------

def handle(m):
    global dirty, busy_at
    mid, t = m.get("id"), m.get("type")
    try:
        if t == "pq_key":
            W.send({"id": mid, "type": "pq_key", "pk": key, "scheme": SCHEME, "count": count, "app": FW, "locked": locked, "curve": curve})
        elif t == "pq_lock":
            try:
                on_lock(mid)
            finally:
                _unload()
            dirty = True
        elif t == "pq_make":
            try:
                on_make(mid)
            finally:
                _unload()
            dirty = True
        elif t == "pq_sign":
            on_sign(mid, m.get("tx") or {})
            dirty = True
        elif t == "pq_data":
            on_data(mid, m)
        elif t == "pq_clear":
            on_clear(mid, m)
        elif t == "pq_pre":                 # the busy screen stays up till its pq_sign (no home screen between calls)
            on_pre(mid, m)
        elif t == "pq_review":              # a signed clear-review round: robot-checked descriptors
            import pqsafe_7730
            try:
                W.send({"id": mid, "type": "pq_review", "round": pqsafe_7730.take_review(m)})
            finally:
                _unclear()
        elif t == "hello":
            W.send(W.hello(mid, running="pqsafe", app=FW, pq=key, pq_scheme=SCHEME, pq_count=count, pq_owner=owner or None, pq_curve=curve, pq_chunk=CHUNK, pq_raw=RAW,
                           pq_clear=clear_tag(), pq_pre=1,
                           pq_review=review_round()))
        else:                               # hello's cousins, shots, jobs, open: the slot's
            import slot
            _lend()                         # the slot's answer can be one long line (a firmware update's check of its
            try:                            # files: 2.4 KB), and with the signer loaded no piece of heap was that long
                slot.handle(m)              # (tools/chipprobe.mjs, 12-08). A kept block goes back for it
            finally:
                _keep()
            dirty = True
    finally:
        if dirty:                       # the home screen comes back: the busy screen is no longer up
            busy_at = 0


def pump():
    """One request per call, read through the one line reader (wedgie.lines)."""
    global dirty, busy_at, pre
    if busy_at and time.ticks_diff(time.ticks_ms(), busy_at) > 30000:      # a batch read ahead and no pq_sign came:
        busy_at, pre, dirty = 0, None, True                                # never left on the busy screen
    R = W.lines()
    try:
        line = R.pump(_poll)
    except MemoryError:                 # no piece of the heap for the line's copy: it is lost. Say so, never die
        print("pqsafe: a line, no room: a kept block back")
        _lend()
        W.send({"type": "error", "error": "no memory to read that: send it again"})
        return
    if R.intr:                          # a Ctrl-C while sealed: the red question (hatch.py)
        R.intr = False
        if W.SEALED and not W.is_open():
            try:
                import hatch
                ok = hatch.ctrl_c()
            except Exception as e:
                sys.print_exception(e)
                ok = False
            if ok:
                raise KeyboardInterrupt
            dirty = True
    if line is False:
        W.send({"type": "error", "error": "line too long"})
    elif line and line.strip():
        m = None
        for left in (1, 0):             # no memory to take a long line apart (a bundle's piece): once more, with
            try:                        # a kept block given back (tools/pqreal.mjs, 12-07: a USDC send read red)
                m = json.loads(line)
                break
            except MemoryError:
                print("pqsafe: a long line, no room: a kept block back, once more")
                _lend()
            except Exception:
                break
        if m is None:
            line = None
            gc.collect()
            W.send({"type": "error", "error": "bad json"})
            return
        line = None
        if not isinstance(m, dict):
            return
        try:
            handle(m)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as e:
            dirty = True
            W.failed(m.get("id"), e)
        gc.collect()
        m = None
        _keep()                         # again, with the request and all it made gone: right after a signing its
                                        # own leftovers (the key's bytes, the answer) could sit in the hole, the
                                        # 6.6 KB block did not come back and the next bundle was refused
                                        # (tools/pqreal.mjs, 12-09: "bad clear piece")


def _names():
    """Every module a signing loads, loaded once now and dropped: their names are then in MicroPython's table of
    names. That table grows by doubling, and its next size (1280 names) is one block of 8.7 KB, kept for good.
    It used to grow at the first signing, wherever the last new name came up: in the chip's driver ("MemoryError:
    allocating 1280 bytes" is 1280 names, not bytes: version 10 on a real wedgie, Austin, 12-06) or in the reader
    (version 11: no block that big, so "add an owner" came up as the red "can't read this"). Now it grows here,
    while the heap is whole, and a signing adds no name. tools/pqreal.mjs in wedgie-dev runs both, the drive on."""
    was = list(sys.modules)
    for m in ("optiga", "pqsafe_key", "pqsafe_7730", "pqsafe_8362", "pqsafe_wire", "pqsafe_book", "pqsafe_read",
              "pqsafe_addr", "pqsafe_keccak", "pqsafe_blockie", "pqsafe_icons", "pqsafe_roots", "loader", "hashlib",
              "slot", "hatch"):
        try:
            __import__(m)
        except Exception as e:
            print("pqsafe: names:", m, e)
        for k in list(sys.modules):
            if k not in was:
                sys.modules.pop(k)
        gc.collect()


def run():
    global d, keys, _poll, dirty, note
    try:                                # the signer: 14 KB of machine code in one block, never given back.
        import pqsafe_lsp               # Taken now, while the heap is whole: at the first signing it found no
    except MemoryError:                 # block that big after the second key was made (Austin, 12-05:
        pass                            # "MemoryError: allocating 7572 bytes" on a real wedgie)
    _names()
    d = L.LCD()
    keys = L.Keys(physical=True)
    _poll = select.poll()
    _poll.register(sys.stdin, select.POLLIN)
    _keep()                             # the bundle's and the data's blocks, while the heap is whole
    try:
        find_key()
    except Exception as e:              # no chip answered, or it said no: no key
        print("pqsafe: no key:", e)
    find_owner()
    W.send(W.hello(None, type="ready", running="pqsafe", app=FW, pq=key, pq_scheme=SCHEME, pq_count=count, pq_owner=owner or None, pq_curve=curve, pq_chunk=CHUNK, pq_raw=RAW,
                       pq_clear=clear_tag(), pq_pre=1,
                   pq_review=review_round()))
    while True:
        if "A" in keys.pressed() and not key:       # no key yet: green asks "Make a new key?", green again makes it
            try:
                on_make(None)
            except Exception as e:
                W.failed(None, e)
            dirty = True
        pump()
        if dirty:
            draw_home()
            dirty = False
        time.sleep_ms(20)
