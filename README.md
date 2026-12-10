# PQ Safe Signer

A wedgie app that signs Safe transactions with a post-quantum key: leanSPHINCS, the Ethereum Foundation's
([ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs)). Hashes only (keccak). The scheme is proven
secure in Lean. On chain the signature is checked by their own verifier, byte for byte.
**A test. Not audited (their scheme is under audit and may change). Small money only.**

A model read version 14 on 12-10 and found things to fix: [AUDIT-12-10.md](AUDIT-12-10.md). The High one (a change
of owner to someone else's address showed with no red) is fixed in version 16: a new owner that isn't this wedgie's
is a red page, hold 6 seconds. Version 17: every page with red on it is held, not only the last, and more
cases take 6 seconds. The rest is open.

Version 14 (12-09) changed the key to it. Version 13's was leanSphincs-f
([SPHINCS-](https://github.com/nconsigny/SPHINCS-)), version 12's SLH-DSA-SHA2-128f. Now: a 5,646-byte
signature, a key good for 340,000 signatures. A wedgie that updates makes a new key and new Safes. An old key
and its Safes need the old version: move the money out first. (Version 13's key files stay on the wedgie:
version 13, put back on from this repo's commit 7f4055d, still signs for its Safes.)

Use it at [wedgie.dev/pqsafe](https://wedgie.dev/pqsafe). The plan: [wedgie.dev/pq](https://wedgie.dev/pq).
The contracts and the signer's C source: [wedgie-pq](https://github.com/clawdbotatg/wedgie-pq).

## What it does

- Makes a key from a seed in the secure chip (Trust M, data slot 9). The seed never leaves the chip.
  Making the key takes 3 minutes, once: 1,024 one-time keys are worked out. 18 KB of the tree is saved on the
  wedgie (nothing secret), so a signature takes seconds.
- The key is good for 340,000 signatures (their "standard users" profile: proven). The wedgie counts them and
  shows the count on its home screen. Past 300,000 every signing warns (hold green 3 seconds); past 340,000 the
  warning is red (6 seconds). It never refuses.
- From version 8 it signs with two keys, and a Safe needs both: the post-quantum key, and the chip's own P-256
  key (Safe Signer's, if this wedgie has one: it never leaves the chip). The Safe's owner is
  [`BothSigner`](https://github.com/clawdbotatg/wedgie-pq/blob/master/contracts/src/BothSigner.sol). A copy of the
  post-quantum key, or a fault in its check on chain, moves nothing without the chip. A quantum computer that
  breaks P-256 still needs the post-quantum key. One green press signs with both.
- Works out the Safe transaction hash itself from the fields it is sent.
- Says what the transaction does with Safe Signer's own reader: the same ERC-7730 descriptors, each proven
  against roots built into the app. A token send, a new owner, a swap, a batch: in words, a page per action.
- Nothing red on the pages: press green. It signs in about 40 seconds: it makes the signature twice and sends it only if both are the same (a fault can not slip a wrong one through). The whole signature is checked on the
  wedgie, the way the contract checks it, before any byte of it leaves: a glitch can't make it give out a bad
  one. The signature is 5,646 bytes.
- A small red line (not audited, ETH sent with a call, an unknown chain): hold green 3 seconds.
- A red page (it can't read the call, a delegatecall, an unlimited approval, a gas refund):
  hold green 6 seconds.
- It warns, it never refuses. Red says no on every page.
- Every page says the chain and the nonce: the same Safe address is on each chain, and a signature for a later
  nonce stays good until that nonce is used.
- Its questions are black, so they can't be taken for Safe Signer's white ones.

## Know

- The seed is locked in the chip for good when the key is made: nothing can rewrite, erase or read it after.
- The saved tree (`/saves/pqsafe/t.bin`) is needed to sign. Lost or damaged: nothing is signed, and the money
  stays where it is until the tree is made again from the same chip (not built yet: keep small money only).
- The key's contract on chain ([`LeanKey`](https://github.com/clawdbotatg/wedgie-pq/blob/master/contracts/src/LeanKey.sol))
  and `BothSigner` are ours and not audited. The verifier is the Ethereum Foundation's.
- "Locked" means the chip itself says so: the slot's lifecycle is 07, its change rule closes there, read is never,
  derive is open, and nothing outside can reset it. Anything less is shown as not locked.
- Locking is not secrecy from the wedgie's own firmware: the firmware asks the chip to derive the key to sign.
- While it signs, the key is in the wedgie's memory, not in the secure chip. When it's done, the key, the signer's
  memory and all free memory are zeroed.
- A call with no descriptor shows as a red "Unknown: can't read this". The Safe's own call to itself that it can't
  read: a red "Danger: can take all".
- A secret already in the chip is used only after "Make the key" asks.
- The key is started on the wedgie (version 15): with no key it says "No key yet, press green". Green asks "Make a new key?", green again makes it. The website only says to follow the wedgie.
- The second key: Safe Signer's key is taken up as it is (locked already, nothing is written). A chip with none
  gets one after "Add the chip key?" asks: made in the chip and locked for good, as Safe Signer makes its own. It
  would replace an unlocked key of a Safe Signer older than version 13: update that first.
- A Safe whose owner is the post-quantum key alone: wedgie.dev/pqsafe swaps its owner for the one that needs
  both ("Make it need both keys"); its address stays.
- The home screen says "needs both keys" or "one key: add the chip key", and shows the owner contract's address
  for the keys it has.
- Needs firmware 0.3.85 or newer (the hold).
- Installing it replaces the app on the wedgie (a wedgie runs one app). Safe Signer's key stays in the chip.

## Files

- `pqsafe.py`: the app. The USB messages are at its top.
- `pqsafe_read.py`, `pqsafe_7730.py`, `pqsafe_8362.py`, `pqsafe_book.py`, `pqsafe_wire.py`, `pqsafe_roots.py`,
  `pqsafe_icons.*`, `pqsafe_blockie.py`: the reader. Copies of [Safe Signer](https://github.com/clawdbotatg/wedgie-safe)'s
  `safe_*` files, made by `tools/sync.py`. Never edit them here. After a Safe Signer release:
  `uv run --with mpy-cross==1.29.0.post2 python3 tools/sync.py`, bump the version, ship. (An app reads only the
  clear-signing data of the tag in its `pqsafe_roots.py`; wedgie.dev keeps old tags.)
- `python3 tools/test_ask.py`: every question fits its screen. Run it before a release.
- `python3 tools/test_copies.py`: the copies here match where they come from (the reader's names, the signer's
  `.mpy`, the contract code and addresses; wedgie-pq and wedgie-dev beside this repo). `tools/sync.py` runs it. Run it
  before a release. `python3 tools/test_owner.py`: a new owner is found, alone or in a batch.
- The `.mpy` files are what the wedgie runs; `tools/sync.py` builds them from the `.py` beside each.
- `pqsafe_lsp.mpy`: leanSPHINCS signing, machine code for the RP2040. Built from
  [`mp/lsp/lsp.c`](https://github.com/clawdbotatg/wedgie-pq/blob/master/mp/lsp/lsp.c) (the steps are in that repo's
  README). It gives ethereum/lean-sphincs's own test vectors byte for byte (`tools/check_lsp.py` there).
- `pqsafe_addr.py`: the address of the owner contract (for both keys, or the post-quantum key alone), worked out on the wedgie (the same math as wedgie.dev's
  `src/safe/pqaddr.ts`). The home screen shows it with its blockie: it must match "this wedgie" on wedgie.dev/pqsafe.
- `pqsafe_keccak.py`: keccak256, from Safe Signer.
- `pqsafe_key.py`: the chip's P-256 key (find it, make it, lock it; asked of the chip only at "Make the key", then saved). Safe Signer's `safe_key.py`, copied by
  `tools/sync.py`.

Saves (`/saves/pqsafe/`): `spk`, the public key; `t.bin`, its saved tree; `signed`, how many times it signed;
`owner`, its owner contract's address. MIT.
