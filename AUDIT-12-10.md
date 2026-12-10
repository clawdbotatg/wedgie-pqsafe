# What Claude Mythos found in PQ Safe Signer, 2026-12-10

A model (Claude Mythos 5.2) read version 14 (`cd2add9`) twice: once for the keys and what gets signed, once for
what the screen shows against what is signed. **It only reads. It runs nothing.** Nothing here was tried on a
wedgie yet. No person has audited it.

The whole review (contracts, verifier, signer, app) and the reports word for word:
[wedgie-pq MYTHOS-12-10.md](https://github.com/clawdbotatg/wedgie-pq/blob/master/MYTHOS-12-10.md). The two on this
app: `audit/2026-12-10/device-app-signing.md` and `device-app-screen.md` there.

**A1 is fixed in version 16, A5 in version 17. The rest is open.**

## To fix in the app

Line numbers are at `cd2add9`.

| # | How bad | What is wrong | Fix | Status |
| --- | --- | --- | --- | --- |
| A1 | **High** | **A new owner that isn't this wedgie's looks ordinary.** `pqsafe_book.py:59-62` reads `pqsafe.signer` to call an address "THIS wedgie". `pqsafe.py` has no `signer`: its name is `owner`. So the label never shows. No owner call (`swapOwner`, `addOwnerWithThreshold`, `removeOwner`, `changeThreshold`) is red. A bad page sends "add owner" with its own address when the user clicks "Make it need both keys": the same page but for 40 hex digits, one press, the Safe is gone. | Set `signer` where `owner` is set. Any owner change whose new owner is not this wedgie's: a red page, hold 6 s. Inside batches too. | **fixed, version 16.** `signer` is set, so this wedgie's own owner contract reads "THIS wedgie". A new owner that isn't it (`addOwnerWithThreshold`, `swapOwner`, alone or in a MultiSend batch) gets a red page, "New owner is not this wedgie: … It can take all.", hold 6 s. `tools/test_owner.py`; on the virtual chip `tools/pqchip.mjs` in wedgie-dev. Not on a real wedgie yet. `removeOwner` and `changeThreshold` are not red: they give no one new the Safe |
| A2 | Medium | **"Daily limit" pages can give another key the Safe.** A batch of Zodiac Roles calls (`assignRoles`, `enableModule`, `scopeFunction` with delegatecall) shows as "Daily limit" pages, white or 3 s. A rule it can't read is a small red line only (`pqsafe_read.py:103`). | A rule it can't read, or one that allows delegatecall: red page, 6 s. `assignRoles` to a key it doesn't know: red. | open |
| A3 | Medium | **The page picks which keys sign and the screen never says.** `both` comes from the page (`pqsafe.py:1004`). And the chip key signs the Safe's bare hash, which a Safe owned by the passkey signer alone also takes: this app can sign for Safe Signer's Safes, under its warn-only rules. | Say on the last page which keys sign. "Post-quantum key only" when a chip key exists: a warning. The real fix is in the contract (C1 below). | open |
| A4 | Medium | **The wedgie never shows a Safe's address.** Only the owner contract's. A bad page shows a deposit address of a Safe it owns. | Work out `safeAt(owner, n)` on the wedgie and show it. Mark a Safe that is none of this wedgie's. | open |
| A5 | Medium | **Some 6-second cases get 3 seconds** (`pqsafe.py:971-972`): a delegatecall inside a call a descriptor reads, `approveHash`, "N bytes it didn't read", an unknown token. | Those lines: level 2. | **fixed, version 17.** Only two red lines are small (3 s): "not audited" and ETH sent with a call. Any other red is 6 s |
| A6 | Low | `safeTxGas` is signed and never shown. Not zero: whoever sends it can make it fail and still use the nonce (and one signature). | A warning line when it isn't 0. | open |
| A7 | Low | The hold is on the last page, not on the red one. | Hold on every page with a red line. | open again. Version 17 and 18 held every red page; a Uniswap sell was five pages and four holds, so version 19 is back to one hold on the last page (Austin, 12-10) |
| A8 | Low | ETH sent with a call can go unshown when a descriptor hides the value field (`pqsafe_7730.py`, `value_shown`). | Mark it shown only when drawn. | open, needs a descriptor of that shape |
| A9 | Low | MultiSend 1.5.0 takes `to` = 0 as the Safe itself. The page says "on 0x0000…". | For those two addresses, read 0 as the Safe. | open, unsure: read MultiSend 1.5.0 |
| A10 | Low | "All free memory is zeroed" may stop early: the list that holds the blocks can't grow (`pqsafe.py:246-254`). | A linked chain of blocks, no list. | open, unsure: print `len(held)` after a signing |
| A11 | Low | The secret is random bytes that pass through the RP2040 once when made. Some error paths skip the wipe (`make_seed`, `make_key`'s `finally`). | Wipe in `finally` first, close files after. Say it in the README. | open |
| A12 | Low | The page can make the chip derive the seed with no press (`pq_lock`), and lock the second key with no question (`pq_make`). Nothing reaches the page. | Read the lock state first; derive only after the hold. | open |
| A13 | Low | The saved owner address is matched on `pk` and `x` only. A file that isn't a dict stops the app at start. | Match `y` and the code version too. Check its length. | open |
| A14 | Low | A press made while a page is drawn may answer it. Merkle leaves carry no type (a descriptor can stand in as a token). | Clear presses after the draw. Check types in `token()`. | open, unsure |

What held up in the app: it builds the Safe hash and `slhHash` itself; the owner address in `slhHash` is never
the page's; no byte of a signature leaves before both runs are compared; the count is saved before signing.

## To fix in the signer (`pqsafe_lsp.mpy`, built from wedgie-pq `mp/lsp/lsp.c`)

| # | How bad | What is wrong | Fix | Status |
| --- | --- | --- | --- | --- |
| S1 | High alone, covered by the app | **The last check can't see most glitches.** A fault off the opened path (most of the signing time) gives a signature that passes `lsp_verify` and the contract, with a one-time key having signed a wrong value. Sign the same message again cleanly and that key has signed two: the key is broken. | The app signs twice. It sends only when the two results are byte-for-byte equal (`pqsafe.py:1097-1112`): that catches it. Keep it. For a caller without it: compute each tree twice in `lsp.c`. | covered by the app. Add a host test that flips a bit and must not get a signature out |
| S2 | High alone, covered by the app | A glitch in the counter search gives a second good signature from one key (the check takes any counter that sums to 340). | The same. Or check in `lsp_finish` that the counter is the least one. | covered by the app |
| S3 | Medium | **The root isn't tied to the seed.** `lsp_begin` checks P only. With write access to the wedgie's saved tree and root, an attacker picks which FORS secrets get opened. About 6 to 16 signings of one message give a forgery. | A tag of (seed, P, root) made with the key, checked in `lsp_begin`. | open |
| S4 | Medium | **In-place `finish` can hand out the seed.** It copies the signature over the state's start. If one glitch cuts the loop short, the "signature" begins with the seed (state bytes 4 to 35). | Zero the state's head before the copy. One line. | open |
| S5 | Low | Step errors leave the seed in the state (only a leaf mismatch and `finish` wipe). `py_root` can raise before `scrub()`. | Wipe on every error. Take every buffer before working. | open |
| S6 | Low | `scrub()` clears 1,280 bytes of stack. The deepest frame may be deeper. | Build with `-fstack-usage` and measure. Zero the hash state at the end of `th()`. | open, unsure |
| S7 | Low | Lengths are checked as a least length. A state that isn't 4-byte aligned faults. An input that is a view of the state is zeroed before it is read. `finish` checks against the state's copy of the message. | Exact lengths. Check alignment. Copy inputs before the wipe. Pass the message to `finish` again. | open |
| S8 | Low | Key making folds any leaves in any order. A wrong order or one bad leaf: a key that can never sign, or one dead leaf. | One call that takes each leaf from the seed, twice, in order. Sign a test message before the key is shown. | open |

What held up: it matches their spec and their Python signer line by line; no order of calls makes a one-time key
sign two things; 4,000 signatures grouped by one-time key, none differ (checked); the same message twice gives
the same bytes (checked).

## Not read

The firmware (`ui.wait`, the buttons, the chip driver, how apps are put on), Safe Signer, the ERC-7730
descriptors and roots, the `.mpy` files against their sources, the web page. A2, A5 and A8 lean on the descriptors.
