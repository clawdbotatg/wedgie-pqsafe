# PQ Safe Signer

A wedgie app that signs Safe transactions with a post-quantum key: SLH-DSA-SHA2-128f (NIST FIPS 205),
hashes only. **A test. Not audited. Small money only.**

Use it at [wedgie.dev/pqsafe](https://wedgie.dev/pqsafe). The plan: [wedgie.dev/pq](https://wedgie.dev/pq).
The contracts and the signer's C source: [wedgie-pq](https://github.com/clawdbotatg/wedgie-pq).

## What it does

- Makes a key from a seed in the secure chip (Trust M, data slot 9). The seed never leaves the chip.
- Works out the Safe transaction hash itself from the fields it is sent, and shows them.
- A plain ETH send: one screen, press green. It signs in about 10 seconds. The signature is 17,088 bytes.
- Call data or an unknown chain: a "Careful" page. Hold green 3 seconds.
- Delegatecall, a call to the Safe itself, or a gas refund (each can take everything): a red page that says
  what it can take and who gets it. Hold green 6 seconds.
- It warns, it never refuses. Red says no on every page.
- Its questions are black, so they can't be taken for Safe Signer's white ones.

## Know

- The seed is not locked. Anything that rewrites slot 9 loses the key, and the Safe's money with it.
- While it signs, the key is in the wedgie's memory, not in the secure chip. When it's done, the key, the signer's
  memory and all free memory are zeroed.
- It can't read call data. A token send shows as "Send 0 ETH?" and "bytes this app can't read".
- Needs firmware 0.3.85 or newer (the hold).
- Installing it replaces the app on the wedgie (a wedgie runs one app). Safe Signer's key stays in the chip.

## Files

- `pqsafe.py`: the app. The USB messages are at its top.
- `pqsafe_slh.mpy`: SLH-DSA signing, machine code for the RP2040. Built from
  [`mp/slh/slh.c`](https://github.com/clawdbotatg/wedgie-pq/blob/master/mp/slh/slh.c) (the steps are in that repo's README).
- `pqsafe_keccak.py`: keccak256, from Safe Signer.

Saves: `/saves/pqsafe/pk`, the public key. MIT.
