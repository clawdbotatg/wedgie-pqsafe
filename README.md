# PQ Safe Signer

A wedgie app that signs Safe transactions with a post-quantum key: SLH-DSA-SHA2-128f (NIST FIPS 205),
hashes only. **A test. Not audited. Small money only.**

Use it at [wedgie.dev/pqsafe](https://wedgie.dev/pqsafe). The plan: [wedgie.dev/pq](https://wedgie.dev/pq).
The contracts and the signer's C source: [wedgie-pq](https://github.com/clawdbotatg/wedgie-pq).

## What it does

- Makes a key from a seed in the secure chip (Trust M, data slot 9). The seed never leaves the chip.
- Works out the Safe transaction hash itself from the fields it is sent, and shows them.
- Green signs (about 10 seconds), red says no. The signature is 17,088 bytes.
- Its questions are black, so they can't be taken for Safe Signer's white ones.

## Know

- The seed is not locked. Anything that rewrites slot 9 loses the key, and the Safe's money with it.
- While it signs, the key is in the wedgie's memory, not in the secure chip.
- It reads plain ETH sends. Anything else gets a red line ("bytes it can't read") and green still signs.
- Installing it replaces the app on the wedgie (a wedgie runs one app). Safe Signer's key stays in the chip.

## Files

- `pqsafe.py`: the app. The USB messages are at its top.
- `pqsafe_slh.mpy`: SLH-DSA signing, machine code for the RP2040. Built from
  [`mp/slh/slh.c`](https://github.com/clawdbotatg/wedgie-pq/blob/master/mp/slh/slh.c) (the steps are in that repo's README).
- `pqsafe_keccak.py`: keccak256, from Safe Signer.

Saves: `/saves/pqsafe/pk`, the public key. MIT.
