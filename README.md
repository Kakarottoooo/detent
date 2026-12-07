# Detent / Tripwire Vault

A research draft with a runnable prototype. Nothing is deployed and nothing is for sale.

**Status: unreviewed.** I prepared this work with the help of AI assistants, including for the proofs and the code. No cryptographer has reviewed it. Please treat every claim as unverified. Corrections and pointers to prior work are what this repository is for.

## The question

A coin is locked for years. During that time the signature scheme that guards it is broken, possibly in secret, and the hash functions behind the lock may follow. Can the ledger still tell the owner's spend from a forger's, without a trustee?

Against an adversary who can open everything committed on the ledger, the answer is no for *spending*: nothing public separates the two parties. The draft asks for less. It asks that such an adversary can freeze the coin but cannot take it, as long as one observer who holds a few short secrets is online and its transaction is included in time.

## The mechanism in five lines

1. Each vault stage carries a Lamport-style one-time key whose secrets (64 bytes) are twice as long as their public hashes (32 bytes), drawn as fresh randomness.
2. A forger who opens a public hash without having seen the owner's secret reveals the owner's value with probability at most $2^{-256}$ per position, by counting. Otherwise the two values are a hash collision that anyone can check.
3. The owner hands the genuine secrets of a few positions to *observers*. An observer cannot sign and cannot frame the owner, but can turn a forgery that touches its positions into that collision.
4. Spends are delayed. Evidence posted inside the delay knocks the pending spend off and sends the coin to the next stage, whose lock and delay were written on the coin **by value** at creation, so that a broken hash cannot redirect it. After the last stage the coin freezes. There is no unfreeze rule, and the draft argues that none can help against this adversary.
5. An on-chain registry marks an algorithm broken only on such objective evidence.

Start with the [one-page summary](paper/one-page-summary.pdf), then the [paper](paper/detent-draft.pdf).

## What is claimed, and how far each claim was checked

| Claim | Where | Status |
|---|---|---|
| T7. If every non-owner announce is knocked off before it matures, what finalizes pays exactly the owner's announced outputs | [`formal/Tripwire.lean`](formal/Tripwire.lean), [`formal/T7.md`](formal/T7.md) | Machine-checked in Lean 4 for an abstract state machine. The link from the model to the Python rules is a paper argument. |
| E. An accepted non-owner announce leaves evidence an observer can build | [`formal/E.md`](formal/E.md) | Paper proof by cases. Not machine-checked. Some corners carry no general guarantee and are listed there. |
| T9. Stage liveness, and why no unfreeze rule helps | [`formal/T9.md`](formal/T9.md) | Paper argument, partly a sketch. |
| Timely inclusion of the evidence | | An assumption. Not proved, and not provable from the rules. |

What is **not** new: fail-stop signatures (1990s), proof-of-forgery for hash-based signatures (Kiktenko, Kudinov, Bulychev, Fedorov), by-value vault destinations close to BIP-345, canary bounties. Section 10 of the paper has the comparison table. For the combined statement T7 we searched and found no earlier source; that is a statement about our search, not a claim of priority.

## What is real and what is simulated

- ML-DSA, SLH-DSA and secp256k1 come from real libraries (`pqcrypto` 1.0.0, `cryptography`).
- A "break" of a real algorithm is **simulated**: a test-only oracle hands the victim's private key to the attacker. No real algorithm was broken.
- Toy parameters (16 to 32 bit hashes) are really searched by brute force.
- Lamport signatures, the toy hashes and the Shamir code are for demonstration, not for production.

## Layout

| Path | Content |
|---|---|
| `paper/` | The draft (`detent-draft.md`, `.pdf`) and the one-page summary |
| `formal/` | `Tripwire.lean` (T7), `QBTC.lean` (earlier abstract statements), and the paper arguments `T7.md`, `E.md`, `T9.md` |
| `prototype/` | Python ledger, wallet, watcher, a local multi-node network, experiments A–L and their recorded results. See [`prototype/README.md`](prototype/README.md) |
| `contracts/` | A separate Solidity version of the vault with its own tests (Hardhat, never deployed). Its README is in Chinese |
| `research_notes/查新/` | Prior-art notes, in Chinese: which sources were read, how far, and what stayed unverified |

Comments in the code cite `docs/NN §x`. Those are internal design notes in Chinese and are not published here. The paper and `formal/` are the statements to check.

## Reproducing the checks

Python 3.12:

```
python -m venv .venv
.venv/Scripts/pip install pqcrypto==1.0.0 cryptography pytest      # Windows
.venv/bin/pip install pqcrypto==1.0.0 cryptography pytest          # Linux, macOS
python -m pytest prototype/tests prototype/net/tests -q
```

The recorded run reports 246 passing tests (197 core, 49 network) in about three minutes on a Ryzen 9 5900XT.

Lean 4 (toolchain pinned in `formal/lean-toolchain`):

```
cd formal
lean Tripwire.lean
```

Exit code 0 means the file checked. It contains no `sorry` and declares no axioms.

## Known weaknesses

The paper lists fifteen flaws we found in our own rules (Section 9) and the limitations that remain (Section 11). The main ones:

- An announce is 37–58 KB. Keys are one-time.
- An adversary able to open everything can deny liveness and drive a coin to freeze.
- Once the owner's own signature is public, sparse observation can miss a one-bit change; the rule then relies on the owner's fully signed record reaching an observer in time.
- A last stage whose one-time signature key was spent elsewhere cannot announce and has nowhere to migrate. The coin is then stuck without being frozen.
- Some tests and the code they exercise were written by the same parties.

## Feedback

Please open an issue or write to gzw19914760905@outlook.com. The questions I most want answered:

1. Is T7 already in the literature?
2. Is the evidence argument (paper Section 7.3 and `formal/E.md`) sound?
3. Is the no-unfreeze argument (`formal/T9.md`, Part A) a known result?

## License

No license has been chosen yet. You are welcome to read, run and cite this work. Please ask before reusing the code.
