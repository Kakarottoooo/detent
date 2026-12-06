# Detent / Tripwire Vault: one-page summary for reviewers

*Research draft with a prototype. Nothing is deployed and nothing is for sale. Contact: issues on the repository linked below. 2026-12-06.*

## The question

Post-quantum migration plans for Bitcoin ask which signature scheme to move to. We ask what happens after that: the new scheme, or a hash function under it, is broken **in secret**. A forged spend then verifies like an honest one, and a canary or bounty only helps if the breaker chooses to claim it.

## The mechanism, in five lines

1. Each vault stage carries a Lamport-style one-time key whose secrets (64 bytes) are twice as long as their public hashes (32 bytes), drawn as fresh randomness.
2. A forger who opens a public hash without having seen the owner's secret reveals the owner's value with probability at most $2^{-256}$ per position, by counting. Otherwise the two values are a hash collision that anyone can check.
3. The owner hands the genuine secrets of a few positions to *observers*. An observer cannot sign and cannot frame the owner, but can turn a forgery that touches its positions into that collision.
4. Spends are delayed. Evidence posted inside the delay knocks the pending spend off and sends the coin to the next stage, whose lock and delay were written on the coin **by value** at creation, so that a broken hash cannot redirect it. After the last stage the coin freezes.
5. An on-chain registry marks an algorithm broken only on such objective evidence.

## What is claimed, and how far each claim has been checked

| Claim | Status |
|---|---|
| **T7.** If every non-owner announce is knocked off before it matures, a finalized spend pays exactly an owner-authorized output tuple, even when every signature and hash on the coin is broken. Other moves follow the pre-written fallback chain or freeze. | Lean-checked for an abstract one-lineage state machine. The link to the Python ledger is a branch-by-branch source audit, not a proof. |
| **E.** When observers can build the evidence, with a $2^{-255k}$ bound on a forger passing every comparison at $k$ hidden watched positions. | Paper proof under an explicit view model. Not machine-checked. |
| **T9.** Conditions under which an honest spend goes through at a stage. | Paper argument from a source audit. |
| **No unfreeze.** Against an adversary able to open every value committed on the coin, any unfreeze rule admits the adversary as readily as the owner, or lets it block the owner. | Paper argument, a sketch for interactive procedures. We expect this is a known indistinguishability argument and would like the reference. |

## What is not new, and what we did not find

Not new, and cited as such: fail-stop signatures (Pfitzmann–Waidner 1991; van Heyst–Pedersen 1992); proof of forgery for Lamport and W-OTS+ (Kiktenko, Kudinov, Bulychev, Fedorov 2021); a second preimage voiding a disputed spend (Kiktenko, Kudinov, Fedorov 2019); post-quantum fail-stop signatures (Boschini, Dahari, Naor, Ronen, CRYPTO 2024); delayed vaults with a fixed recovery path (Möser–Eyal–Sirer 2016; BIP-345); canary-triggered rule changes (Drake 2018 and later).

Not found in the sources we read: the composed custody statement T7, and handing position shares of a one-time key to parties who can prove forgery but hold no spending authority. "Not found" reflects a limited search. Telling us where these already appear is the most useful thing a reader can do.

## Known weaknesses

- An announce is 37–58 KB. Keys are one-time and 32 KB of secret each.
- Timely inclusion of the evidence is an assumption. So is an honest ledger that keeps the by-value fields.
- Once the owner's own signature is public, sparse observation can miss a one-bit change; the rule then relies on the owner's fully signed record reaching an observer in time.
- A capable adversary can deny liveness and drive a coin to freeze. There is no unfreeze.
- We found fifteen flaws in our own rules while writing the proofs and attacker-side tests. More are likely.
- Breaks of real algorithms are simulated with a test oracle. Only toy parameters are actually searched.

## Disclosure

I prepared this work with the help of AI assistants, including for the proofs and the code. It has had no review by a cryptographer. Please treat every claim as unverified.

## What we ask

One hour of reading and a blunt answer to any of these: Is T7 already in the literature? Is the evidence argument (Section 7.3 and `formal/E.md`) sound? Is the no-unfreeze argument a known result? Paper, Python ledger, tests, Lean file and notes on every source read: https://github.com/Kakarottoooo/detent
