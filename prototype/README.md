# Prototype

A research prototype, not software to run with real funds. It implements the Ratchet Vault and Tripwire Vault rules on a toy proof-of-work ledger and records twelve experiments (A–L) on what those rules protect when an algorithm is broken, and what they do not.

- Real algorithms: ML-DSA-44/65/87 and SLH-DSA in the SHA-2 and SHAKE families (`pqcrypto` 1.0.0), secp256k1 ECDSA (`cryptography`).
- Demonstration only: Lamport one-time signatures, 16/24/32-bit toy hashes, Shamir sharing over GF(256).
- A break of a real algorithm is **simulated**. A test-only oracle hands the victim's private key to the attacker, and only when the public key is already public. No real algorithm was broken.
- Toy parameters are really searched by brute force.

## Running

From the repository root, with Python 3.12:

```
python -m venv .venv
.venv/Scripts/pip install pqcrypto==1.0.0 cryptography pytest
python -m pytest prototype/tests prototype/net/tests -q
python -m prototype.experiments.run_all
python -m prototype.experiments.exp_l
python -m prototype.net.devnet
python -m prototype.bench.bench
```

Recorded on a Ryzen 9 5900XT with Python 3.12.2: 246 tests pass, 197 core and 49 network. Experiments A–K take about 3 minutes, Experiment L about 7 minutes on its own, and the three-process local network run (a)–(g) about 30 seconds. Results are in `results/`; the experiment record `results/EXPERIMENTS.md` is in Chinese.

## Files

| File | Content |
|---|---|
| `primitives.py` | One interface over the signature algorithms; demonstration Lamport |
| `codec.py` | Canonical encoding, composable hash suites (concatenated hashes), Merkle trees |
| `consensus.py` | Monotone algorithm registry, branch types, transaction validation, canaries and cancel alarms, issuance checks, and the wired-coin rules of the Tripwire Vault (rules 1–12) |
| `chain.py` | Toy proof-of-work chain, upgrades, hash-suite switching and re-anchoring, mempool, coinbase, supply check |
| `presets.py` | Test-network issuance parameters and an emission calculator |
| `wallet.py` | Wallet with per-family entropy, lock templates including `standard_vault`, watchtower and tripwire watcher |
| `tripwire.py` | Tripwire one-time signatures: secrets longer than their hashes; a watch key can produce evidence and cannot sign. Three real-hash parameter sets and four 16-bit toy sets, each taking message bits with its own hash |
| `guardian.py`, `backup.py` | Off-chain part of the optional guardian layer; Shamir sharing |
| `canary_keys.py` | Canary public keys hashed from public strings, so that nobody holds the private key |
| `experiments/` | Experiments A–L and `run_all.py` |
| `net/` | Local multi-node network: wire format, genesis file, SQLite block store, HTTP node, command-line wallet, vault commands, watcher service, three-process run |
| `bench/bench.py` | Size and speed benchmarks |
| `tests/test_consensus.py`, `test_experiments.py`, `test_guardian.py`, `test_tokenomics.py`, `test_tripwire.py`, `test_freeze_rules.py`, `test_canary_keys.py`, `test_pow_retarget.py` | Accept and reject paths of the rules |
| `tests/test_tripwire_vault.py` | Tripwire Vault rules from the attacker's side: forged announces knocked off, registry consequences, last-stage freeze, a fake lock found by search on a toy hash |
| `tests/test_coordinator_review*.py` | Attacker-side review tests written after the implementations, mostly by a different party than the implementer. The tripwire file covers serial renumbering after a reorganization, malformed and reused evidence, a random all-breaking adversary, over-promised outputs, crowded exit slots, one-bit re-signing after the owner's signature is public, assembled signatures by holders of many positions, and rule 12 |
| `net/tests/` | Wire format, store, node, exit policy, watcher service, and an end-to-end run in which a forger announces three stages over HTTP and a watcher holding only a watch file stops each one |

Tests named `test_known_limit_*` pin behaviour that is a known weakness and is not fixed.

## Deviations and known limits

1. Block weight is one unit per byte. There is no witness discount.
2. A new algorithm arrives by an upgrade that old nodes reject outright. Soft-fork compatibility is not implemented.
3. Registry state follows the ancestor chain, so a reorganization can undo a "broken" mark for a while, and a claim can be re-included (Experiment G).
4. Two identical branches in one lock give two Merkle paths and therefore two transaction identifiers.
5. A one-time key that has been used no longer counts for other outputs of the same lock; security falls to the remaining components. On wired coins rule 12 rejects an announce whose branch contains a spent one-time key.
6. Networking and persistence exist only in the local form below. There is no fee market, and throughput numbers reflect bytes and local verification speed.
7. A cancel alarm can be raised cheaply by a party cancelling its own spend (Experiments F and J), so alarms are recorded and do not change consensus state by default (`Params.alarm_raises_suspect` is off).
8. Report transactions pay no fee and commitments are never pruned.

The paper's Section 11 has the full list.

## Local multi-node network

`python -m prototype.net.devnet` starts three separate processes on temporary directories and dynamic ports and asserts, in order: transaction propagation and mining, offline catch-up, partition and reorganization, rejection of invalid requests, restart of all nodes, the issuance ledger, and (g) a vault payment confirmed by all three nodes in which the watcher received the owner's record and issued no veto. Child processes are stopped at the end. Measured heights, block identifiers and rejection reasons are written to `results/devnet.json`.

The genesis file puts one canary on each algorithm. Their private keys are discarded when the file is generated. That is a trust-the-generator method and is acceptable only locally; a public network needs keys that nobody ever knew, which is an open problem.

Demonstration private keys are stored unencrypted in `wallets.json`. Never reuse them.

## Tripwire vault and watcher

A new local genesis registers three tripwire algorithms (SHA-256, SHA3, BLAKE2b). The commands below assume a node directory `./detent-node` that has been initialised, holds the demonstration wallet `alice`, and whose node is running.

```
python -m prototype.net.cli wallet vault-new --dir ./detent-node --name safe --stages 3 --delay 5
python -m prototype.net.cli wallet vault-export-watch --dir ./detent-node --name safe --watch-file ./safe.watch.json -k 8
python -m prototype.net.cli wallet vault-fund --dir ./detent-node --name safe --from alice --amount 200
python -m prototype.net.cli wallet vault-status --dir ./detent-node --name safe
```

The watch file holds the secrets of a few sampled positions per stage and is kept per watcher. Run the watcher in another terminal; `<OWNER_FILE>` is the `owner_file` path returned by `vault-new`. The wallet writes each announce into that record before broadcasting it.

```
python -m prototype.net.cli watch --node http://127.0.0.1:18401 --node http://127.0.0.1:18402 --watch-file ./safe.watch.json --owner-file <OWNER_FILE>
python -m prototype.net.cli watch-status --watch-file ./safe.watch.json
```

Spending announces a whole coin and finalizes it after the delay:

```
python -m prototype.net.cli wallet vault-announce --dir ./detent-node --name safe --to <RECIPIENT_LOCK>
python -m prototype.net.cli wallet vault-finalize --dir ./detent-node --name safe --announce <ANNOUNCE_ID>
```

A stage signs once. Use a new vault for each independent deposit, and back up the owner's announce record together with the wallet.

**Watcher service.** The watcher follows nodes by cumulative work and returns to the common ancestor on a reorganization. Progress, found vetoes and each node's response are kept in a SQLite file next to the watch file. While a pending coin is on the active chain the watcher resubmits its veto at every new tip. After the maturity height it records `overdue` once per block; from then on a finalize can be included, and a veto not yet included still competes for the same input. Unreachable nodes are retried with a backoff from 1 to 30 seconds. An HTTP success means the node accepted the transaction, not that it was mined.

**Exit policy.** The mempool reserves bytes for exit transactions: by default the smallest of 256 KiB, a quarter of the block weight limit and a quarter of the mempool limit (`run --exit-reserve-bytes` overrides it). Ordinary transactions may use idle space and exits may evict them. One exit is kept per input, in the order veto, cancel, other, first seen first kept within a class. When the reserve is full, exits on other inputs are ranked by class and then by the value of the coin they spend, and a new exit evicts strictly lower-ranked ones until it fits. Block templates give exits up to a quarter of the weight in the same order and fill the rest by fee rate.

Limits of that policy: a party able to post a valid veto on a larger coin of its own can hold the reserve against a veto on a smaller coin. A miner may build its own block and leave exits out. Admission and template priority cannot guarantee that a veto is mined before maturity.

### Standard vault

`vault-new --standard` builds the standard vault: `--delay` is the fast delay, slow stages wait four times as long and rest eight times as long. Without `--standard` the command still builds the earlier default with ML-DSA-44 on every stage, which a single "broken" mark on one signature algorithm can strand.

```python
from prototype.wallet import Wallet
vault = Wallet().standard_vault(suite)      # defaults: fast_delay=3, slow_delay=12, slow_rest=24
coin = vault.output(value)
```

The three numbers are block counts in the prototype, placeholders for about a day, two weeks and a month. The first three stages are fast. The last three are slow: a coin knocked onto one of them must rest `slow_rest` blocks before it can announce.

| Stage | Signature key | Tripwire | Cancel key | Families relied on |
|---|---|---|---|---|
| 1 | ml-dsa-44 | tripwire-sha256 | slh-dsa-sha2-128s | lattice + SHA-2 |
| 2 | ml-dsa-44 | tripwire-sha3 | slh-dsa-shake-128s | lattice + Keccak |
| 3 | ml-dsa-44 | tripwire-blake2b | lamport-blake2b | lattice + BLAKE2 |
| 4 | slh-dsa-shake-128s | tripwire-sha256 | slh-dsa-sha2-128s | Keccak + SHA-2 |
| 5 | slh-dsa-sha2-128s | tripwire-blake2b | lamport-blake2b | SHA-2 + BLAKE2 |
| 6 | lamport-blake2b | tripwire-sha3 | slh-dsa-shake-128s | BLAKE2 + Keccak |

The healthy-family requirement per stage is (2, 2, 2, 2, 2, 1). Each family touches exactly three stages. Each tripwire takes its message bits with its own hash; the ledger's own hash suite is still shared by all six stages.

On wired coins every key of the branch must sign an announce, live or not (rule 12). A party holding only watched positions therefore cannot get an announce on the chain. A party able to forge every key of the branch, the broken one included, can announce, and is knocked off by the owner's record if that record reaches the chain before maturity; on the last stage the coin then freezes. The cost of rule 12: stage 6 signs with the one-time key `lamport-blake2b`. If that key is already spent, through the owner's reuse of it in another lock or a forger burning it on a coin of its own, stage 6 cannot announce and has no migration, so the coin is stuck there without being frozen (`test_known_limit_rule12_a_burnt_one_time_key_strands_a_last_stage`).

Sizes in bytes (`codec.encode`, ordinary transactions). A vault output is 446 bytes; the earlier three-stage default was 216.

| Stage | Announce | Pending coin | Finalize | Cancel |
|---|---|---|---|---|
| 1 | 37,153 | 17,570 | 345 | 8,622 |
| 4 | 41,317 | 17,363 | 345 | 8,415 |
| 6 | 58,003 | 17,213 | 345 | 8,339 |
