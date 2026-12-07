# Detent: Coin Ownership That Degrades Gracefully Under Successive Cryptanalytic Breaks

### A Design Study with a Prototype

*Ziwei Guo (gzw19914760905@outlook.com). Draft, Tripwire revision, 2026-12-06. The draft includes Experiment L and the existing local three-process network run. The literature TODO records the remaining reading and verification before circulation.*

---

## Abstract

We study custody on public ledgers as cryptographic assumptions fail in succession. Without a trustee, an offline owner cannot extend recoverable custody beyond the strongest predicate committed at deposit. Detent combines a delayed Ratchet Vault, a monotone algorithm registry and an optional guardian layer. A separate Tripwire Vault permits public objections to pending spends and keeps each stage's fallback destination and delay in ledger state by value. Even with all cryptographic primitives broken, Lean checks that every finalized principal spend pays exactly an owner-authorized output tuple if every non-owner announce is knocked off before maturity. Knock-offs send the tracked principal along its prewritten fallback chain or freeze it, with no recovery rule for its terminal frozen state. A paper proof identifies when observers can build the required evidence and gives a $2^{-255k}$ missed-comparison bound for $k$ fully hidden watched positions at the real parameters. Once an owner signature is public, a one-bit change can evade sparse observation. The current rule lets observers submit a qualifying owner record signed by every key of the same branch, including across a serial renumbering with the same signed context. Bounded non-interference for the wallet template relies on an independent credential and one authorization per tripwire key. Timely inclusion and an honest ledger are premises. A later revision adds four rules (no unsigned cancel of a wired pending coin, per-stage delays and cool-downs written on the coin, standalone collision reports with a commit-then-reveal bounty, and a signature from every key of a wired announce's branch, live or not) and a six-stage wallet vault spread over four algorithm families. A stage-liveness claim (T9) and a symmetry argument that no unfreeze rule helps against an adversary able to open every committed value are paper arguments, partly sketches, and are not machine-checked. We did not find the composed custody theorem in the sources surveyed. The Python evaluation has twelve experiments (A–L) and a local three-process run. Breaks of real schemes are simulated with a test oracle. Searches use toy parameters.

---

## 1 Introduction

### 1.1 Problem

Public-key signatures on ledgers rely on computational assumptions. No concrete primitive has an unconditional lower bound, so any of them may fail. Signature schemes used by deployed ledgers have historically been single-family: one algorithm, or one algorithm plus a planned replacement. When a break comes, three groups of owners are exposed. Owners whose public keys are already on chain can be robbed at once. Owners who are online can migrate, if they act before the attacker. Owners who are offline for long periods (cold storage, inheritance, lost-but-recoverable keys) can do nothing.

This paper treats breaks as a sequence. One family fails and another may follow, possibly in secret. The source of the break does not matter to the model: classical cryptanalysis, AI-assisted search, or quantum algorithms all appear as "predicate $X$ becomes invertible from public data at some unknown time $\tau_X$."

**Context (kept short on purpose).** As of the drafting date the following has been reported publicly. A NIST additional-signature round-3 candidate that was never deployed (HAWK) had its key-recovery cost for HAWK-256 reported to drop from $2^{64}$ to $2^{38}$ through an AI-assisted analysis [Anth-HAWK]; NIST's round-3 page records that the HAWK team withdrew the candidate on 2026-07-29 [NIST-R3]. On 2026-12-05 Anthropic and OpenAI stated that unreleased models had independently found weaknesses "in the underlying mathematics" of some of the cryptography in current use; the statements name no algorithm and say NIST post-quantum standards are not affected [Joint-A, Joint-O]. Commentators infer 256-bit elliptic curves, but this is not officially confirmed, and no source we found mentions secp256k1 [Valsorda, Schneier]. A quasi-polynomial quantum algorithm for certain lattice problems has been released as papers with a Lean formalization; the repository README states that the results are asymptotic and the algorithms not practical for the parameter sets of ML-KEM and ML-DSA [FormalMath], and an independent assessment dated 2026-11-30 calls the significance asymptotic and says the attack falls far short of compromising the current NIST standards [CIRG]. A 2026 resource estimate puts a quantum attack on secp256k1 at fewer than half a million physical qubits, under its stated hardware assumptions (superconducting qubits, $10^{-3}$ error rate, planar connectivity) [Babbush26]. We do not assert that any deployed algorithm has been broken. The design question is independent of these events.

### 1.2 Question

> What is the most a publicly verifiable, permissionless ledger can keep safe under successive breaks, and what does a design that reaches that limit cost?

The offline-horizon limit applies to an owner who delegates no private material (Section 3). The Ratchet Vault and guardian layer address public breaks and emergency migration (Sections 5 and 6). The Tripwire Vault addresses custody when a break is secret and every signature or hash may fail, given observers with the required evidence material and timely ledger inclusion (Section 7).

### 1.3 Contributions

The contribution is a machine-checked composition of known components and the rules needed for that composition. We did not find the composed Tripwire Vault custody statement T7 in the sources listed in the limited repository searches (Section 10). The search covers the recorded reading levels and citation indexes, with gaps for unavailable historical texts and unindexed sources.

1. **A systematization.** One model (Section 2) in which known mechanisms and their limits are stated together: AND-combiners, canary bounties, delayed spends with cancellation, pre-committed migration, timestamp renewal, social recovery and proactive secret sharing. The offline-horizon bound, a restatement of a standard indistinguishability argument, organizes the rest (Section 3). Logical skeletons of the main statements are checked in Lean 4.
2. **Two vault designs.** The Ratchet Vault, hash-suite switching, and the optional guardian layer address successive failures. The Tripwire Vault adds by-value fallback, delay and finalization rules, and an evidence-triggered registry path (Sections 4 to 7, Appendix A).
3. **A custody theorem and evidence proof.** Lean checks T7 under timely knock-off premise W. The paper proves case-specific evidence availability in [formal/E.md](../formal/E.md), including the effect of exposing an owner signature (Section 7).
4. **An executable prototype and rule lessons.** Python implements ML-DSA and SLH-DSA variants and runs twelve recorded experiments (A–L). The current record reports 246 Python tests passing, 197 core and 49 network. A three-process local HTTP run covers propagation, catch-up, partition and reorganization. Sections 7 and 9 document rule flaws and the repairs they required. [Prototype record](../prototype/README.md)

### 1.4 Non-goals

Device compromise, fee markets and adversarial consensus are outside the custody theorems. Experiment K tests issuance and canary-pool settings as consensus rules (Section 8.8). The network run is local to one machine (Section 8.9). The Tripwire Vault's total-break statement assumes an honest by-value ledger. A contract on another chain inherits that chain's consensus and commitment assumptions.

---

## 2 Model and Adversaries

### 2.1 Parties, time and state

There are an owner $U$, the network (all honest nodes, running public rules), and an adversary $A$. Time is discrete block height $t = 0, 1, 2, \dots$. $U$ deposits at $t = 0$, is fully offline during $(0, T)$, and returns at $T$.

The chain state $S_t$ is public. The validation rule $\mathsf{Accept}_t(S_t, \mathit{tx}) \in \{0,1\}$ is a public computable function. Rules may change over time (upgrades), but every upgrade uses only public information (existing chain data, newly published algorithms) and inputs from participants online at the time. This is what we mean by *publicly verifiable and permissionless*: **verifiers hold no secrets**.

At $t = 0$, $U$ samples a secret $w$ uniformly and publishes a commitment $c = \mathsf{Commit}(w)$, which becomes part of $S_0$. While offline, $U$ sends nothing and gives no function of $w$ to anyone. (Giving $w$ to someone introduces a trustee; see Section 6.)

### 2.2 Goals

For a coin $u$:

- **Safety.** No one other than $U$ can get the chain to accept a transaction that moves $u$'s value to a destination $U$ did not commit to.
- **Liveness.** After returning at $T$, $U$ can get a spend of $u$ accepted in bounded time.
- **Trustlessness.** Safety and liveness depend only on public rules and (optionally) an honest hash-power majority, not on any named party.
- **Ratchet (global).** No rule change can turn "spendable only under the old conditions" into "spendable under fewer conditions."

### 2.3 Adversary classes

| Class | Computation | Capability | Key assumption |
|---|---|---|---|
| M1 | Classical, bounded (about $2^{80}$ to $2^{100}$ operations) | Automates known attacks, finds implementation bugs and side channels | Standard assumptions hold at nominal parameters |
| M2 | Classical polynomial time | Finds new algorithms: for each concrete assumption $X$ there is an unknown time $\tau_X$ after which $X$ is broken | No single $X$ is assumed to hold forever; only "not all independent assumptions fail together" |
| M3 | Quantum polynomial time | As M2, plus Shor; generic hash preimage at about $2^{n/2}$, collision at about $2^{n/3}$ queries | Discrete log and factoring broken |
| M4 | As M2 or M3 | Breaks $X$ and **does not disclose** it | The network cannot condition on "publicly known" |
| M5 | As M3 | A set $\{X_1, \dots, X_j\}$ fails in sequence or at once | Two cases: some committed assumption survives, or none does |
| M$\infty$ | Unbounded | | Only information-theoretic, physical or trust assumptions remain |

Two assumptions $X$, $Y$ are called *independent* if no reduction is known by which breaking $X$ breaks $Y$. This is a statement about current knowledge, not a theorem. For example, we treat SHA-2, Keccak (SHA-3, SHAKE) and BLAKE2 as independent hash families; nothing proves it.

The M3 row uses query complexity only. Real costs of Grover and BHT search (parallelism, quantum memory) are not modelled.

---

## 3 Limits

This section restates four known facts in the model of Section 2. Statements 1 and 2 and the combiners of Section 4 have Lean 4 skeletons (Section 3.5).

### 3.1 Statement 1: public verifiability implies computational security

Let $(\mathsf{Gen}, \mathsf{Sign}, \mathsf{Vrfy})$ be a correct signature scheme with $\mathsf{Vrfy}$ public and computable. For every honestly generated $pk$ and every message $m$, an accepting $\sigma$ exists (correctness), so exhaustive search over candidate signatures up to the length bound, running $\mathsf{Vrfy}$ on each, finds one. Hence M$\infty$ can forge a publicly verifiable signature. This is folklore. Signatures exist if and only if one-way functions exist [NY89, Rompel90], so "some one-way function is one-way" is the weakest assumption a signature can rest on, and Lamport one-time signatures realize it directly [Lamport79].

Information-theoretic signature variants use a fixed set of verifiers, each holding a private verification key distributed in a setup phase [HSZI00, SS11, CR90]. Permissionless verifiers join at any time and hold no secrets. The two models are incompatible.

### 3.2 Statement 2: the offline horizon

**Setting.** $U$ is offline on $[0, T]$ and has handed no function of $w$ to a trustee or device. Write the protocol abstractly as $\mathsf{Commit}: W \to C$, a public-state map $\mathsf{St}: C \times \mathit{Env} \to S$ where $\mathit{Env}$ is everything public that does not depend on $w$ (other users, upgrades, new algorithms), a response function $\mathsf{Respond}(w, s, r)$ with fresh randomness $r$, and an arbitrary acceptance rule $\mathsf{Accept}(s, \pi)$ standing for the rules after any sequence of upgrades. Liveness means $\mathsf{Accept}(\mathsf{St}(\mathsf{Commit}(w), e), \mathsf{Respond}(w, \mathsf{St}(\mathsf{Commit}(w), e), r)) = 1$ for **every** $w$, $e$, $r$.

**Statement.** Suppose that at $T$ the adversary can compute from public data some $w^*$ with $\mathsf{Commit}(w^*) = c$ that is also consistent with every public predicate the chain derived from $c$ on $[0,T]$. Then, under liveness, the chain accepts $\mathsf{Respond}(w^*, S_T, r)$. Equivalently, any rule that rejects $A$ also rejects some honest owner.

**Proof sketch.** $S_T$ depends on $w$ only through $c$, and $\mathsf{Commit}(w^*) = c$, so the public state is the same in the world where the honest owner holds $w^*$. Liveness holds for every secret, including $w^*$. So the adversary's message is accepted. If a rule rejects it, liveness fails for the owner whose secret is $w^*$. $\square$

**Corollary 2a (tightness).** If at least one one-way function $f$ used at deposit is still one-way at $T$, safety and liveness both hold: publish a Lamport key over $f$ at deposit and spend with it at $T$. So, in a model without trustees or physical devices:

> An offline coin is safe and recoverable at $T$ if and only if at least one predicate committed at deposit still has no publicly computable witness at $T$.

**Corollary 2b (migration cap).** Third-party-triggered migration and automatic upgrades can only move a coin from one deposit-time predicate to another deposit-time predicate, or apply public transformations to public commitments. Public transformations add no entropy unknown to the adversary; the history $S_0 \dots S_T$ stays public and the adversary can always attack $c$. Hence automatic migration cannot extend an offline coin's safe lifetime beyond the lifetime of the strongest predicate committed at deposit. In particular, a public key for an algorithm invented after deposit cannot be bound to the original owner while the owner is absent and no trustee exists.

**Corollary 2c.** Against M$\infty$, $w^*$ can always be found by enumeration, so safety and liveness cannot both hold. Only safety by freezing remains.

**Status of this statement.** The argument is a standard simulation (indistinguishability) argument used routinely in long-term security and signature-lifting work. We did not find it written as an "if and only if" statement about arbitrary upgrade rules, within the limits of the search. Closely related: Sattath and Wyborski protect "procrastinators" by relying on properties fixed at deposit, such as keys derived from a seed [SW23]; in the parts of their text we read we found no impossibility statement for offline users, only trade-offs (for example, some of their modes require users to be online periodically). Müller-Quade and Unruh model security against adversaries that gain unlimited computing power later [MQU06]; commit-delay-reveal protocols move funds to quantum-resistant outputs through a commitment followed by a delay [Stewart18, IKS20] (we read only their abstracts); a hidden fallback key nested at key generation acts as a deposit-time predicate [Chaum21]; Fawkescoin replaces signatures with hash-based Guy Fawkes signatures, ownership being knowledge of a hash preimage [BM14]; a commitment to pre-signed migration transactions that only the committer can reveal is the same shape [Wandersleb25].

### 3.3 Statement 3: integrity can be renewed by anyone; authorization only by the key holder

Evidence that data existed at a time and is unchanged can be renewed by anyone holding the public data, by re-timestamping under a new algorithm before the old one breaks [BHS93, GDB16]. The chain of evidence stays valid if every link is renewed before it fails. Renewal is not free: for one long-term timestamping scheme the abstract states that the security level "degrades cubic over time" [ePrint-2017/754], so parameters need margin at each step. A related standard fact is that a commitment cannot be both unconditionally hiding and unconditionally binding; we have not yet located a primary source for it ([Buldas17] constructs commitments for long-term use from extractable-binding commitments, but we have not confirmed that it states this fact).

Authorization cannot be renewed by a third party, because renewal needs the owner's secret (Statement 2). Renewable integrity protection is well studied in the timestamping and long-term storage literature [GDB16, BuchmannEtAl19, PROPYLA]; we have not confirmed that these works state the authorization half of the asymmetry, which here follows from Statement 2. Its consequence for design is that the ledger history (blocks, transactions, UTXO set) can be kept agile by switching hash suites and re-anchoring before collisions become feasible, while ownership must be protected by spreading assumptions at deposit time.

### 3.4 Statement 4: secret breaks defeat freezing

Under M4, if the adversary has secretly broken **every** committed predicate of a coin, then until the theft transaction appears the chain's view is distributed as in a world with no break, so no rule can trigger a freeze in advance. The theft transaction itself is distributed like an honest spend (Statement 2). Hence M4 with all predicates broken implies loss of safety.

Within this public-view model, AND, delay and canary bounties can raise the cost of exploiting a secret break. Section 7 changes the model by provisioning observers with private comparison material and retaining a window for public evidence. Its conclusion is about custody under an effective response, with liveness left open after failures.

### 3.5 What is machine-checked

`formal/QBTC.lean` (core Lean 4, no Mathlib) contains deterministic, perfect-adversary skeletons: `forgery_exists` and `search_terminates` (Statement 1); `views_coincide`, `offline_horizon` and `safety_costs_liveness` (Statement 2, with an inverter $\mathit{inv}: C \to W$ satisfying $\mathsf{Commit}(\mathit{inv}(\mathsf{Commit}(w))) = \mathsf{Commit}(w)$); `owf_combiner_left/right` and `and_unforgeable_left/right` (Section 4); `ratchet` and `broken_is_final` (monotone status); a 2-of-2 XOR sharing skeleton with refresh and mixed-epoch hiding; and `relay_forever`, an induction skeleton for guardian claim G1. The drafter re-ran `lean QBTC.lean` with toolchain `leanprover/lean4:v4.35.0-rc3` on 2026-12-05; it exited without errors. The file contains no `sorry`.

These skeletons work over abstract operations. Statements 3 and 4 remain informal. The separate [Tripwire.lean](../formal/Tripwire.lean) checks the custody trace theorem under W (Section 7.4). [The paper evidence proof](../formal/E.md) covers probabilities and a source-level comparison with Python admission.

---

## 4 Design Principles

From Statements 1 and 2, the weakest assumption offline ownership can rest on is "some one-way function is still one-way." Seven principles follow.

- **P1 Minimal root.** Every coin's last-resort path depends only on one-way functions (hash-based signatures), not on algebraic structure.
- **P2 Spread at deposit.** The last-resort path requires signatures under $k$ hash families of different design lineage, combined with AND.
- **P3 Ratchet.** Algorithm status moves only $\mathsf{ACTIVE} \to \mathsf{SUSPECT} \to \mathsf{BROKEN}$. Upgrades may only add spending conditions. If governance is captured, the worst outcome is lost liveness or higher cost, not weaker protection.
- **P4 Pre-committed destination.** Third parties may trigger migration, but destination, amount and fee cap are fixed by the owner at deposit. By Corollary 2b the destination can only use algorithms that existed at deposit. This is the limit, not a defect.
- **P5 Objective break signal.** An algorithm is declared broken only by evidence that verifies: a valid signature under a canary key whose secret no one should know. Votes, alarms and model judgements do not count.
- **P6 Slow, visible theft.** Everyday spends are announced and take effect after a delay; during the delay a cancel-only credential from another family can send the coin back to the cold lock.
- **P7 Rules in genesis.** The response rules (canary claim, status change, migration) are part of consensus from genesis. An emergency is too late to coordinate an upgrade, and version disagreement itself forks the chain (Experiment G).

Three standard combiner facts justify P2 and the hash-suite design.

- **One-way combiner.** If $F(x_1, \dots, x_k) = f_1(x_1) \| \dots \| f_k(x_k)$ with independent uniform $x_i$, and some $f_i$ is one-way, then $F$ is one-way (embed the challenge in coordinate $i$). Feeding the same input to several hashes, $f_1(x) \| f_2(x)$, is **not** a robust combiner, because a break of $f_2$ that leaks $x$ breaks the whole. Hence each family's keys are generated from independent entropy.
- **Signature AND.** Requiring one valid signature per component scheme, with independent keys and a message that binds the policy and algorithm identifier, is EUF-CMA if at least one component is EUF-CMA. It does **not** in general preserve strong unforgeability (SUF-CMA); the composite ML-DSA specification states that its combinations do not provide SUF-CMA against quantum adversaries [RFC10073]. Transaction identifiers must therefore not cover signatures (Section 9, flaw 3).
- **Hash concatenation.** $H_1(m) \| H_2(m)$ is a robust combiner for collision resistance, and combiners cannot be much shorter than concatenation: [BonehBoyen06] shows this for constructions that evaluate each hash once, and [Pietrzak] extends it to general black-box combiners. For iterated hashes, concatenation buys robustness, not the sum of the strengths [Joux04]. We accept 64-byte ledger identifiers for robustness.

---

## 5 The Ratchet Vault

### 5.1 Lock structure

An output is $(\mathit{value}, \mathit{root})$, where $\mathit{root}$ is the Merkle root of a list of branches, computed under the chain's current hash suite (by default SHA-256 $\|$ SHA3-256, so 64 bytes). A spend reveals one branch and its Merkle path. Unrevealed branches and their public keys stay hidden behind the hash.

The default wallet template has three branches.

```
root = Merkle( HOT, COLD, MIGRATE )     suite = SHA-256 || SHA3-256

HOT     = SIG_ALL( ML-DSA-44, SLH-DSA-SHA2-128s ; min_live_families = 1 ;
                   delay = D ; cancel_keys = {SLH-DSA-SHAKE-128s} ; cancel_lock = root(COLD lock) )
COLD    = SIG_ALL( SLH-DSA-SHA2-192s, SLH-DSA-SHAKE-192s, Lamport-BLAKE2b ; min_live_families = 1 )
MIGRATE = MIGRATE( dest_lock = root(COLD lock) ; trigger_algs = {ML-DSA-44, SLH-DSA-SHA2-128s} ;
                   trigger_level = BROKEN ; max_fee = cap )
```

`SIG_ALL` requires a valid signature from every **live** key, where a key is live if its algorithm is not $\mathsf{BROKEN}$ and, for one-time keys, it has not been used. It also requires at least `min_live_families` distinct families among live keys whose status is $\mathsf{ACTIVE}$; otherwise the branch is frozen. So the AND degrades: a broken component stops being required, and a branch with too few healthy families freezes rather than opening.

Keys of each family come from independent entropy. Hot keys live on a device. The cancel key can be outsourced to a watchtower, because it can only send the coin to the owner's own cold lock. Cold keys are offline.

### 5.2 Registry and canaries

Consensus keeps a registry mapping each algorithm identifier to a family label and a status in $\{\mathsf{ACTIVE}, \mathsf{SUSPECT}, \mathsf{BROKEN}\}$. Status only rises (P3).

A **canary** is an output locked to a single key of one algorithm, registered in genesis or by an upgrade, whose secret should be unknown. Spending it is a canary claim. At the end of the block that contains a claim of algorithm $a$: $a$ becomes $\mathsf{BROKEN}$; every other registered algorithm of the same family becomes $\mathsf{SUSPECT}$; and every algorithm listed as "guarded" by $a$ becomes $\mathsf{SUSPECT}$. The guard relation is how the prototype wires up a **ladder** of canaries, an idea that predates this paper (graded bounties in a reply to [Drake18], escalating key sizes in [ChenZhang22], and a "ladder of canaries" in the Geminis design note [Geminis]; Section 10): reduced-parameter canaries of a family (in the prototype, 16- and 24-bit toy Lamport) guard a stronger instance (32-bit), so a claim at a low rung raises the stronger instance to $\mathsf{SUSPECT}$ before it falls. The highest claimed rung acts as an on-chain reading of remaining security margin.

Canary bounties can be funded by a fixed fraction of each block subsidy, credited by fixed weights to algorithms that still have an unclaimed canary and are not $\mathsf{BROKEN}$; the earliest included claim for an algorithm takes its whole balance. The pool is not an output but a per-algorithm ledger committed in the state. The payout is computed by consensus when the claim is included, not when it is signed: the claim transaction signs only for the canary coin itself, and consensus adds a bounty coin equal to the algorithm's balance at inclusion minus a capped miner cut (in the prototype the cap is the fee cap $\phi$). An earlier version fixed the amount at signing time, which turned all pool growth during the waiting period into miner fees and thereby rewarded delaying or censoring claims (Section 9, flaw 7; Experiment K). Funding canaries from protocol issuance is listed among the funding options in [Drake18]. We describe the funding rule only as a mechanism and make no economic claim.

**Cancel alarms.** Every cancel transaction is recorded as an alarm (height, cancel destination, algorithm set of the cancelled announce). Alarms are kept for a window of blocks for wallets and watchtowers to read. **By default alarms do not change consensus status.** An earlier rule (three cancels by distinct owners on the same algorithm set within the window raise that set to $\mathsf{SUSPECT}$) was found to allow a cheap global freeze and is now off (Section 9, flaw 5).

**False positives are bounded.** Status only adds conditions or triggers migration to the owner's own cold lock. A false claim cannot transfer value to the claimant except the canary's own bounty.

**A simple incentive bound (illustration only).** Suppose an adversary secretly breaks algorithm $X$. Let $B$ be the canary bounty, $V$ the value stealable once a second family also falls, $\lambda$ the rate at which the adversary breaks a second family, $\mu$ the rate at which someone else rediscovers $X$ and claims, and $r$ a discount rate. Waiting is worth about $\lambda V / (\lambda + \mu + r)$, so a rational, money-motivated adversary claims now if $B \ge V \lambda / (\lambda + \mu + r)$. With $\lambda = 0.02$/year, $\mu = 2$/year and $r = 0.1$, $B \ge 0.94\%\, V$. The rates cannot be measured in advance, and the bound says nothing about adversaries not motivated by money. A game-theoretic analysis of canaries already exists [SW23, Appendix D.5], and an early reply to [Drake18] argued that a hidden break is worth more to its holder than a bounty. We include the bound only to show the shape of the trade-off.

**Where canary keys come from.** Deriving a canary's public key from a public string, so that no secret exists and anyone can recompute it, is not our idea: [QCAP] gives a trustless protocol for elliptic-curve canary addresses with adjustable difficulty, and the Geminis design note derives weakened canary instances from a public seed by a nothing-up-my-sleeve procedure without giving a concrete procedure [Geminis]. The prototype implements key derivation for its own algorithms (`prototype/canary_keys.py`), in which the public key is a hash output. What a claim against such a key proves differs by family:

| Family | How the public key is derived | What a claim shows | Gap |
|---|---|---|---|
| Elliptic curve | Hash to a curve point | Discrete logarithm broken | None (standard construction; [QCAP] gives a fuller protocol) |
| Hash-based (SLH-DSA, Lamport) | Hash to the tree root or the public values | The hash is broken (a preimage, or a path to a prescribed root) | None |
| Lattice (ML-DSA) | Hash to the $t_1$ part of the public key | Forgery without a secret key | **Yes**: an attack that recovers secret keys from real public keys breaks every user but cannot claim this canary |

The lattice row reflects the structure of the ML-DSA security argument as we understand it (indistinguishability of public keys from random rests on MLWE; unforgeability for a random public key rests on SelfTargetMSIS). It has **not been reviewed by a cryptographer**. Covering key recovery appears to need a real key pair whose secret provably no one knows, for which we have no construction; until then a lattice canary is only partial coverage. The hash-derived keys are not used in Experiments A to K or in the local network run: there, canary keys are ordinary key pairs whose secrets are held by the test oracle (experiments) or were discarded by the genesis generator (Section 8.9), which means trusting whoever generated them. With a growing pool this matters: anyone who kept a canary secret could take the pool and mark the algorithm $\mathsf{BROKEN}$ at will.

### 5.3 Delayed spend and cancel

A hot spend is two transactions.

1. **Announce.** Spends the coin through `HOT` with signatures from all live hot keys. It has exactly one input and one output, and the fee is at most the cap $\phi$. It carries a commitment $\mathsf{Finalize}(h_{\mathit{out}}, t_{\mathit{mat}})$ with $t_{\mathit{mat}} \ge t + D$, where $h_{\mathit{out}}$ is the hash of the intended final outputs. Its single output must be locked to the root of exactly two consensus-built branches: `FINALIZE` and `CANCEL`.
2. **Finalize.** After $t_{\mathit{mat}}$, anyone may spend the pending output through `FINALIZE`, without a signature, to outputs whose hash is $h_{\mathit{out}}$.

During the delay, the holder of a cancel key may spend the pending output through `CANCEL` to the fixed cold lock, paying at most $\phi$. If every cancel key's algorithm is broken, `CANCEL` needs no signature: its destination is fixed, so anyone triggering it only moves the coin to the owner's cold lock.

This turns a secret break of all hot families into a race the owner can win if a watchtower is online (Statement 4, defence (ii)).

### 5.4 Pre-committed migration

`MIGRATE` has no signature. It is valid when at least one of its trigger algorithms has reached the trigger level, and it pays exactly one output to the fixed `dest_lock` with fee at most `max_fee`. Anyone can trigger it; the trigger gains no control. The wallet default trigger level is $\mathsf{BROKEN}$, because $\mathsf{SUSPECT}$ could be manufactured cheaply under the old alarm rule (Experiment F).

By Corollary 2b, `dest_lock` can only use algorithms that existed at deposit. Coins of an owner who returns after new algorithms were added are still protected only by the old cold branch until the owner re-locks them.

### 5.5 Hash-suite switching

An upgrade may switch the ledger hash suite. The block that activates it carries a re-anchor record (previous tip, UTXO root recomputed under the new suite). Each coin keeps the suite in which its lock root was built, so old outputs are spent with Merkle proofs under their original suite while new outputs use the new suite. This is the integrity-renewal side of Statement 3 applied to the ledger. It does nothing for authorization.

### 5.6 Upgrades

An upgrade may do four things: add an algorithm from a fixed list, add canaries, raise statuses (never lower them), and switch the hash suite. It cannot replace a registered algorithm or remove a condition. The protocol version rises by at most one per upgrade, and a node rejects blocks of a version it does not support (hard-fork behaviour in the prototype).

### 5.7 Exact claims per adversary class

The table states what the default template is designed to guarantee. "Cold families" means SHA-2, Keccak and BLAKE2. "Tower" is a watchtower holding the cancel key.

| Adversary | Owner online | Owner offline |
|---|---|---|
| M1 | Safe | Safe |
| M2/M3, any one family broken publicly | Safe (remaining AND components; owner re-locks) | Safe (anyone migrates the coin to the cold lock) |
| M3, lattice and one hash family broken publicly | Safe (delay, cancel, cold lock) | Safe while at least one cold family survives |
| M4, all hot families broken secretly | Safe if the tower cancels within $D$ blocks; the cancel leaves an on-chain alarm | With a tower: as left. Without: **hot branch stolen** (Statement 4) |
| M4, hot families and the cancel family broken secretly | Returned to the cold lock if the owner or tower cancels within $D$; **stolen** if the window is missed | As left |
| M5, all cold families broken publicly | Can re-lock to new algorithms if in time | **Frozen** (safe, not recoverable) |
| M5, all cold families broken secretly | May be stolen | **Stolen** |
| M$\infty$ | Not safe (Statement 1) | Not safe |

Out of scope: device or backup compromise, consensus attacks, implementation bugs, and users who choose single-algorithm locks.

---

## 6 Optional Guardian Layer

### 6.1 Purpose and price

Statement 2 bounds an offline owner's horizon by the deposit-time predicates. The only way past it is to drop trustlessness. The guardian layer lets an owner name $n$ guardians who, **only after an objective break proof**, can re-lock the owner's coin under algorithms introduced after deposit. The price is explicit: a threshold of colluding guardians can steal once the trigger holds and no one vetoes. The layer is optional and off by default.

Guardians still sign on chain, so Statement 1 applies unchanged: on-chain authorization can be forged by M$\infty$. What is information-theoretic is only the secrecy of shares and the authentication of the returning owner.

### 6.2 On-chain branch

`GUARDIAN(members, threshold, trigger_algs, min_broken, delay, veto_keys)`:

1. **Powerless by default.** The branch is unusable unless at least `min_broken` of `trigger_algs` are $\mathsf{BROKEN}$. Only canary-proven $\mathsf{BROKEN}$ counts, never $\mathsf{SUSPECT}$. With `min_broken = 0` the branch is ordinary social recovery and needs more trust.
2. **Threshold approval.** Each member has keys from distinct families. A member approves if it signed with all of its live keys and at least one of those keys' algorithms is $\mathsf{ACTIVE}$. A member that signs with only some of its live keys invalidates the transaction. At least `threshold` approving members are required.
3. **Announce only.** As with `HOT`: one input, one output, capped fee, delay at least 1. The pending lock contains `FINALIZE` and a veto branch.
4. **Veto.** The owner can spend the pending output with a live veto key back to the **original** lock (not the cold lock), so the guardian branch remains. Veto needs at least one live key; if all veto keys are broken or none exist, there is no veto.
5. **Unrestricted destination.** The chain does not check where guardians move the coin. New locks must use algorithms that did not exist at deposit, so they cannot be fixed in advance. This is where the trust lies.

The wallet template is `main = [HOT, COLD, MIGRATE, GUARDIAN]`, `cold = [COLD, GUARDIAN]`, so the guardian branch survives migration and cancellation. The trigger list defaults to every algorithm in the lock, including the guardians' own.

### 6.3 Off-chain parts

- **Return tickets.** At deposit, the owner and each guardian share one-time keys $(a, b)$ over $\mathbb{F}_p$ with $p = 2^{521} - 1$. To authorize a move to lock $L'$, the owner splits the message into blocks $m_1, \dots, m_\ell$ (length appended) and sends $\mathit{tag} = b + \sum_{j} m_j a^j \bmod p$. An adversary who has seen at most one valid tag forges another with probability at most $(\ell + 1)/p$ per attempt, regardless of computation. This is a one-time MAC in the universal-hashing tradition of Wegman and Carter [WC81]. Tickets are single use. There is **no** lockout after failures (Section 9, flaw 6).
- **Shares.** The owner's key material is Shamir-shared [Shamir79] over GF(256). Refresh: each guardian deals a sharing of zero and everyone adds it, so all shares change and the secret does not. Committee change: a threshold of old members re-share their shares to the new committee, which combines them with Lagrange coefficients; size and threshold may change. Neither step reconstructs the secret. Both require channels with information-theoretic confidentiality between guardians and real deletion of old shares; the prototype simulates neither.

### 6.4 Claims

Let the owner be offline and the threshold be $t$.

- **G1 (extended horizon).** If (i) fewer than $t$ guardians collude, (ii) each algorithm break becomes public through a canary claim before exploitation, and (iii) at each re-lock the registry still contains at least one unbroken family for guardians to use, then the coin is never stolen and never permanently frozen. Without guardians, (iii) must be replaced by "at least one deposit-time family survives."
- **G2 (still conditional).** If the adversary secretly breaks all families of $t$ guardians' current keys and the owner does not veto within the delay, the coin is stolen. Statement 4 still holds.
- **G3 (information-theoretic parts).** Fewer than $t$ shares from the same epoch reveal nothing about the secret. Impersonating the owner to any guardian succeeds with probability at most $(\ell+1)/p$ per attempt. Both hold against unbounded adversaries.
- **G4 (trust).** $t$ colluding guardians can steal once the trigger holds and no one vetoes. `min_broken` $\ge 1$ confines this window to periods when the deposit-time horizon is already near; `min_broken = 0` leaves it open always.

### 6.5 Known weaknesses of the layer

A secretly broken veto key lets the thief stall honest rescues; each round costs the coin at most one announce fee plus one veto fee, and the stall ends when the veto algorithm is publicly broken (Experiment J5). Guardians' own keys are deposit-time keys until the trigger activates, so each guardian needs at least two families. If all guardian families are broken publicly at once, the branch freezes and the owner is back at Statement 2. Too few guardians online blocks rescue (availability, not safety). Tickets are single use and must be re-issued in person. The destination is unrestricted; only threshold, trigger, delay, veto and off-chain accountability constrain colluders.

---

## 7 Tripwire Vault

### 7.1 Secret break and comparison material

Statement 4 explains why a chain that sees only ordinary signatures and canary claims cannot freeze a coin in advance of a secret break. A forged spend can verify, and the breaker has no duty to claim a bounty. The Tripwire Vault adds three things. Longer random secrets leave many possible preimages of public slot hashes. Observers receive the genuine secrets at selected positions and the real lock tree, giving them a way to present evidence without the credentials required to spend. The by-value fallback destinations and delay on the coin keep a successful objection useful even if all hashes and signatures are compromised.

A tripwire key uses a Lamport-style one-time signature. At each of $N=256$ positions, two independent uniform 64-byte secrets yield two 32-byte public hashes. The signature reveals one secret per position, selected by a bit of a domain-separated message digest. Each real tripwire algorithm takes that digest with its own hash (SHA-256, SHA3-256 or BLAKE2b-256); before a revision made after the Experiment L record, all three used SHA3-256. Before any disclosure, guessing the genuine value at a fixed slot has average probability at most $2^{-256}$ by counting the possible digests. A holder of both values at a watched position can compare the revealed value with the genuine one. An unequal value that verifies gives two distinct preimages of the same public slot. The entropy premise requires fresh independent random bytes for every key. A short seed recoverable from public data would undermine it. [Construction and counting](../formal/E.md#3-counting-lemma-and-probability-space)

### 7.2 Twelve custody rules

An idle wired coin names its current lock root, remaining fallback roots, delay and, optionally, the delay and cool-down of each remaining stage. An announce from `SigAll` requires a live tripwire key and the other required live keys, consumes one idle coin, and creates one pending coin. Its exits are the consensus-created `Finalize`, `Cancel` and `Veto`. A migration can knock off an idle coin with a remaining stage and an active trigger. Frozen coins have no spend path. The Python validator enforces the following rules. [Spend matrix](../formal/T7.md#exhaustive-validate_tx-spend-matrix)

| Rule | Flaw it addresses |
|---|---|
| **1. Fallback roots on the coin.** A veto, cancel or migration uses the next prewritten lock and carries forward its suffix and delay. A knock at the last stage freezes the principal. | A forged lock opening can name a destination controlled by the adversary. An exit that reads the stored fallback bypasses that choice. |
| **2. Three evidence forms, one exit.** The ledger accepts a collision for a recorded public slot, a collision at a level of the accepted lock opening, or equivocation under a recorded tripwire key. The equal-bit equivocation route compares distinct output/commitment tuples naming the same parent. | A fake lock can use the adversary's own key, leaving no genuine-secret comparison at that key. A copied owner signature can also leave every watched slot unchanged. Evidence establishes a checkable inconsistency, and the destination follows the same rule irrespective of who provides it. |
| **3. Exact final outputs in the pending record.** Maturity permits finalization only with the stored output tuple, including amounts, locks and wired fields. | A second preimage of a hash-only output commitment could substitute a recipient at finalization. |
| **4. Delay on the coin.** Maturity is at least the announce height plus the maximum of the branch delay and the stored delay. | A fake opening could otherwise choose a shorter window than the owner provisioned. |
| **5. Ledger serials for wired outputs.** Wired transactions bypass duplicate-txid rejection. Their outputs, including any distinct bounty output, receive ledger serial positions. Relay distinguishes wired transactions by their encoded transactions. | An unrelated transaction with a colliding txid can occupy a hash-based identifier before a veto, cancellation or finalization reaches the chain. |
| **6. Signed spent values on serial inputs.** The signing digest includes the spent `Output` and its lock suite as values. | A reorganization can move a different coin to the same serial. Including its amount, lock and wired fields prevents changed-value replay under the ordinary hash and signature assumptions. |
| **7. Finalization must be fundable.** An announce is rejected if its proposed final outputs exceed its pending balance. | Otherwise a valid announce can consume the idle coin while promising an impossible finalization. |
| **8. A fully signed alternate through the same branch is evidence.** The output/commitment tuple must differ. The verifier checks every key of the committed branch against the alternate message, using the pending announce's signing context and its by-value spent data. The alternate may name the same parent or another serial. | A hot-key forgery can change one position that the observer misses. A tripwire-only check lets a bounded observer assemble a signature from shares after an owner release. Requiring the same serial would discard a fully signed owner record after a reorganization renumbers the coin. |
| **9. A wired cancel needs a live cancel key.** If no cancel key of a wired pending coin is live, the cancel is rejected ("cancel unavailable"). Unwired coins keep the earlier behaviour. | When the cancel algorithm was marked $\mathsf{BROKEN}$, a cancel needed no signature. On a wired coin that sends the principal to the next stage rather than to a cold lock, so any party could knock off every owner spend until the coin froze. Cost: the owner also loses the cancel and relies on observers' evidence. |
| **10. Per-stage delay and cool-down on the coin.** An optional `pace` field lists (delay, rest) for each remaining stage and is part of the signed output. A knock to the next stage uses that stage's delay, and the ledger records the earliest announce height as the knock height plus its rest; earlier announces are rejected ("coin cooling"). Migration is not delayed. The recorded height is ledger state and is not signed. | An adversary who can open everything could walk a coin to freeze in a few blocks. With rests, reaching freeze takes at least the sum of the rests. The rest does not distinguish owner from adversary; the owner waits too. |
| **11. Collisions can be reported on their own.** An inputless, outputless transaction can carry collision claims (algorithm, two values, payee) and commitments. A valid claim for a registered tripwire algorithm marks it $\mathsf{BROKEN}$ at the end of the block, with the usual family cascade. A claim takes the algorithm's pool only if its commitment was recorded at least `claim_wait` blocks earlier (2 by default). | A forger whose announce was confirmed could knock it off first with a second announce (rule 8 evidence), leaving a watcher's slot collision with no transaction to carry it, so the algorithm stayed unmarked. The cryptographic bar for marking is unchanged: anyone could already announce and veto on a coin of their own. |
| **12. Every branch key signs a wired announce.** On a wired coin a `SigAll` announce is admitted only if every key of the branch, live or not, has a valid signature on it ("missing branch signature"); the check is the same predicate as rule 8's fully signed evidence. Live-family counts and the tripwire requirement still use live keys only; a broken key's signature counts toward nothing. A one-time key of the branch already in the used set rejects the announce ("one-time key reused") rather than requiring a second one-time signature. | Once a stage's signature key stopped being live, admission needed only the tripwire signature, and an owner record without the other signature was not evidence. Parties holding many watched positions could assemble a tripwire signature for their own announce and keep the coin (Section 9, flaw 14). A wallet that signs every key closes this only for its own users; the rule makes every accepted announce usable as evidence. Cost: a stage whose one-time signature key is already spent cannot announce. |

An announce fee is capped, as are the protective exit fees. Finalize matches the exact output tuple and pays any difference between the pending balance and that tuple as a fee. The custody theorem tracks the principal's disposition and excludes separate pool bounties and value paid as fees. [Consensus scope](../formal/T7.md#findings-and-scope)

**Standard vault.** The wallet's `standard_vault` (a wallet default, not a consensus rule) has six stages. Each stage's signature algorithm and tripwire hash come from different families among four (lattice, SHA-2, Keccak, BLAKE2); each family touches exactly three stages; each cancel key is a hash-based signature in the tripwire's family. Stages 1–3 use ML-DSA-44 and have no rest; stages 4–6 are hash-only with a longer delay and a rest. The first five stages require two healthy families and migrate when either algorithm is $\mathsf{SUSPECT}$; the last requires one. ML-DSA-87 is not used. On a wired coin every key of the branch signs the announce, live or not, as rule 12 requires, so the owner's record stays usable as fully signed evidence on a stage whose signature key has failed. The command-line wallet builds this vault with `vault-new --standard`; without the option it still builds the earlier single-algorithm default, which one mark can strand. [Table and sizes](../prototype/README.md)

### 7.3 Claims T5–T9

**T5 · Evidence from a forgery.** With an honest by-value ledger, a divergent opening gives a deterministic opening collision to a holder of the real lock. With a genuine opening and a covered live key, if both slots at each of $k$ watched positions are hidden beyond their hashes, the joint probability that the adversary obtains acceptance and passes every comparison is at most $2^{-255k}$ for the real parameters. The bound averages over independent keys and adversary randomness. The factor of two per position comes from seeing both public hashes before choosing the bit. It does not require a hardness assumption.

An owner signature seen in a mempool or an orphaned block exposes one slot per position even when `used_ots` does not prevent the competing announce. Equal message bits let the adversary copy the signature. An owner record whose bits reconstruct correctly, whose parent matches and whose encoded output/commitment tuple differs gives equivocation. If just one bit changes and the other values are copied, a uniform secret subset hits that position with probability $k/N$ conditional on a differing preimage. A full-key holder misses all comparisons on an accepted changed-bit attack with joint probability at most $2N\cdot 2^{-256}$ under the evidence proof's transcript premises. The full key also enables tripwire signing.

Rule 8 gives the holder of a qualifying fully signed owner record evidence for either bit case without any position secrets. It works across serial renumbering when the original signed spent pair, branch, chain ID, suite and version agree with the context reconstructed from the pending record. Every listed branch key must have signed the alternate. A change of version or suite, a different non-serial parent, or a missing signature from a key that was non-live can leave the record unusable. Key reuse on another coin or other exposures can leave publicly usable slots without a qualifying record. An eligible registry break can independently allow a witnessless veto. [Theorem E](../formal/E.md#6-theorem-e-and-corollary-w)

**T6 · Bounded non-interference.** The wallet template requires an independent ML-DSA credential for the genuine branch as well as tripwire. A fabricated divergent opening, slot witness, opening witness or equal-bit equivocation gives a collision in the relevant hashes. For a fully signed alternate, a different branch giving the recorded branch digest yields a collision. On the genuine branch, the changed tuple and, when applicable, changed serial produce a distinct signing preimage. A bounded observer needs a signing-digest collision, a forged independent signature, or a separately released independent signature on that alternate. The claim therefore assumes collision resistance of the relevant hashes, independent-credential unforgeability and one owner-authorized message per tripwire key across coins and histories, including a policy against issuing independent signatures on competing drafts. The serial rule binds value and branch rather than distinguishing two identical-by-value coins configured with the same keys.

The Python wallet template needs no projected-digest premise. A custom tripwire-only Python branch can still need it, since that branch's entire authorization is a tripwire signature. The separate Ethereum entry point has the same limitation. An independently authorized cancellation or timely response to a real break can still knock off an honest announce. Owner finalization requires a valid matching transaction included at or after maturity without an effective knock preceding it. [Bounded-party reduction](../formal/E.md#5-bounded-non-interference-t6)

**T7 · Custody conditional on the watcher window.** W requires the next accepted spend of every non-owner pending instance to be a knock-off strictly before its maturity. In any such trace, a finalization pays the exact tuple of an owner-authorized announce. Other principal moves follow the creation-time fallback chain. Every knock advances or freezes the stage, at most $n$ times for a coin with $n$ stages. An adversary can deny liveness by forcing freeze. Where all stages use the fresh-key coverage in T5, one trace with at least $k$ hidden watched positions per stage loses the evidence premise with probability at most $n\cdot 2^{-255k}$ by a union bound. With hot stages use the bounds or deterministic record conditions above. Inclusion inside the window remains an assumption even when evidence exists. [Evidence-to-W corollary](../formal/E.md#6-theorem-e-and-corollary-w)

**T8 · Exposure through a slot proof.** Secret exploitation risks exposure when an observer has suitable comparison material and the slot proof is included in time. A qualifying included slot collision supplies a registry claim for that recorded algorithm. With registry claims enabled, the block marks it $\mathsf{BROKEN}$. Subsequent announces exclude it as a live key, previously pending announces recording it can be vetoed with no evidence, and idle coins with matching migration branches can be moved by separate transactions. Opening and equivocation evidence do not themselves mark the slot algorithm. Since rule 11 the premise is that a confirmed forged announce showed a non-genuine value at a position some watcher holds: that watcher can report the pair on its own, whoever knocks the pending coin off first. The report still has to be included, and it pays no fee. Equal-bit copies and fake openings mark nothing. Watcher placement can be hidden from the attacker in the experiment model, and actual non-disclosure depends on off-chain operation. T8 supplies neither an exposure rate for arbitrary adversaries nor an automatic sweep of every affected coin. [Experiment L](#810-tripwire-vault-experiment-l) · [Premise under rule 11](../formal/E.md#82-t8-with-rule-11)

**T9 · Stage liveness (paper argument from a source audit, not machine-checked).** On one honest history, an owner announce through a stage's genuine branch finalizes and pays exactly its outputs if: the stage's algorithms stay healthy enough before the announce (both $\mathsf{ACTIVE}$ on a two-family stage; on the last stage the tripwire not $\mathsf{BROKEN}$ and one live key $\mathsf{ACTIVE}$); the tripwire algorithm is not $\mathsf{BROKEN}$ while pending; the signing context is stable and no one-time key of the branch is already spent; no one else signs a cancel; no competing announce is possible (no lock-tree second preimage, and at least one key of the branch, live or not, unforgeable even by a coalition of watchers); no evidence can be built against it (no slot second preimage, no second preimage of the tripwire's own bit hash, no second full signature, no opening second preimage); the owner signs exactly one announce per stage and it is included inside its window after the cool-down; and inclusion and history behave. The argument enumerates every exit of the idle coin, every rejection of the announce and every knock-off of the pending coin. Under one failing family, the standard vault keeps three stages to which these hypotheses can apply. The ledger suite digest (signing digest, lock tree, opening) remains a dependency common to all stages. [Hypotheses and audit](../formal/T9.md#part-b--t9-when-the-owners-spend-on-one-remaining-stage-matures)

**No unfreeze against an all-opening adversary (paper argument; partly a sketch).** Model the adversary as drawing a secret from the posterior given everything public. Then (S1, proved on paper) any procedure whose acceptance depends only on public data and the claimant's own transactions succeeds for that adversary with the same posterior-averaged probability as for the owner; and (S2, proved on paper for one-shot gated procedures) whatever lets watchers object to a forger with probability $q$ lets the adversary object to the owner with probability at least $q$, so the owner gets through with probability at most $1-q$ per attempt. For interactive procedures, or when the watched positions are unknown to the adversary across several rounds, S2 is a sketch. Escapes need material outside the model: a credential not committed on the coin, or a party off the ledger. A rescue that redeems a commitment timestamped before the break [Robinson26] is such an escape where the hash under that commitment has survived; the argument neither covers nor excludes it. S1 is the ownership-layer form of Statement 1. Whether either has been stated before was not searched. [Symmetry argument](../formal/T9.md#part-a--the-symmetry-argument)

### 7.4 Formal status and assumptions

[Tripwire.lean](../formal/Tripwire.lean) machine-checks the deterministic one-lineage transition theorem under W, stage monotonicity, the knock bound and terminality. It also checks that a response budget $r<d$ implies W when the response is included by announce height plus $r$, and gives traces showing why an inclusive budget of $d$ blocks can fail. It proves no probabilistic claim and assumes the abstract ledger transitions. The link to Python is a branch-by-branch source audit. [Model and checked theorems](../formal/T7.md) The Lean file was not changed for rules 9–12. Rules 9, 10 and 12 only remove transitions, report transactions spend no coin, and per-stage delays are covered by taking the model's delay as the shortest stage delay. Cool-downs are not modelled, so no lower bound on the time to freeze is machine-checked. T9 and the symmetry argument have no Lean counterpart. [Lean after rules 9–11](../formal/T7.md#lean-file-after-rules-911)

[E.md](../formal/E.md) proves the finite counting and comparison bounds on paper under an explicit view model. The predicate audit derives evidence availability for fully signed records and checks the bounded-party argument separately. The observer calls the same equivocation predicate as consensus for each record and key index. A candidate that fails the predicate cannot mask a qualifying record. The evidence-to-W corollary needs correct pending-coin observation, one accepted history with controlled exposure, provisioned secrets or an admissible owner record, timely inclusion and an honest by-value ledger. Device theft, watcher-secret leakage, history selection, miner censorship, consensus hashes and proof of work remain outside the claim.

### 7.5 Costs and limits

- **Availability and freeze.** Observers have to stay reachable and provisioned for each stage. A capable adversary can grief an honest announce with a valid second preimage, or exhaust a vault by successive knock-offs. A final-stage knock freezes the coin and the protocol has no unfreeze rule; with rule 10 an adversary needs at least the sum of the stages' rests to get there. A watcher cannot tell from the evidence alone which of two colliding inputs was authentic. A finite suffix limits the number of knocks without ensuring a successful owner spend.
- **Keys, backups and observation.** Each real key uses 32,768 bytes of independent secret data and needs its own backup. A watch position uses 128 bytes of raw secret material. Every stage needs advance provisioning of its real lock and watch values. A comparison veto can disclose a previously hidden genuine value. For hot-key record coverage, the complete signed authorization needs to reach the observer before the deadline. An owner must keep one authorization per key across retries, coins and reorganizations. A record that omits a non-live key fails the fully signed check; since rule 12 such a wired announce is not admitted at all. Device theft supplies real secrets and can bypass detection. An unbounded adversary can consume a victim's key on a different coin and block a genuine announce. Migration requires a qualifying trigger and another stage.
- **Bytes and delay.** The real public key and signature are each 16,384 bytes. A more compact signature format remains unimplemented. A fallback stage adds one lock root, 64 bytes in the default suite. Experiment L measures the wired announce at 39,066 bytes, its pending record at 19,187 bytes and veto shapes between 17,095 and 56,180 bytes. For the six-stage standard vault the coin output is 446 bytes (216 for the earlier three-stage default); the announce is 37,153, 41,317 and 58,003 bytes at stages 1, 4 and 6, the pending coin 17,570, 17,363 and 17,213 bytes, finalize 345 bytes and cancel 8,622, 8,415 and 8,339 bytes. Proof size, capped fees and delay affect timely inclusion. Relay and template priority help under ordinary congestion. Higher-ranked valid exits can exhaust the budget and a miner can omit the response. [Sizes and relay](#810-tripwire-vault-experiment-l)
- **Registry and incentives.** A slot collision is sufficient to mark an algorithm broken. A general preimage attack need not follow from a demonstrated collision, so the reaction is conservative. The payee in a slot-collision veto is unauthenticated and can be replaced in transit or by the miner while the veto still works. Rule 11 adds a commit-then-reveal claim, which protects a claimant whose collision is not public before the commitment is recorded. The watch service publishes the payee-less veto, carrying the same pair, in the same poll as its commitment, so a miner can commit to the pair in the same block; the protection is weaker in that flow (found by reading the code, no test). Report transactions pay no fee and can be starved in a full mempool; commitments are never pruned. The separate Ethereum prototype uses its own commit-then-reveal procedure.
- **Receiving payments and composition.** A recipient must verify the fallback roots and minimum delay as part of the destination delivered to the payer and check the coin actually carries them. Guardian and canary spend branches are excluded on wired coins. A lattice-based tripwire is unimplemented. A proposed short-vector proof would need concrete parameters, a size analysis and a design for partial-watch delegation. [source needed: primary text for the proposed lattice proof-of-forgery application to partial watchers]
- **Deployment boundary.** The by-value model assumes honest custody of chain state, including agreed history and access to full accepted data. It gives no guarantee for header-only clients when commitments fail. The Ethereum prototype's `vetoSecondSignature` checks different parameters for the pending withdrawal's nonce and action under its committed tripwire key. It verifies the tripwire signature only. With position shares, an observer could assemble a signature for a different feasible parameter set whose digest agrees at every unobserved position. A T6 argument for that contract route still needs projected-digest hardness or an equivalent watcher-aided unforgeability assumption. Its toy reproductions and 149 recorded tests are separate implementation evidence. The contract was not changed for rules 9–12. Its `announce` and `coldAnnounce` always verify all three signatures of the respective key set, whatever the registry says, so rule 12's requirement already holds there (read, not tested); its second-signature veto checks the tripwire signature only, as noted above. By a reading of its code (read, not tested), the three problems rules 9–11 address do not arise there: its hot path requires both hot schemes $\mathsf{ACTIVE}$ and otherwise `migrate()` switches the vault to cold-only, while the cold path does not consult the registry; its signature-free cancel only switches to cold-only and consumes no fallback stage; and its registry already accepts a standalone collision with commit-then-reveal (`commitCollision`, `reportCollision`). The contract inherits Ethereum's validation and commitment assumptions. [Contract code](../contracts/src/TripwireVault.sol#L455-L473) · [Contract test record](../contracts/README.md)

---

## 8 Prototype and Evaluation

### 8.1 Setup

The Python research prototype implements both vaults, the algorithm registry, guardian and veto branches, upgrades, hash-suite re-anchoring, issuance with a development fund and a canary pool, and local proof-of-work nodes. A cancel-key watchtower serves the Ratchet Vault. The Tripwire Vault has a separate evidence watcher service.

- **Real primitives:** ML-DSA-44/65/87 and SLH-DSA-SHA2-128s/192s and SLH-DSA-SHAKE-128s/192s/256s [FIPS204, FIPS205] from `pqcrypto` 1.0.0; ECDSA secp256k1 from `cryptography` 51.0.1.
- **Demonstration primitives:** Lamport one-time signatures over BLAKE2b-256 and over 16/24/32-bit truncated SHA-256 ("toy"); GF(256) Shamir.
- **Simulated breaks.** A test-only oracle hands a victim's real-scheme secret key to the adversary. Searches against weakened hashes use toy parameters (Experiments I and L). The real-parameter tripwire cases measure normal behavior and serialized size.
- **Family labels.** Each algorithm carries a family label. The experiments use ML-DSA-87 (label `LATTICE2`) and SLH-DSA-SHAKE-256s as stand-ins for "algorithms added after deposit." Labelling ML-DSA-87 as a separate family is a modelling convention for the experiments; it is not a claim that ML-DSA-87 is independent of ML-DSA-44.
- **Time compression.** Fifty years are compressed into block heights. Delays, maturity and windows are a few blocks.
- **Sample size.** The earlier wallet scenarios typically use 4–6 wallets per policy. L2 uses 200 coins per trial and 30 seeds per coverage setting. These runs exercise rule behavior under specified inputs and attack schedules.
- **Simplifications.** Block weight is 1 unit per byte. The experiments use an in-process ledger. The three-process run uses local HTTP and SQLite (Section 8.9). Both settings lack a fee market. The fee cap $\phi = 10$ is a chain parameter used for announce, cancel, wired veto and the miner's pool-claim cut. Migration also has its branch cap.
- **Environment.** AMD Ryzen 9 5900XT, Python 3.12.2. The Experiment L baseline recorded 192 passing Python tests, 144 core and 48 network. The current Python test record reports 246 passing tests, 197 core and 49 network; it includes 35 tests of rules 9–11 and the standard vault, six attacker-side tests for those rules (Section 9, flaws 11–13), three tests added after the audit (flaws 14 and 15 and the command-line standard vault), and six tests of rule 12, one of which pins the stranded last stage of limitation 31. The separate Ethereum suite reports 149 passing tests. The prototype README records about 3 minutes for A–K and about 7 minutes for L separately. [Python record](../prototype/README.md) · [Contract record](../contracts/README.md)

Three comparison locks are used: *single* (one algorithm), *two-family* (two algorithms, both required to be alive), and *vault* (Section 5.1). Percentages are of initial value; the remainder is fees.

### 8.2 Public breaks (Experiments A to C)

**A. One family (lattice) broken publicly.**

| Lock | Stolen | Frozen | Safe and spendable |
|---|---:|---:|---:|
| Single (lattice) | 49.95% | 50% | 0% |
| Two-family (EC + lattice) | 0% | 100% | 0% |
| Two-family (lattice + hash) | 0% | 100% | 0% |
| Vault | 0% | 0% | 99.9% |

Exposed single-algorithm coins are taken in the same block as the canary claim; the rest freeze. Two-family locks are safe but unspendable, because both families must be alive. Vault coins are pushed into their cold locks by a third party in the next block. A two-family lock with a one-family threshold would remain spendable, but with one line of defence left.

**B. Three families broken in sequence (EC, then lattice, then SHA-2).**

| Lock | Stolen | Frozen | Safe and spendable |
|---|---:|---:|---:|
| Single (EC) | 24.98% | 25% | 49.95% |
| Two-family (EC + lattice) | 0% | 50% | 49.95% |
| Two-family (lattice + hash) | 0% | 50% | 49.95% |
| Vault | 0% | 0% | 99.85% |

Online owners re-locked before each break in every policy. Offline vault coins survived via two third-party migrations. Every break here was announced by a canary.

**C. Fifty years offline.** EC broken at height 10, lattice at 20, SHA-2 family at 30, two new algorithms added at 40, owner returns at 50.

| Owner | Outcome |
|---|---|
| Vault owner | Safe and spendable (999 spent at height 51): SHAKE SLH-DSA and BLAKE2 Lamport in the cold branch were alive; the owner signed with them and re-locked under new algorithms |
| All committed families broken **publicly** | Frozen (1,000) |
| All committed families broken **secretly** | Stolen (999) |

These are the three cases of Statement 2. The returning owner does not benefit from algorithms added while away until re-locking.

### 8.3 Secret breaks, compromise and abuse (Experiments D, F, H)

**D. Secret break of all hot families (no canary claim).**

| Lock | Stolen | Frozen | Safe and spendable |
|---|---:|---:|---:|
| Single | 49.95% | 50% | 0% |
| Two-family | 49.95% | 50% | 0% |
| Vault with tower | 0% | 0% | 99.9% |

The adversary forged announces on 3 exposed vaults; the tower cancelled all 3 within the delay and the coins went to cold locks. Three alarms were recorded; statuses stayed $\mathsf{ACTIVE}$. Three unexposed vaults could not be attacked ("missing live signature"). With the cancel family also secretly broken, 998 units were stolen if the tower missed the window and 998 were saved if it did not. A cancel-key holder could not redirect funds ("wrong destination") or finalize early ("finalize immature"). Without a tower, the secret break wins (confirmed by an independent test). Before the announce-fee cap was added, a miner-adversary forged an announce paying 999 units as fee to itself and the tower saved 1 unit (flaw 4); with the cap ($\phi = 10$) the same attempt is rejected ("announce fee outside cap").

**F. Abuse of migration and cancel.** All 14 abuse attempts were rejected:

| Attempt | Rejection |
|---|---|
| Migrate before trigger | migration trigger inactive |
| Migrate elsewhere | wrong destination |
| Migrate more than input / fee above cap | fee outside cap |
| Extra input / extra output in migration | branch requires exactly one input / output |
| Replay migration | missing input |
| Cancel-key holder changes destination | wrong destination |
| Wrong cancel amount / fee above cap | fee outside cap |
| Extra input / extra output in cancel | branch requires exactly one input / output |
| Cancel without cancel key | missing live signature |
| Replay cancel | missing input |

Under the old alarm rule, an attacker opened 3 vaults, announced and cancelled on each, and paid 6 units in fees in total (3,000 units of principal locked temporarily, then recovered) to raise two algorithms to $\mathsf{SUSPECT}$. A victim whose migration trigger was $\mathsf{SUSPECT}$ was forced into its cold lock (990 units, 10 fee); a victim with trigger $\mathsf{BROKEN}$ was unaffected. Worse, because $\mathsf{SUSPECT}$ algorithms do not count as live families, the same 6 units froze every branch depending only on those two algorithms ("branch frozen" in an independent test). Under the current rule, both algorithms stay $\mathsf{ACTIVE}$, 3 alarms are recorded, and neither victim's migration can be triggered.

**H. Device and backup leaks.**

| Leaked | Single | Two-family | Vault |
|---|---|---|---|
| One family's key | Stolen 99.9% | Safe 100% | Safe 100% |
| Whole hot wallet | Stolen 99.9% | Stolen 99.9% | Safe 99.8% (tower cancelled 4) |
| 2 of 5 backup shares (threshold 3) | Safe | Safe | Safe |
| Everything (hot, cold, cancel) | Stolen | Stolen | **Stolen 99.9%** |

Two shares were checked to be consistent with all 256 values of each secret byte. Key compromise and algorithm failure are separate axes; when all material leaks, no design helps.

### 8.4 Emergency migration and versioning (Experiments E, G)

**E. Mass migration.** Twelve coins were moved per method and real transaction sizes recorded. Capacity figures are **arithmetic extrapolation** from those sizes at 4,000,000 bytes per 600 s, assuming blocks carry only migrations; the population sizes are assumptions, not measurements.

| Method | Measured bytes per tx | Per block | 50 M coins | 100 M coins | 190 M coins |
|---|---:|---:|---:|---:|---:|
| Single-sig EC (reference) | 357 | 11,173 | 31 days | 62 days | 118 days |
| Owner re-signs: EC + lattice | 5,657 | 706 | 492 days | 984 days | 1,869 days (5.1 y) |
| Owner re-signs: lattice + hash | 13,445 | 297 | 1,169 days | 2,338 days | 4,443 days (12.2 y) |
| Vault `MIGRATE` (anyone, no signature) | 378 | 10,582 | 33 days | 66 days | 125 days |

A signature-free, pre-committed migration branch is about 36 times faster than owners re-signing with lattice plus hash signatures, and close to single-sig EC. The cost is deferred, not removed: each later cold spend is about 57.7 KB.

**G. Version conflicts.**

| Case | Result |
|---|---|
| Old node receives a block after an upgrade adding algorithms | Rejected ("unsupported protocol version"); old node stalls (hard-fork behaviour) |
| Two nodes with identical rules process a canary claim | Same state ($\mathsf{BROKEN}$), no fork |
| Deliberately wrong variant without canary rules in genesis | Mutual rejection ("wrong state commitment"): fork |
| Block with the claim is reorganized away | Status returns to $\mathsf{ACTIVE}$; the claim returns to the mempool, is re-mined (height 3), status $\mathsf{BROKEN}$ again |

Response rules must be in consensus from genesis. A reorganization only delays a claim; suppressing it needs sustained majority censorship, which was not simulated. Soft-fork compatibility was not implemented.

### 8.5 Weakened hashes, real brute force (Experiment I)

| Attack | Result |
|---|---|
| 16-bit toy-hash chain: find a different branch with the same lock root | Found after 25,820 attempts in 0.73 s; **999 units stolen** |
| Same attack on toy16 $\|$ SHA3-256 | 262,144 attempts; 1 toy-prefix match, 0 full matches; spend rejected ("invalid Merkle proof") |
| Forge Lamport over 16-bit toy hash | About 200,000 hashes, 0.15 s; 999 stolen |
| Same forgery on toy Lamport AND BLAKE2 Lamport | Toy part forged; spend rejected ("missing live signature"); 1,000 untouched |
| Claim 16-bit canary | 0.13 s; 32-bit algorithm raised to $\mathsf{SUSPECT}$ by the ladder |
| Claim 24-bit canary | 50.15 million hashes, 31.2 s |
| Switch hash suite and re-anchor | Old outputs spend normally under the new suite; tampered re-anchor rejected ("wrong re-anchor") |

Concatenation and signature AND behave as the combiner facts predict, and the ladder signals before the stronger rung falls. Toy hashes are truncated SHA-256 and say nothing about how real hashes might fail. The roughly 240-fold cost increase from 16 to 24 bits matches brute force; it is not a forecast. The number of attempts in the initial attack is random per run; the experiment retries with a fresh key when a target root is unreachable for one key (about 37% of roots for a single key at 16 bits).

### 8.6 Guardian layer (Experiment J)

Committee of 5, threshold 3; each guardian holds ML-DSA-65 and SLH-DSA-SHA2-128s keys; guardian delay 6 blocks; owner veto key SLH-DSA-SHAKE-128s. Timeline: EC broken at 10, lattice at 20, two "future" algorithms (ML-DSA-87, SLH-DSA-SHAKE-256s) added at 25, SHA-2 family at 40, SHAKE family at 44, BLAKE2 Lamport at 48, owner returns at 50.

| Case | Outcome | Detail |
|---|---|---|
| J1 offline 50 years, with guardians | **Safe and spendable (995)** | At height 10 guardians rejected ("guardian trigger inactive"). After the lattice break, 3 guardians moved to future-algorithm keys, announced at 26, finalized at 32. At 50 the owner's own cold branch was frozen; the owner authenticated with return tickets to 3 guardians, who moved the coin to the owner's new lock; spent 995 at 58 |
| J1 control: plain vault, same timeline | Frozen (1,000) | Hot and cold both "branch frozen" |
| J2 impersonate owner | Fails | 1,000 random tags rejected; the real owner's tag then accepted; replayed ticket rejected; valid tag on altered message rejected |
| J3 all 5 collude before trigger | Cannot move | guardian trigger inactive |
| J3 2 collude after trigger | Cannot move | guardian threshold not met |
| J3 3 collude after trigger, owner offline | **Stolen (998)** | Finalized after delay |
| J3 3 collude, owner online | Returned to original lock (998) | Veto |
| J4 3 guardians' both families secretly broken, owner offline | **Stolen (998)** | As J3 |
| J4 same, veto-key holder online | Returned (998) | |
| J5 thief holds veto key, vetoes honest rescue | Stalled 3 rounds, 965 recovered | 11 lost per round (announce 1 + veto at cap 10); after the veto algorithm was publicly broken the veto was rejected ("veto unavailable"); 35 lost in total |
| J6 shares | As designed | 2 shares consistent with all 256 values of each of 32 bytes (8,192 checks); 2 new + 1 old share give a wrong value; re-shared to 4-of-7 the new committee recovers the same secret; 1 old + 3 new give a wrong value |
| J7 alarm freeze, old rule | **Guardian layer permanently disabled** | 3 attacker vaults using the guardians' two algorithms, announce and self-cancel, 6 units of fees; a rescue signed by all 5 guardians then rejected ("guardian threshold not met") |
| J7 same attack, current rule | No effect | Algorithms stay $\mathsf{ACTIVE}$; rescue accepted |

J1 shows the horizon extension of G1 on one timeline. J3 and J4 show the price (G2, G4). J6 exercises the information-theoretic parts, computed in one process, not as a real multi-party protocol.

### 8.7 Sizes and timings

Primitive measurements (medians of single-process serial calls):

| Algorithm | pk B | sig B | keygen ms | sign ms | verify ms |
|---|---:|---:|---:|---:|---:|
| ECDSA secp256k1 | 33 | 70 to 72 | 0.32 | 0.97 | 0.32 |
| ML-DSA-44 | 1,312 | 2,420 | 0.10 | 5.46 | 0.09 |
| ML-DSA-65 | 1,952 | 3,309 | 0.17 | 7.20 | 0.15 |
| ML-DSA-87 | 2,592 | 4,627 | 0.25 | 10.14 | 0.23 |
| SLH-DSA-SHA2-128s | 32 | 7,856 | 32.29 | 248.05 | 0.25 |
| SLH-DSA-SHA2-192s | 48 | 16,224 | 48.18 | 536.75 | 0.47 |
| SLH-DSA-SHAKE-128s | 32 | 7,856 | 97.49 | 750.39 | 0.75 |
| SLH-DSA-SHAKE-192s | 48 | 16,224 | 146.39 | 1,305.52 | 1.02 |
| SLH-DSA-SHAKE-256s | 64 | 29,792 | 93.08 | 1,150.12 | 1.58 |
| Lamport-BLAKE2b | 16,384 | 8,192 | 0.32 | 0.04 | 0.20 |

Transaction measurements:

| Template and path | In to out | Tx bytes | Verify ms | Block-space tx/s | UTXO entry B |
|---|---:|---:|---:|---:|---:|
| Single EC | 1 to 2 | 437 | 0.46 | 15.255 | 193 |
| Single lattice | 1 to 2 | 4,060 | 0.21 | 1.642 | 193 |
| Two-family EC + lattice | 1 to 2 | 4,208 | 0.64 | 1.583 | 193 |
| Two-family lattice + hash | 1 to 2 | 11,994 | 0.51 | 0.555 | 193 |
| Vault cold spend | 1 to 2 | 57,686 | 2.42 | 0.115 | 193 |
| Vault hot announce | 1 to 1 | 12,260 | 0.62 | 0.543 | 193 |
| Vault hot finalize | 1 to 2 | 419 | 0.07 | 15.910 | 468 |

Block-space throughput is computed from 4,000,000 bytes per 600 s and the measured size, ignoring headers and coinbase. A full hot spend is announce plus finalize (12,679 bytes) plus the maturity wait. The numbers describe encoding size and local verification only; real throughput depends on network, storage, block building and miner policy.

### 8.8 Issuance and the canary pool as consensus rules (Experiment K)

Parameters are the prototype's test-network preset: 50 coins per block at the start, a tail of 0.5 coins, 10% of the subsidy to a development fund before the initial halving, 5% to the canary pool. Only the halving period is compressed, from 210,000 blocks to 12; the run covers 9 eras, 108 blocks. There are two canaries, ECDSA (weight 1) and ML-DSA-44 (weight 2). A second node validates every block independently. One coin is $10^8$ units. We report the rules only as consensus behaviour; the numbers carry no economic claim.

| Era | Subsidy per block (coins) | Issued in era | Miner | Dev fund | Canary pool (gross) | Pool unissued remainder (units) | Pool balance at era end, ECDSA / ML-DSA (coins) |
|---|---:|---:|---:|---:|---:|---:|---|
| 1 | 50 | 600 | 510 | 60 | 30 | 12 | 9.99999996 / 19.99999992 |
| 2 | 25 | 300 | 285 | 0 | 15 | 12 | 14.99999988 / 29.99999988 |
| 3 | 12.5 | 150 | 142.5 | 0 | 7.5 | 7 | claimed / 36.0416665 |
| 4 | 6.25 | 75 | 71.25 | 0 | 3.75 | 0 | — / 39.7916665 |
| 5 | 3.125 | 37.5 | 35.625 | 0 | 1.875 | 0 | — / 41.6666665 |
| 6 | 1.5625 | 18.75 | 17.8125 | 0 | 0.9375 | 0 | — / 42.6041665 |
| 7 | 0.78125 | 9.375 | 8.90625 | 0 | 0.46875 | 0 | — / 43.0729165 |
| 8 (tail starts) | 0.5 | 6 | 5.7 | 0 | 0.3 | 0 | — / 43.3729165 |
| 9 | 0.5 | 6 | 5.7 | 0 | 0.3 | 0 | — / 43.6729165 |

| Case | Result |
|---|---|
| Dev fund boundary | Coinbases of blocks 11 and 12 carry a dev-fund output; block 13 does not |
| Forged coinbases at block 5, checked by the second node | Dev-fund output 1 unit too large, dev-fund lock replaced, or dev-fund output omitted (miner keeps it): all rejected ("wrong dev fund output"); miner also takes the pool share: rejected ("wrong coinbase subsidy or canary allocation") |
| Dev-fund output after the dev period (block 13) | Rejected ("wrong coinbase subsidy or canary allocation") |
| ECDSA canary claimed at block 30 | The claim signs only for the canary coin (1 unit). At inclusion consensus creates a bounty coin from the pool balance of 1,604,166,653 units, minus 10 units to the miner (the cap). The claimer receives 1,604,166,644 units in total (about 16.04 coins), the miner 10 more. ECDSA becomes $\mathsf{BROKEN}$ and stops accruing; the ML-DSA pool keeps growing (32.71 coins at the claim, 43.67 at the end) |
| A 2-block fork without the claim reorganizes the claim block away | ECDSA returns to $\mathsf{ACTIVE}$; its pool balance is restored and keeps accruing to 1,645,833,319 units; the bounty coin disappears. The claim returns to the mempool, is re-included at block 32, and the bounty coin is recreated from the balance at that time |
| Same claim included immediately (block 30) vs 2 blocks later (block 32) | Claimer receives 1,604,166,644 vs 1,645,833,310 units: all 41,666,666 units of pool growth during the wait go to the claimer; the miner gets 10 extra units both times. Under the previous rule these 41,666,666 units became miner fees (flaw 7) |
| Supply identity (unspent coins + pool balances = genesis + block subsidies − unissued remainders) | Holds at every height on the main node, the second node and the fork node; final value 120,262,499,971 units; unissued remainders total 31 units |

Halving, tail issuance, the three-way split and the end of dev-fund payments are consensus rules: a block that takes too much or pays too little anywhere is rejected by the peer. A claim takes the canary coin plus the algorithm's whole balance at inclusion (minus the capped cut); the algorithm becomes $\mathsf{BROKEN}$ in the same block and stops accruing, without affecting the other algorithm. The pool ledger is snapshotted per block, so a reorganization restores it and re-inclusion charges it again; no units appeared or vanished in the run. The 31 units of rounding remainder, and any pool share in a block with no eligible canary, are never issued, an intentional small burn that a public rule set should state. The uncompressed schedule (210,000-block halving) was computed by the same rule code and checked number by number in the tests against the project's issuance table: 10,500,000 coins in years 1–4 (1,050,000 to the dev fund, 525,000 to the pool), 20,835,937.5 coins cumulative by year 28, 1,041,796.875 coins to the pool over years 1–28, and a tail of 26,280 coins per year.

What K does not show: only time is compressed; real hash power, a fee market and sustained majority censorship of claims are not simulated. The miner's cut borrows the fee cap (10 units, about $10^{-7}$ coins) while a claim is several kilobytes, so delaying a claim no longer pays, but including it pays very little either; under congestion a claim could wait. The real cap is an open parameter. If several canaries exist for one algorithm, the earliest included claim takes the whole pool and later claimers only their canary coin.

### 8.9 Local three-process network

A script starts three independent node processes (A, B, C) on one machine, each with its own SQLite block store, from one genesis configuration using the test-network preset of Section 8.8 (halving every 210,000 blocks), connected over HTTP on 127.0.0.1 with dynamically chosen ports. Difficulty is fixed (4 in the recorded genesis). The recorded run (`prototype/results/devnet.json`) checked:

| Check | Recorded result |
|---|---|
| Transaction propagation and mining | A payment of 25 units submitted at A was mined by B at height 2 and the same output was seen on C |
| Offline catch-up | C was stopped at height 2 while B kept mining; on restart C replayed its own store to the same tip at height 2, then caught up 4 blocks to height 6 |
| Partition and reorganization | With peers removed, from a common ancestor at height 6, A extended to height 10 and B to 8; on rejoining, all three nodes adopted A's tip at height 10; B orphaned 2 blocks and took 4 replacement blocks |
| Invalid requests | All returned HTTP 400 and left the tip unchanged at height 10: a non-JSON body, a body declaring 33,554,433 bytes (over the 32 MiB limit), a block with insufficient proof of work, and a transaction spending a missing output ("missing input") |
| Full restart | All three nodes restarted with no peers and replayed from their stores to height 10 with the same tip; B's orphaned tip was still retrievable from its store |
| Issuance ledger at height 10 | Dev fund received 5,000,000,000 units; canary pool 2,500,000,000 units; unissued remainder 0; 8 canary algorithms; the same on all nodes and equal to the rule's computation |

This is localhost only. Nodes bind and connect only to 127.0.0.1, peers are set by command-line flags or an API, and there is no peer discovery, authentication or encrypted transport. Difficulty is fixed, there is no fee market, and the mempool is in memory. Genesis contains one canary per algorithm whose secret key was discarded by the genesis generator during this run; this is a "trust the generator" arrangement, acceptable only for a local test, and a public network would need canary keys without a known secret (Section 5.2). The recorded cases show consensus operating across local processes with persistent block storage.

### 8.10 Tripwire Vault (Experiment L)

L uses an oracle for ML-DSA forgery. The tripwire preimages, griefing collisions and identifier collisions are actual searches at 16-bit toy parameters. The three-stage vault has a three-block waiting period. The dataset uses the baseline same-parent, equal-bit equivocation rule. The fully signed rule is covered by separate regression cases below. Real-digest feasibility for selected changed-bit patterns remains unmeasured. The recorded search counts use the earlier message-bit function (SHA3-256 for every tripwire); the bit function was changed after that record and the recorded numbers were not regenerated. [Experiment report](../prototype/results/EXPERIMENTS.md#l-绊线金库共识规则玩具参数真实暴力破解) · [Raw results](../prototype/results/exp_l.json)

| Run | Recorded outcome |
|---|---|
| **L1 · Watch coverage** | Without a watcher, or when the two-position watcher was offline in the initial window, the forged spend finalized at stage 0 and took 998 units. With a watcher holding 1, 2 or 8 positions per stage, all three forgeries were knocked off, three toy algorithms were marked broken, and the coin froze at 994 units. Each of the three announces and three vetoes deducted one unit. |
| **L2 · Exposure before a break becomes public** | 200 coins, 30 seeds per setting, two positions per watched coin, and one attack announce per block. For independent coverage probabilities 1%, 5%, 20% and 50%, mean losses were 79.3, 14.6, 2.5 and 0.47 coins. The corresponding finite-model expectations were 84.9, 18.05, 3.2 and 0.5. After the registry change, this schedule vetoed remaining contested pending spends and migrated idle coins to stage 1 (the second stage). |
| **L3 · Griefing** | Toy second preimages knocked off three honest spends and froze the coin at 994. The searches used 55,855 hash evaluations in total. In the real tripwire-SHA256 control a watcher with all 256 positions saw no comparison evidence, an empty veto was rejected, and the honest spend finalized. The control performed no real-hash collision search. |
| **L5 · Identifier preemption** | The earlier scratch run confirmed 22 colliding transactions, blocked all planned veto and cancel identifiers and allowed theft. The recorded run after serial allocation was introduced also confirmed 22 blockers. Veto passed despite its txid already appearing, the coin advanced, and the adversary's finalize was rejected for a missing input. Separate subcases confirmed that squatting did not stop the owner's wired announce or finalize. The scratch result was carried forward from the earlier implementation. |

L2 compares against a model with independent per-coin watch coverage $p$. With a three-block delay and the assumed schedule, the unbounded-coin expectation before exposure is $(1-p)^2/p$. The finite calculation treats a trial with no watched coin as loss of all 200. At 1% coverage, one recorded seed had no watched coin. A borderline spend can finalize in the same block that a witnessless veto becomes available. The table counts the veto before that finalize in the simulated ordering. The result gives a conditional exposure curve for this schedule, with miner behavior and watcher placement as inputs.

**L4 · Serialized sizes.** The real-parameter example combines tripwire-SHA256 and ML-DSA-44. Sizes are bytes under `codec.encode`.

| Object | Wired or tripwire | Ratchet or ordinary |
|---|---:|---:|
| Public key / secret key / signature | 16,384 / 32,768 / 16,384 | — |
| Announce transaction | 39,066 | 12,260 |
| Pending coin in ledger state | 19,187 | 386 |
| Coin output | 150 | 80 |
| Veto with no evidence / slot collision / equivocation / opening collision | 17,095 / 17,315 / 56,180 / 37,140 | — |

The slot-collision size uses correctly sized placeholders. The empty-witness veto is a size measurement and failed admission in that real-parameter control. The recorded equivocation size is for the baseline witness. The four sizes give wire and state costs, not a throughput estimate.

**Watcher service and exit priority.** The service reads watch files and optional owner files recorded before broadcast, follows the greatest cumulative work from configured HTTP nodes, and rewinds to the common ancestor on reorganization. SQLite holds checkpoints and queued vetoes. The service retries submissions and continues on each new tip while the pending coin remains active, including after maturity when it records an overdue response. HTTP acceptance means relay received a transaction. Accepted blocks determine inclusion. The README reports a local three-node owner payment in which the observer received the owner record and issued no veto. [Watcher service](../prototype/README.md#tripwire-vault-and-watcher)

The default mempool exit budget is the minimum of 256 KiB, the block-weight limit, and one quarter of mempool capacity. Exits bypass the minimum fee-rate requirement and can displace ordinary traffic. For one input the order is veto, cancel, then other exits, with arrival breaking same-class ties. Under budget pressure exits for different coins rank by class and then value of the spent coin. An incoming exit displaces only strictly lower-ranked entries, from lowest upward. The block template gives ranked exits up to one quarter of block weight, then uses fee-rate ordering. Accepted exits are journaled and revalidated after restart. Announces compete at their actual fee rate, with the admission requirement capped by the consensus announce-fee cap. Valid higher-ranked exits can crowd out a response. Miners retain discretion over block contents. [Exit policy](../prototype/README.md#tripwire-vault-and-watcher)

**Recorded checks of Rule 8.** In the baseline one-bit toy reproduction, an observer with the other 15 of 16 positions and the owner's announce could not object, and the forged withdrawal finalized. Current regression cases check that the fully signed owner record supplies evidence, that fabricated or incomplete alternate witnesses fail, that a watcher-assembled tripwire signature fails without the independent signature, and that the owner record works after same-context serial renumbering. The watcher-assembly control does not break a primitive. These are separate from the Experiment L dataset and its size measurements. In the separate Ethereum toy reproduction, the original three vetoes reverted and the withdrawal finalized to the attacker. That contract now accepts a second tripwire signature, with the bounded-party limitation in Section 7.5. [Python checks](../prototype/tests/test_coordinator_review_tripwire.py#L386-L545) · [Contract record](../contracts/README.md)

---

## 9 Lessons from Rule Flaws

This section records fifteen flaws. Seven came from building the Ratchet Vault, guardian layer and issuance rules. Three came from reviewing and testing the Tripwire Vault's hot-key evidence path, three more from tests that left a coin unspendable, or a break hidden, without attacking the coin itself, and two from a source audit of those repairs.

1. **Threshold zero became anyone-can-spend.** `min_live_families = 0` was accepted. When every key's algorithm became $\mathsf{BROKEN}$, no signature was required, so anyone could spend the branch to any destination. *Fix:* the threshold must be at least 1; a branch with no healthy family freezes. The only signature-free paths left are those with a fixed destination (`CANCEL` with all keys broken, `MIGRATE`, `FINALIZE`). *Lesson:* when a required signer set can shrink, define what happens at empty, and make it "frozen" unless the destination is fixed.
2. **One-time-key reuse froze funds.** Consensus rejected any second use of a Lamport key. A second payment to the same cold lock was therefore permanently unspendable. *Fix:* a used one-time key is treated like a key of a broken algorithm: no longer required, not counted. Security degrades to the remaining components. *Lesson:* state-based rejections in an AND policy should degrade the policy, not freeze the coin.
3. **The transaction id was witness-malleable.** AND composition gives EUF-CMA, not SUF-CMA, so third parties can re-randomize signatures. A txid that hashed witnesses let them change ids. *Fix:* the txid is computed with all witnesses stripped; a separate wtxid over the full encoding is committed in the block's transaction Merkle root. A test confirms that re-signing changes the wtxid but not the txid. *Lesson:* a known requirement (from Bitcoin's history), easy to forget when the signature layer is new. A residual case remains (Section 11).
4. **The announce fee was uncapped.** A miner who secretly broke the hot families forged an announce whose single output was 1 unit, paying 999 units to itself as fee; the tower's cancel saved 1. *Fix:* announce fees share the cap $\phi$ with cancel and migration. *Lesson:* any transaction type that can be initiated without full authorization must have a hard cap on the value it can move, including as fee.
5. **Alarms allowed a cheap global freeze.** Under the original rule, three cancels on the same algorithm set raised it to $\mathsf{SUSPECT}$. An attacker could cancel its own announces for 6 units of fees, and because status never goes back and $\mathsf{SUSPECT}$ families do not count as live, every branch depending only on those algorithms, including other users' hot branches and guardians' approvals, was frozen permanently (F, J7). *Fix:* ordinary alarms are recorded only. The Tripwire Vault separately admits a slot collision as a registry claim (Section 7.3). *Lesson:* consensus state should move only on evidence that is expensive to fake. This matches the known incompatibility between permissionless recovery and griefing resistance in vaults [Gunasekaran26].
6. **Authentication lockout was a denial of service.** The initial guardian design rejected an owner after several failed tags. Anyone could send five garbage tags and lock the owner out. It bought nothing: $q$ attempts succeed with probability about $q(\ell+1)/p$ with $p \approx 2^{521}$. *Fix:* no lockout. *Lesson:* rate limits that protect a computationally bounded check can be harmful around an information-theoretic one.
7. **The canary bounty was fixed at signing time.** In the initial issuance implementation a claim transaction wrote the pool balance at signing time as its amount. Pool growth while the claim waited for inclusion became miner fees, so a miner gained by delaying or censoring claims: in Experiment K, 2 blocks of delay was worth 41,666,666 units. *Fix:* consensus computes the payout when the claim is included, from the balance at that moment, and the miner receives a cut capped at $\phi$; with the fix, the same 2-block delay gave the claimer all 41,666,666 units and the miner 10 units either way. *Lesson:* any amount that depends on chain state should be computed by consensus at inclusion, not frozen into a signed transaction, or the gap becomes an incentive for whoever controls inclusion.
8. **One changed position evaded sparse watch coverage.** After the owner's signature became public, the adversary could reuse all but one shown value. Equal-bit evidence failed even with the owner record. *Fix:* allow a separately signed alternate. *Lesson:* publication changes what a forgery has to reveal.
9. **A two-tripwire-signature rule gave watchers veto power against honest spends.** A watcher used its shares and publicly revealed slots to assemble an alternate signature. *Fix:* verify every key of the same branch, including the independent credential in the wallet template. *Lesson:* a second tripwire signature alone does not establish independent authorization.
10. **Serial renumbering discarded an owner record.** The same by-value coin acquired a different serial after reorganization. *Fix:* retain the alternate's own serial in its message and verify with the pending record's by-value pair and signing context. *Lesson:* serials give ledger positions, while the signed fields define which records can be compared. The observer now checks each candidate with the ledger predicate before accepting it. [Rule 8](#72-twelve-custody-rules) · [Recorded checks](../prototype/tests/test_coordinator_review_tripwire.py#L386-L545)
11. **One mark on a shared signature algorithm stranded a vault.** The default vault used ML-DSA-44 on every stage and required two healthy families. One $\mathsf{BROKEN}$ mark let anyone walk the coin to its last stage, where nothing could move it; a mark on another lattice algorithm left it stuck where it stood. *Fix:* a wallet vault that spreads four families so that each touches three stages, migrates on $\mathsf{SUSPECT}$, and requires one family on the last stage. The command-line wallet still builds the old default. *Lesson:* "two families" counts healthy families at spend time, so the family table matters as much as the threshold.
12. **A broken cancel algorithm made cancels free.** A cancel with no live key needed no signature, which on a wired coin burns one of the owner's stages. *Fix:* rule 9. *Lesson:* a fallback that was safe when it pointed to a cold lock is not safe when it consumes a limited suffix.
13. **A forger could withdraw its exposure.** By knocking off its own confirmed forgery with a second announce, the forger left the watcher's collision with no transaction to carry it. *Fix:* rule 11. *Lesson:* evidence that a primitive is broken should have its own transaction, not ride on the spend it refutes. [Rules 9–11](#72-twelve-custody-rules) · [Tests](../prototype/tests/test_freeze_rules.py)
14. **A last stage running on the tripwire alone let watchers steal.** Once the last stage's signature key was not live, admission needed only the tripwire signature and the wallet signed only live keys. Parties holding many watched positions could assemble a tripwire signature for their own announce from the owner's revealed values and their own, and no evidence route applied: every shown value was genuine, the bits differed, and the owner's record lacked a branch signature. Found by reading the code, then reproduced on toy parameters (a watcher holding 15 of 16 positions took the coin). *Fix:* on wired coins the wallet signs with every branch key, live or not, so the owner's record qualifies as fully signed evidence and the assembled announce is knocked off; on the last stage the coin freezes. That first fix was wallet behaviour; rule 12 then made it a ledger requirement, so a wallet that signs live keys only gets its announce rejected instead of reopening the hole, and a party that cannot forge the dead key cannot announce at all. *Lesson:* a key that no longer counts for admission can still be needed for evidence, and what evidence needs should be enforced where the evidence is checked.
15. **One hash family reached every stage through the message bits.** All three real tripwire algorithms took their message bits with SHA3-256, and equal bits knock an announce off with no signature, so the family table understated Keccak. Found by reading the code. *Fix:* each algorithm takes its bits with its own hash. *Lesson:* a family table has to count every hash a predicate evaluates, not only the named primitives.

A related configuration gap, not counted as a rule flaw: the command-line wallet could build only the single-algorithm default, which flaw 11 strands; it now offers `--standard`, and the default remains. [T9 findings](../formal/T9.md#part-c--findings-in-rules-911-and-the-standard-vault)

Experiment J5 shows a further issue that is not fixed: repeated announce and veto drains the coin by at most two fee caps per round (Section 11).

---

## 10 Related Work

The table maps Detent's components to the closest prior art documented in the repository searches. Reading levels range from full text to bibliographic records and summaries. For the Tripwire Vault, the claims below use the [initial search](../research_notes/查新/04_绊线查新.md) and the [2026-12-05 follow-up](../research_notes/查新/06_盲区补查.md).

| Mechanism in Detent | Closest prior art | What we add, if anything |
|---|---|---|
| Offline-horizon bound (Statement 2) | Standard indistinguishability argument; signature lifting for procrastinators [SW23]; long-term security [MQU06, Berger23]; commit-delay-reveal [Stewart18, IKS20]; hidden fallback key [Chaum21]; Fawkescoin [BM14]; pre-emptive commit/reveal [Wandersleb25]; commit/reveal as a soft fork that activates on an on-chain proof of a quantum computer [Dryja25]; a timestamped commitment to a proof of key control, made before the break and redeemed with a post-quantum proof after legacy keys are sunset [Robinson26] | A statement over arbitrary upgrade rules and its consequence for migration design. Method not new |
| Integrity renewable by anyone, authorization not (Statement 3) | Timestamp renewal [BHS93, GDB16, ePrint-2017/754, BuchmannEtAl19, PROPYLA]; BIP-361 relies on holder knowledge for rescue [BIP361] | Applied to ledger hash-suite switching |
| Canary bounty whose claim disables a primitive and activates a backup | Drake 2018, including funding from protocol issuance [Drake18]; on-chain-triggered succession to a pre-written rule set, with on-chain canary rewards [Geminis]; quantum canary with countdown [SW23]; contract-level canary flag [ChenZhang22]; hash-collision bounties without consensus effect [Todd13] (the SHA-1 address was spent on 2017-02-23; the others were unspent as of 2026-12-05); canary kill switch proposed in replies to [Buterin24]; canary fund proposal reported in [BitMEX26]; a weak-curve bounty ceremony as a public canary target [Aronesty26]; a spend of an output whose key nobody knows, used as a proof of a quantum computer that switches rules on [Dryja25] | Three-state monotone registry; only objective evidence moves it; interface to pre-committed migration of existing coins; payout computed at inclusion (flaw 7); prototype measurements |
| Graded (ladder) canaries | Graded bounties per additional bit in a reply to [Drake18]; escalating key sizes [ChenZhang22]; a "ladder of canaries" in which weak canaries trigger long-delay and strong canaries short-delay transitions [Geminis]; a reply in the [Aronesty26] thread notes that secp160k1/192k1/224k1/256k1 have similar properties | None in concept. The prototype wires lower rungs to raise a stronger instance to $\mathsf{SUSPECT}$ via a guard relation and exercises it with toy hashes (Experiment I) |
| Canary keys without a known secret | QCAP for elliptic curves [QCAP]; weakened canary instances derived from a public seed [Geminis] | None in concept. An implementation for the prototype's algorithms, with the lattice key-recovery gap stated (Section 5.2); in the relayed reading of Geminis we found no discussion of that gap, and we have not checked other prior work for it |
| Pre-committed, permissionless migration | Canary-triggered fallback [Drake18] combined with covenant vaults [MES16, BIP345, BIP119, BIP443]; claimable bare UTXOs with challenge [SW23]; poison-pill [Wandersleb25]; rule succession that leaves existing coins under their old keys [Geminis] | Combination with fee cap and the Corollary 2b bound; size and throughput measurement |
| Delayed spend with cancel to a fixed lock | Covenant vaults [MES16, BIP345] | Cancel credential from a different family; announce-fee cap (flaw 4) |
| Alarm forgery, objective-evidence-only state | Griefing vs permissionless recovery in vaults [Gunasekaran26]; doubts about canary practicality in an early [Drake18] reply; alert suppression [ResilientAlerting]; deposits that deter theft attempts on leaked UTXOs [SW23] | A concrete instance (6 units freezes a family) |
| AND of signature families | Composite signatures [RFC10073, Mothma]; robust combiners as general background [Harnik05]; hash combiners [Pietrzak, BonehBoyen06] | AND across post-quantum families; live-family counting |
| Hash-only last-resort path | Mochimo WOTS+, CKB SPHINCS+ (FIPS 205) lock, Solana Winternitz vault [Mochimo, CKB, SolanaWV] | Several hash families with independent entropy, used as fallback only |
| Guardian layer | Social recovery [Buterin21]; proactive secret sharing [HJKY95, OY91]; dynamic committees [CHURP]; long-term confidential storage [LINCOS]; proactive sharing without erasures using quantum computation [CKSW26]; PQ threshold-secret-sharing wallet [arXiv-2308.07309]; key-recovery SoK, which has one section on post-quantum migration and reports no complete migration playbook, without comparing migration mechanisms [SoK-AFT26]; deposit-time fallback [Chaum21] | The specific combination: guardians powerless until an objective break proof, then re-locking an absent owner's coin under post-deposit algorithms, with delay and owner veto. Not found in a limited search (the last two thirds of [SoK-AFT26] were not read) |
| One-time MAC for owner return | Universal-hash authentication [WC81] | None |
| Non-spending participant proves forgery through collision evidence | **Close prior art.** Pfitzmann–Waidner `2.2.3 gives an independent proof role to a risk bearer with a trapdoor [PW91]. The designated recipient participates in the proof with the signer in Ismail–Hasan ``2–3 [IH07]. Kiktenko et al. ``3–5 use a signer-supplied collision for Lamport and W-OTS+ [KKBF21]. The follow-up records full texts for these sources. | The vault observer's particular combination of preprovisioned position shares and evidence-only authority is a protocol role. |
| Colliding opening cancels a spend | **Same idea.** Kiktenko–Kudinov–Fedorov ``3–4.2 use a second public-key opening to a P2PKH hash, a proof transaction and a waiting period to void the outputs of the disputed spend and freeze the funds [KKF19]. The follow-up records the arXiv v2 full text. | The vault applies collision vetoes to Merkle lock openings and uses the coin's original by-value fallback. |
| A second statement under a one-time key as publicly usable evidence (rule 8) | Slashing covenants: a Lamport signature pins one encoding of a signature on the spender, and anyone who shows that it disagrees with the encoding the spender had verified can burn the spender's stake [Heilman24] | There the proof punishes a misbehaving owner and every primitive is assumed intact. Here it is used against a forger, and the coin goes to the owner's pre-written fallback |
| Composed custody theorem T7 | The reviewed sources include collision-based reversal, delayed vaults and simultaneous signature and hash failure. | We did not find T7's composed custody statement in the listed sources. Lean checks the composition under W. Evidence availability and inclusion carry the hypotheses in Section 7. |

The Tripwire Vault is a machine-checked composition of known components, with the rules that make the composed claim hold. The comparison is limited to the texts and sections recorded in the notes. The follow-up screened 18 deduplicated forward-citation candidates for the 2019 wallet paper from OpenAlex and Semantic Scholar. Google Scholar was unavailable. Several historical texts were inaccessible or only partially read, and the search did not exhaust non-English archives, unindexed work or the lattice literature. The source-level findings about closely related mechanisms and the search result for T7 are the scope of the comparison. [Reading levels and search limits](../research_notes/查新/06_盲区补查.md#尚未核到)

**Geminis.** The closest prior design we found for the canary part is Geminis (cristiandkzk; a design note in a public repository and a reply in the [Drake18] thread, 2026-08/09) [Geminis]. A chain switches its own rule set, including its signature primitive, when an on-chain trigger fires, following succession rules written in advance, without a vote or hard fork; the trigger reads only on-chain state and passes through trigger, lock-in after finality, and activation after a delay. It contains, before this paper, graded ("ladder") canaries, canary instances derived from a public seed so that no one privately holds an exploit, on-chain rewards per canary (amount and funding source not specified), and the admission that a complete secret break leaves no observable trace. It does not have: any treatment of existing coins (succession reassigns nothing, so old objects and old keys stay valid and a new signature format is added); per-coin pre-committed migration, vault delay or cancel; guardians or social recovery (explicitly excluded); separate treatment of offline owners; or an implementation (its README states that nothing is built; it reports benchmarks and a replay of Ethereum history, but no network or test network). Mandatory multi-family signatures appear only as a candidate mitigation for large dormant funds, marked as not yet adoptable. Our knowledge of Geminis comes from a relayed reading (a retrieval agent's summary) of its README, its paper and the forum reply, not from a line-by-line reading, and we did not inspect its code. The differences we can claim are therefore limited to (1) connecting canary status to moving existing coins to a cold lock fixed at deposit, including for offline owners, and (2) a running prototype with measured costs and failure modes.

**Bitcoin proposals.** BIP-360 (P2MR) disables the key-path spend for the benefit of quantum resistance, so that no public key is exposed in the output, addressing long-exposure attacks [BIP360]; our Merkle-only lock root follows the same idea. BIP-361 phases out legacy signatures at fixed heights and relies on holder knowledge for rescue [BIP361]. Detent's triggers are objective evidence rather than fixed heights, and its migration destination is fixed by the owner. The vault, canary and migration branches could be expressed as script-level proposals, but we have not written them.

**Consensus.** We keep proof of work because its history depends only on hashes. Prior work shows that, with classical honest parties, the Bitcoin backbone retains its settlement guarantee against a quantum adversary whose quantum queries are bounded (a quantum analogue of the honest-majority assumption), with the same settlement time as in the classical case [Cojocaru-backbone]. We did not study this further.

---

## 11 Limitations and Open Problems

**Fundamental.**

1. **Secret break of all committed families.** A Ratchet Vault's cold branch can be stolen once every required family is broken secretly (Statement 4). A wired coin trades recoverability for the conditional custody guarantee in Section 7.
2. **Hash-family independence is an assumption.** No theorem says that breaking SHA-2 does not help against Keccak or BLAKE2. A generic method for inverting hashes would defeat every cold branch at once.
3. **The horizon is an upper bound.** An owner returning after decades faces deposit-time cryptography until re-locking. Without guardians, nothing improves this (Corollary 2b).
4. **Statement 1 applies to guardians.** The guardian layer's on-chain authorization is computational.

**Canaries.**

5. **Non-claiming adversaries.** A canary gives no signal against an adversary who prefers secret exploitation. The bounty cannot exceed what is stealable.
6. **Ladder validity.** New methods may break full parameters while reduced parameters still hold.
7. **Canary keys without known secret.** Open for lattice signatures: hash-derived keys cover forgery without a key but not key recovery (Section 5.2), and that analysis has not been reviewed by a cryptographer. Hash-derived keys currently have prototype support; the experiments use oracle-held key pairs and the local network used keys whose secrets the generator discarded, which requires trusting the generator.
8. **Reorganizations** can temporarily undo $\mathsf{BROKEN}$ (Experiments G and K). Sustained majority censorship of claims was not modelled.
9. **No consensus-level alarm.** After fix 5, how to make an alarm consensus-effective yet expensive to forge is open.
10. **Claim inclusion incentive.** After fix 7 the miner's cut of a claim is capped at $\phi$ (10 units) while a claim is several kilobytes. Delay is no longer rewarded, but inclusion is barely rewarded; the real cap is an open parameter.

**Vault mechanics.**

11. **Delay is inconvenient.** An unwired Ratchet Vault can use $D=0$, reducing the hot path to a two-family AND lock. A wired coin requires a nonzero delay.
12. **Cancel-key compromise** lets an attacker cancel every legitimate spend (denial of service, no theft).
13. **Exposure after cold spends.** Unrevealed branches are hidden only by the hash. A spent cold branch is exposed forever, so the owner must move to a new lock.
14. **Post-migration congestion.** After mass migration each cold spend is about 57.7 KB. Experiment E moves the cost, it does not remove it.
15. **Node cost.** 64-byte identifiers and three-family signatures raise full-node costs, which works against decentralization.
16. **Residual txid malleability.** The txid covers the Merkle path but signatures do not. If a lock contains two identical branches, switching the path changes the txid.
17. **Fee cap.** The cap is one chain parameter; a real system should let the owner set it per lock.
18. **Two-family locks without a deeper branch freeze** after one family falls (Experiment A); a cold branch is needed.

**Guardian layer.**

19. **Collusion.** A threshold of guardians can steal once the trigger holds and no one vetoes (J3).
20. **Veto griefing loop.** Repeated announce and veto drains at most two fee caps per round (11 units per round in J5). A protocol-level rate limit would need extra per-coin state; it is not implemented.
21. **Channels and deletion.** Information-theoretic share secrecy needs information-theoretic channels and real deletion. The prototype simulates neither; refresh and committee change run in one process.
22. **Availability and tickets.** Rescue needs a threshold online; tickets are single use and must be re-issued in person.

**Engineering.**

23. **Localhost network only, no fee market.** The network layer (Section 8.9) binds to 127.0.0.1 with fixed difficulty and no peer discovery, authentication or encrypted transport. Throughput figures reflect byte sizes and local verification only.
24. **No soft-fork compatibility.** Upgrades behave as hard forks in the prototype.
25. **No witness discount**; weight is one unit per byte.
26. **Rules need external audit.** Section 9 records fifteen flaws. Some tests and the code they exercise were written by the same parties.
27. **Scope of measurements.** Earlier wallet scenarios use 4 to 6 wallets per policy. The L2 exposure runs use a toy hash, independent coverage and a fixed mining schedule. Their rates pertain to that model.

**Tripwire Vault.**

28. **Evidence and inclusion.** A watcher with a few positions needs hidden target slots or a qualifying comparison record. An owner record can fail to qualify after a context change or if it lacks a listed branch-key signature. A custom tripwire-only Python branch and the Ethereum second-signature veto still need a bounded-attacker premise for delegates with position shares. Service availability, correct pending lookup and inclusion strictly before maturity are separate obligations.
29. **Permanent freeze and shared-key denial of service.** Every stage can be exhausted. The terminal state has no exit. Activity on another coin can consume a one-time key globally. Principal custody excludes the fees and separate bounty. The registry path does not remove censorship or contention in the exit queue.
30. **Ledger and deployment boundary.** By-value honest history, access to accepted data and confidential watcher and owner secrets are premises. Reorganizations can restore keys in ledger state while leaving their signatures public. Consensus hashes, proof of work, third-party-chain validation and recovery from device theft remain outside the theorem.
31. **Freeze, the standard vault and rules 9–12.** The three roads to an unspendable coin found in testing are addressed: a single mark no longer strands the standard vault (the command-line default still can be stranded), a broken cancel algorithm no longer allows free cancels (rule 9, at the cost of the owner's own cancel), and a forger can no longer withdraw its exposure (rule 11). What remains: an adversary able to open every committed value can still drive the coin to freeze, now over at least the sum of the rests, and the symmetry argument indicates that no unfreeze rule helps against it (paper argument, partly a sketch, prior statements not searched). Two issues found by reading the code were then fixed (flaws 14 and 15). On the standard vault's last stage, watchers holding only positions can no longer announce once the signature key fails (rule 12); a party that can forge every key of the branch, the failed one included, can still announce and is knocked off by the owner's record, freezing the coin, provided the record reaches the chain before maturity. Rule 12 adds a limit: a stage whose one-time signature key is already spent, through the owner's reuse of the key in another lock or a forger burning it on a coin of its own, cannot announce; it can still migrate when triggered, but the standard vault's last stage has no migration and its signature key is one-time, so the coin can be stuck there with no spend path and no freeze flag. Each tripwire now takes its message bits with its own hash; the ledger suite digest remains common to all stages. Custom locks with only a tripwire key keep the limitation of item 28. Still open: report transactions pay no fee, commitments are never pruned, and the watch service's own flow exposes the bounty to front-running. [T9 and findings](../formal/T9.md)

---

## References

- [PW91] Birgit Pfitzmann, Michael Waidner. *Signatures dont des falsifications sont prouvables, et leur application / Fail-stop Signatures and their Application*. 1991. Full author-text transcription and bibliographic record checked in note 06. [Author text](https://www.academia.edu/18706733/Signatures_dont_des_falsifications_sont_prouvables_et_leur_application) · [KIT record](https://publikationen.bibliothek.kit.edu/244591)
- [IH07] Eddie Shahril Ismail, Yahya Abu Hasan. *Fail-Stop Designated Recipient Signature Scheme and its Applications*. Matematika, 2007. Full text recorded in note 06. [Article](https://matematika.utm.my/index.php/matematika/article/download/384/377)
- [KKBF21] E. O. Kiktenko, M. A. Kudinov, A. A. Bulychev, A. K. Fedorov. *Proof-of-forgery for hash-based signatures*. 2019 preprint, 2021 revision and SECRYPT. Full arXiv v2 text recorded in note 06. [Article](https://arxiv.org/pdf/1905.12993)
- [KKF19] E. O. Kiktenko, M. A. Kudinov, A. K. Fedorov. *Detecting brute-force attacks on cryptocurrency wallets*. BIS Workshops, LNBIP 373, 2019. Full arXiv v2 text recorded in note 06. [Article](https://arxiv.org/pdf/1904.06943) · [Publisher record](https://link.springer.com/chapter/10.1007/978-3-030-36691-9_20)

All entries were checked on 2026-12-05 by fetching public pages with a tool that returns a model-made summary, not raw text; short quotations in the body are as relayed by that tool. Unmarked entries had their bibliographic data and the cited statement confirmed from a fetched primary page (the page itself, or the standard, post or repository cited). Bracketed markers say exactly what was not confirmed: **[abstract page only; full text not read]** means the primary page with title, authors and abstract was fetched but not the paper; **[bibliographic data from search records ...]** or **[... from Crossref ...]** means the primary page could not be fetched and the data come from search results or a metadata registry. No paper has been read in full by the drafter.

- [Anth-HAWK] Anthropic Frontier Red Team. Discovering cryptographic weaknesses with Claude. 2026-07-28 (edited 2026-07-29). https://www.anthropic.com/research/discovering-cryptographic-weaknesses ; linked paper https://anthropic.com/document/hawk_key_recovery.pdf ; code https://github.com/anthropics/cryptography-research-demo [page read; linked paper and code not read]
- [Aronesty26] Erik Aronesty. Weak Quantum Bounty Ceremony. bitcoindev mailing list, 2026-05-30 (replies to 2026-06-05). https://groups.google.com/g/bitcoindev/c/d7o74e-teNo
- [Babbush26] Ryan Babbush, Adam Zalcman, Craig Gidney, Michael Broughton, Tanuj Khattar, Hartmut Neven, Thiago Bergamaschi, Justin Drake, Dan Boneh. Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations. IACR ePrint 2026/625 (2026-03-30, revised 2026-04-15); arXiv 2603.28846. https://eprint.iacr.org/2026/625 [abstract pages only; full text not read]
- [Berger23] Robin Berger, Brandon Broadnax, Michael Klooss, Jeremias Mechler, Jörn Müller-Quade, Astrid Ottenhues, Markus Raiber. Composable Long-Term Security with Rewinding. IACR ePrint 2023/363. https://eprint.iacr.org/2023/363 [abstract page only; full text not read]
- [BHS93] Dave Bayer, Stuart Haber, W. Scott Stornetta. Improving the Efficiency and Reliability of Digital Time-Stamping. In: Sequences II, Springer, 1993. DOI 10.1007/978-1-4613-9323-8_24. [bibliographic data from a Crossref record; pages not obtained; full text not read]
- [BIP119] Jeremy Rubin. BIP 119: CHECKTEMPLATEVERIFY. Status Draft, assigned 2020-01-06. https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki [header read; body not read]
- [BIP345] James O'Beirne, Greg Sanders. BIP 345: OP_VAULT. Status Closed, Proposed-Replacement: 443, assigned 2023-02-03. https://github.com/bitcoin/bips/blob/master/bip-0345.mediawiki [header and the recovery-authorization section read; the rest not read]
- [BIP360] Hunter Beast, Ethan Heilman, Isabel Foxen Duke. BIP 360: Pay-to-Merkle-Root (P2MR). Status Draft, assigned 2024-12-18. https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
- [BIP361] Jameson Lopp, Christian Papathanasiou, Ian Smith, Joe Ross, Steve Vaile, Pierre-Luc Dallaire-Demers. BIP 361: Post Quantum Migration and Legacy Signature Sunset. Status Draft, assigned 2026-02-11. https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki [the fetched header gave the type as "Informational (Layer: Consensus, soft fork)"; re-check on the live page]
- [BIP443] Salvatore Ingala. BIP 443: OP_CHECKCONTRACTVERIFY. Status Draft, assigned 2025-05-08. https://github.com/bitcoin/bips/blob/master/bip-0443.mediawiki [header read; body not read]
- [BitMEX26] Sam Reynolds (edited by Omkar Godbole). Bitcoin devs bet a quantum attacker will play nice with a 'wait and react' plan. CoinDesk, 2026-04-16. https://www.coindesk.com/tech/2026/04/16/bitcoin-devs-float-quantum-tripwire-that-triggers-coin-freeze-only-if-attack-is-proven . Reports a canary proposal by BitMEX Research as a counter-proposal to BIP-361. [secondary source; the BitMEX Research original was not located]
- [BM14] Joseph Bonneau, Andrew Miller. Fawkescoin: A Cryptocurrency without Public-Key Cryptography. In: Security Protocols XXII, LNCS, Springer, 2014, pp. 350–358. DOI 10.1007/978-3-319-12400-1_35. https://link.springer.com/chapter/10.1007/978-3-319-12400-1_35 [bibliographic data from Crossref; abstract from search results; full text not read]. Guy Fawkes protocol: Ross Anderson, Francesco Bergadano, Bruno Crispo, Jong-Hyeon Lee, Charalampos Manifavas, Roger Needham. A New Family of Authentication Protocols. ACM SIGOPS Operating Systems Review, 1998. DOI 10.1145/302350.302353 [bibliographic data from Crossref; full text not read]
- [BonehBoyen06] Dan Boneh, Xavier Boyen. On the Impossibility of Efficiently Combining Collision Resistant Hash Functions. CRYPTO 2006, LNCS 4117, pp. 570–583. DOI 10.1007/11818175_34. https://crypto.stanford.edu/~dabo/abstracts/hashing.html [abstract page only; full text not read]
- [BuchmannEtAl19] Johannes Buchmann, Matthias Geihs, Kay Hamacher, Stefan Katzenbeisser, Sebastian Stammler. Long-term integrity protection of genomic data. EURASIP Journal on Information Security 2019, article 16. DOI 10.1186/s13635-019-0099-x. [bibliographic data from Crossref and Semantic Scholar; abstract from search results; full text not read]
- [Buldas17] Ahto Buldas, Matthias Geihs, Johannes Buchmann. Long-Term Secure Commitments via Extractable-Binding Commitments. ACISP 2017, LNCS 10342, pp. 65–81. DOI 10.1007/978-3-319-60055-0_4. [bibliographic data from Crossref and Semantic Scholar; abstract not obtained; full text not read]
- [Buterin21] Vitalik Buterin's blog (the page carries no byline). Why we need wide adoption of social recovery wallets. 2021-01-11. https://vitalik.eth.limo/general/2021/01/11/recovery.html
- [Buterin24] Vitalik Buterin (vbuterin). How to hard-fork to save most users' funds in a quantum emergency. ethresear.ch, 2024-03-09, with replies; the canary proposals are in replies by ShaiW (2024-03-10) and domothy (2024-03-11), not in the original post. https://ethresear.ch/t/how-to-hard-fork-to-save-most-users-funds-in-a-quantum-emergency/18901
- [Chaum21] David Chaum, Mario Larangeira, Mario Yaksetig, William Carter. W-OTS+ up my Sleeve! A Hidden Secure Fallback for Cryptocurrency Wallets. ACNS 2021, DOI 10.1007/978-3-030-78372-3_8; IACR ePrint 2021/872. https://eprint.iacr.org/2021/872 [abstract page only; full text not read]
- [ChenZhang22] Siyu Chen, Eric Zhang. A cryptographic canary against quantum computers. Dora Research Blog, 2022-12-21. https://dora.ventures/research/2022/12/21/quantum-canary
- [CHURP] Sai Krishna Deepak Maram, Fan Zhang, Lun Wang, Andrew Low, Yupeng Zhang, Ari Juels, Dawn Song. CHURP: Dynamic-Committee Proactive Secret Sharing. ACM CCS 2019, DOI 10.1145/3319535.3363203; IACR ePrint 2019/017. https://eprint.iacr.org/2019/017 [abstract page only; full text not read]
- [CIRG] Cryptography Incident Review Group (CIRG). Initial Assessment of Anthropic's Findings on Lattice Cryptography. 2026-11-30. https://cirg.org/statements/1/
- [CKB] Quantum resistant lock script on CKB, using SPHINCS+ (README: based on NIST FIPS 205). GitHub repository. https://github.com/cryptape/quantum-resistant-lock-script [the fetched page named the nervosnetwork organization as owner; confirm the canonical URL]
- [CKSW26] Alexandru Cojocaru, Aggelos Kiayias, Yu Shen, Petros Wallden. Proactive Secret Sharing without Erasures. IACR ePrint 2026/1072 (2026-05-27, revised 2026-09-12; listed as a minor revision of an ASIACRYPT 2026 paper). https://eprint.iacr.org/2026/1072 [abstract page only; PDF not accessible; full text not read]
- [Cojocaru-backbone] Alexandru Cojocaru, Juan Garay, Aggelos Kiayias, Fang Song, Petros Wallden. Quantum Multi-Solution Bernoulli Search with Applications to Bitcoin's Post-Quantum Security. Quantum 7, 944 (2023); arXiv 2012.15254 (v4, 2023-03-06; earlier versions had a different title). https://arxiv.org/abs/2012.15254 [abstract page only; full text not read]
- [CR90] David Chaum, Sandra Roijakkers. Unconditionally-Secure Digital Signatures. CRYPTO '90, LNCS, pp. 206–214. DOI 10.1007/3-540-38424-3_15. [bibliographic data from Crossref; no abstract or text obtained, so its support for the sentence in Section 3.1 is unconfirmed]
- [Drake18] Justin Drake. Cryptographic canaries and backups. ethresear.ch, 2018-02-26, with replies (kladkogex, 2018-03-01, graded bounties; nate, 2018-03-01, doubts about practicality; cristiandkzk, 2026-09-18, Geminis). https://ethresear.ch/t/cryptographic-canaries-and-backups/1235 [thread read through a fetch-tool summary, not line by line]
- [Dryja25] Tadge Dryja. Post-Quantum commit / reveal Fawkescoin variant as a soft fork. bitcoindev mailing list, 2025-05-28. https://mirror.b10c.me/lists/bitcoindev/cc2f8908-f6fa-45aa-93d7-6f926f9ba627n@googlegroups.com/ [first post read in full through a public mirror; the eleven replies not read]
- [ePrint-2017/754] Ahto Buldas, Matthias Geihs, Johannes Buchmann. Long-Term Secure Time-Stamping using Preimage-Aware Hash Functions. IACR ePrint 2017/754 (revised 2017-08-08). https://eprint.iacr.org/2017/754 [abstract page only; full text not read; a ProvSec 2017 venue appears only in search results]
- [FIPS204] NIST. FIPS 204: Module-Lattice-Based Digital Signature Standard. 2024-08-13. https://csrc.nist.gov/pubs/fips/204/final [landing page read; parameter-set names not checked in the PDF]
- [FIPS205] NIST. FIPS 205: Stateless Hash-Based Digital Signature Standard. 2024-08-13. https://csrc.nist.gov/pubs/fips/205/final ; PDF https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf [landing page read; parameter-set names not checked in the PDF]
- [FormalMath] Anthropic. Repository `anthropics/formal-math`, folder `lattices/` (README: the results were discovered by an internal research Claude model and the formalization was written by AI models; no human authors or dates on the page; four papers, including "Galactic quasi-polynomial quantum algorithms for integral and module lattices", plus a Lean 4 formalization). https://github.com/anthropics/formal-math/tree/main/lattices [README read; papers and Lean code not read]
- [GDB16] Matthias Geihs, Denise Demirel, Johannes Buchmann. A Security Analysis of Techniques for Long-Term Integrity Protection. 14th Annual Conference on Privacy, Security and Trust (PST 2016), IEEE, pp. 449–456. [title and authors from a publication-list page; pages from search results; full text not read]
- [Geminis] Cristian Diaz (cristiandkzk). Geminis: design note (README and "Geminis Paper.md", last commit 2026-09-25), https://github.com/cristiandkzk/Geminis/ ; and post 9 in the [Drake18] thread, 2026-09-18. Unimplemented design. [known through a relayed summary of the README, paper and post; not read line by line; code not inspected]
- [Gunasekaran26] Praneeth Gunasekaran. The Cost of Custody: Security Tradeoffs and Fee Dynamics in Bitcoin Covenant Vaults. Master's thesis, Virginia Tech, 2026-05-27. https://vtechworks.lib.vt.edu/items/1ef965dc-b09e-4720-ac8e-5941ffa5413f [abstract page only; full text not read; a thesis, not a peer-reviewed paper]
- [Harnik05] Danny Harnik, Joe Kilian, Moni Naor, Omer Reingold, Alon Rosen. On Robust Combiners for Oblivious Transfer and Other Primitives. EUROCRYPT 2005, LNCS 3494, pp. 96–113. DOI 10.1007/11426639_6. [bibliographic data from search records; full text not read; cited only as general background on robust combiners]
- [Heilman24] Ethan Heilman. Slashing covenants. bitcoindev mailing list, 2024-11-24. https://mirror.b10c.me/lists/bitcoindev/da040025-3ddd-4333-9c64-b4aab483ebb2n@googlegroups.com/ [read in full as quoted in the 2025-03-24 reply at this address; the author's own later reply not read]
- [HJKY95] Amir Herzberg, Stanislaw Jarecki, Hugo Krawczyk, Moti Yung. Proactive Secret Sharing Or: How to Cope With Perpetual Leakage. CRYPTO '95, LNCS 963, pp. 339–352. DOI 10.1007/3-540-44750-4_27. [title, authors and pages from a publication page; DOI and volume from search results; full text not read]
- [HSZI00] Goichiro Hanaoka, Junji Shikata, Yuliang Zheng, Hideki Imai. Unconditionally Secure Digital Signature Schemes Admitting Transferability. ASIACRYPT 2000, LNCS 1976, pp. 130–142. https://iacr.org/cryptodb/data/paper.php?pubkey=260 [full text not read]
- [IKS20] Dragos Ioan Ilie, William J. Knottenbelt, Iain Stewart. Committing to Quantum Resistance, Better: A Speed-and-Risk-Configurable Defence for Bitcoin against a Fast Quantum Computing Attack. IACR ePrint 2020/187. https://eprint.iacr.org/2020/187 [abstract page only; full text not read]
- [Joint-A] Anthropic and OpenAI. Joint statement from Anthropic and OpenAI on recent advances in cryptography. 2026-12-05. https://www.anthropic.com/news/joint-statement-cryptography
- [Joint-O] OpenAI and Anthropic. Joint statement from OpenAI and Anthropic on recent advances in cryptography. 2026-12-05. https://openai.com/index/joint-statement-recent-advances-cryptography/
- [Joux04] Antoine Joux. Multicollisions in Iterated Hash Functions. Application to Cascaded Constructions. CRYPTO 2004, LNCS 3152, pp. 306–316. DOI 10.1007/978-3-540-28628-8_19. [bibliographic data from search records; full text not read]
- [Lamport79] Leslie Lamport. Constructing Digital Signatures from a One Way Function. Technical Report CSL-98, SRI International Computer Science Laboratory, 1979-10-18. [bibliographic data from search records; full text not read]
- [LINCOS] Johannes Braun, Johannes Buchmann, Denise Demirel, Mikio Fujiwara, Matthias Geihs, Shiho Moriai, Masahide Sasaki, Atsushi Waseda. LINCOS: A Storage System Providing Long-Term Integrity, Authenticity, and Confidentiality. ASIA CCS 2017 (short paper), pp. 461–468, DOI 10.1145/3052973.3053043 [pages and DOI from search results; a separate full-paper record (pp. 1–13, 2016) is at https://www.athene-center.de/en/research/publications/lincos-a-storage-system-providing-long-term-integr-2696 ; which version to cite is undecided; full text not read]
- [MES16] Malte Möser, Ittay Eyal, Emin Gün Sirer. Bitcoin Covenants. In: Financial Cryptography and Data Security, FC 2016 workshops (3rd Workshop on Bitcoin and Blockchain Research), LNCS 9604, pp. 126–141. DOI 10.1007/978-3-662-53357-4_9. https://maltemoeser.de/paper/covenants.pdf [bibliographic data and abstract from search records; PDF not readable; full text not read]
- [Mochimo] Mochimo. src/wots.h, "WOTS+ Public address, Signature, and Verification support", Adequate Systems LLC. https://github.com/mochimodev/mochimo/blob/master/src/wots.h [header file only]
- [Mothma] Simon Josefsson. Mothma: Generic Instantiated PQ/T Hybrid Signatures. draft-josefsson-cfrg-mothma-01, 2026-06-24 (individual Internet-Draft, intended status Informational; not an IETF standard). https://datatracker.ietf.org/doc/draft-josefsson-cfrg-mothma/
- [MQU06] Jörn Müller-Quade, Dominique Unruh. Long-Term Security and Universal Composability. TCC 2007, LNCS 4392, pp. 41–60; J. Cryptology 23 (2010), pp. 594–671, DOI 10.1007/s00145-010-9068-8; IACR ePrint 2006/422. https://eprint.iacr.org/2006/422 [abstract page only; venue details from search results; full text not read]
- [NIST-R3] NIST. Nine Candidates Advance to the Third Round of the Additional Digital Signatures for the PQC Standardization Process. 2026-05-14, updated 2026-07-29 (a footnote records that the HAWK team withdrew on 2026-07-29). https://www.nist.gov/news-events/news/2026/05/nine-candidates-advance-third-round-additional-digital-signatures-pqc
- [NY89] Moni Naor, Moti Yung. Universal One-Way Hash Functions and their Cryptographic Applications. STOC 1989, pp. 33–43. [bibliographic data from search records; full text not read]
- [OY91] Rafail Ostrovsky, Moti Yung. How to Withstand Mobile Virus Attacks (extended abstract). PODC 1991, pp. 51–59. https://web.cs.ucla.edu/~rafail/PUBLIC/05.html [DOI 10.1145/112600.112605 from search results only; full text not read]
- [Pietrzak] Krzysztof Pietrzak. Non-Trivial Black-Box Combiners for Collision-Resistant Hash-Functions don't Exist. IACR ePrint 2006/348. https://eprint.iacr.org/2006/348 [abstract page only; venue and year of formal publication not confirmed; full text not read]
- [PROPYLA] Matthias Geihs, Nikolaos Karvelas, Stefan Katzenbeisser, Johannes Buchmann. PROPYLA: Privacy Preserving Long-Term Secure Storage. SCC@ASIACCS 2018, pp. 39–48; arXiv 1711.09805. https://arxiv.org/abs/1711.09805 [abstract page only; full text not read]
- [QCAP] Ghazaleh Keshavarzkalhori, Roger Sala-Mimó, Jordi Herrera-Joancomartí, Cristina Pérez-Solà. QCAP: A Quantum Canary Address Generation Protocol. IACR ePrint 2026/618 (2026-03-30, revised 2026-04-16). https://eprint.iacr.org/2026/618 [abstract page only; full text not read]
- [ResilientAlerting] Marwa Mouallem, Lorenz Breidenbach, Ittay Eyal, Ari Juels. Resilient Alerting Protocols for Blockchains. arXiv 2602.10892 (v1 2026-02-11, v5 2026-07-14). https://arxiv.org/abs/2602.10892 [abstract page only; full text not read]
- [RFC10073] M. Ounsworth, J. Gray, M. Pala, J. Klaußner, S. Fluhrer. Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure. RFC 10073, Proposed Standard, IETF, 2026-11 (formerly draft-ietf-lamps-pq-composite-sigs). https://www.rfc-editor.org/rfc/rfc10073.html
- [Robinson26] Dan Robinson. PACTs: Protecting Your Bitcoin From a Quantum Sunset. Paradigm, 2026-05-01. https://www.paradigm.xyz/2026/05/pacts-protecting-your-bitcoin-from-a-quantum-sunset [read in full; the similar design by Jeremy Rubin on Delving Bitcoin that it credits was not read]
- [Rompel90] John Rompel. One-Way Functions are Necessary and Sufficient for Secure Signatures. STOC 1990, pp. 387–394. DOI 10.1145/100216.100269. [bibliographic data from search records; full text not read]
- [Schneier] Bruce Schneier. NSA Urging Rapid Transition to Post-Quantum Cryptography. Schneier on Security, 2026-12-03. https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html
- [Shamir79] Adi Shamir. How to Share a Secret. Communications of the ACM 22(11), pp. 612–613, 1979. DOI 10.1145/359168.359176. [bibliographic data from search records; not fetched]
- [SoK-AFT26] Francisco Javier Becerra Sanchez, Antonio Ken Iannillo, Radu State. SoK: Cryptographic Key Recovery for Cryptoasset Custody and Financial Technologies. AFT 2026, LIPIcs vol. 395, article 3, pp. 3:1–3:28. DOI 10.4230/LIPIcs.AFT.2026.3; full version arXiv 2608.07104. [about the opening third of the arXiv HTML read through a summary; the remainder, including references and appendix tables, not read]
- [SolanaWV] Matt Swayne. Solana Takes A Step Toward PQC Era With Quantum-Resistant Vault. The Quantum Insider, 2025-01-04. https://thequantuminsider.com/2025/01/04/solana-takes-a-step-toward-pqc-era-with-quantum-resistant-vault/ [secondary source]
- [SS11] Colleen M. Swanson, Douglas R. Stinson. Unconditionally Secure Signature Schemes Revisited. ICITS 2011; IACR ePrint 2011/104. https://eprint.iacr.org/2011/104 [abstract page only; full text not read]
- [Stewart18] Iain Stewart, Dragos Ilie, Alexei Zamyatin, Sebastian Werner, Mohammad Fadhil Torshizi, William J. Knottenbelt. Committing to quantum resistance: a slow defence for Bitcoin against a fast quantum computing attack. Royal Society Open Science 5(6):180410, 2018-06-20. DOI 10.1098/rsos.180410; IACR ePrint 2018/213. [abstract from ePrint 2018/213; journal details from search results; full text not read]
- [SW23] Or Sattath, Shai Wyborski. Protecting Quantum Procrastinators with Signature Lifting: A Case Study in Cryptocurrencies. arXiv 2303.06754 (v1 2023-03-12, v2 2024-07-23). https://arxiv.org/abs/2303.06754 [read through a fetch-tool summary of the ar5iv HTML; the body of Appendix D.5, part of Section 6 and the last part of the text not seen]
- [Todd13] Peter Todd. REWARD offered for hash collisions for SHA1, SHA256, RIPEMD160 and others. bitcoin-development mailing list, 2013-09-13. https://mirror.b10c.me/lists/bitcoindev/20130913060758.GC4242@savin/ (spend status of the bounty addresses from a block explorer, 2026-12-05; who spent the SHA-1 bounty and how was not verified)
- [Valsorda] Filippo Valsorda. What to Make of the NSA Advisory. 2026-12-02. https://words.filippo.io/nsa-advisory
- [Wandersleb25] Leo Wandersleb. Pre-emptive commit/reveal for quantum-safe migration (poison-pill). bitcoindev mailing list, 2025-06-02. https://groups.google.com/g/bitcoindev/c/oa4nDmlLzN4
- [WC81] Mark N. Wegman, J. Lawrence Carter. New hash functions and their use in authentication and set equality. Journal of Computer and System Sciences 22(3), pp. 265–279, 1981. DOI 10.1016/0022-0000(81)90033-7. [bibliographic data from search records; not fetched; the polynomial-evaluation MAC used in Section 6.3 is usually credited to later work, not yet identified]
- [arXiv-2308.07309] Yathin Kethepalli, Rony Joseph, Sai Raja Vajrala, Jashwanth Vemula, Nenavath Srinivas Naik. Reinforcing Security and Usability of Crypto-Wallet with Post-Quantum Cryptography and Zero-Knowledge Proof. arXiv 2308.07309 (2023). https://arxiv.org/abs/2308.07309 [abstract page only; full text not read]

---

## Appendix A: Rule Summary

This appendix restates the validation rules in `prototype/consensus.py` and `prototype/chain.py`. A.1–A.11 describe the shared and unwired routes. A.12 gives the wired overrides. Quoted strings are rejection reasons. $\phi$ is `cancel_max_fee` (10 in the experiments). A live key uses an algorithm whose status is below $\mathsf{BROKEN}$ and, if one-time, is absent from the global used-key set. A healthy family is the family of a live key whose algorithm is $\mathsf{ACTIVE}$.

**A.1 Encoding, hashing, identifiers.** All consensus objects use one canonical encoding. A hash suite is an ordered tuple of distinct hash functions; a digest is the concatenation of each function applied to the domain-separated encoding (default SHA-256 $\|$ SHA3-256, 64 bytes). Lock roots are Merkle roots over branches with domain `lock`. `txid` = digest of the transaction with all witnesses removed (branch and Merkle path kept). `wtxid` = digest of the full transaction; blocks commit to wtxids. The signed message for input $i$ and algorithm $a$ is `sighash` = digest of (chain id, protocol version, $a$, $i$, all input outpoints, digest of the branch spent by input $i$, all outputs).

**A.2 Every transaction.** Exclude coinbase. Require at least one input and one output, positive integer output values, unique existing inputs and unfrozen input coins. Each branch must be recognized, and its Merkle proof must verify under the coin's lock suite. A registered canary outpoint requires the corresponding branch. The announce commitment must be present exactly when consensus creates a pending record. A final-output tuple is allowed only with a wired announce. Output roots must have the correct length and the total output value must fit the inputs. Unwired transactions reject previously seen txids.

**A.3 `SIG_ALL(keys, min_live_families, delay, cancel_keys, cancel_lock)`.** Keys registered, correctly sized, distinct. `min_live_families` is an integer $\ge 1$ ("invalid live family threshold"). The number of healthy families among the keys is at least `min_live_families` ("branch frozen"). Every live key has a valid signature over its sighash ("missing live signature", "invalid signature"); signatures of non-live keys are not required, except on a wired coin (A.12, rule 12). Each one-time key used is added to the used set and cannot be used twice ("one-time key reused"). If `delay` $= 0$, the spend is immediate. If `delay` $> 0$ (announce): exactly one input and one output; $0 \le$ input value $-$ output value $\le \phi$ ("announce fee outside cap"); cancel keys valid; `cancel_lock` the right length; the transaction carries $\mathsf{Finalize}(h, t_{\mathit{mat}})$ with $t_{\mathit{mat}} \ge$ height $+$ `delay` ("announce maturity too early"); the single output's lock root equals the root, under the current suite, of [$\mathsf{Finalize}(h, t_{\mathit{mat}})$, $\mathsf{Cancel}$(`cancel_keys`, `cancel_lock`, sorted algorithm ids of the live hot keys, the coin's suite, `need_live` = false)] ("wrong announce lock"). The resulting coin records this pair as its announce.

**A.4 `FINALIZE(outputs_hash, mature_height)`.** Exactly one input. The coin carries a consensus-created announce whose slot 0 equals this branch ("not a consensus-created announce"). No witness. Height $\ge$ `mature_height` ("finalize immature"). The digest of the outputs under the coin's suite equals `outputs_hash` ("finalize outputs mismatch"). Outputs use the coin's suite.

**A.5 `CANCEL(cancel_keys, cancel_lock, announce_algs, cancel_suite, need_live)`.** The coin carries a consensus-created announce whose second element equals this branch. Exactly one input and one output ("branch requires exactly one input/output"); the output lock is `cancel_lock` ("wrong destination"); $0 \le$ fee $\le \phi$ ("fee outside cap"). If `need_live` (guardian veto), at least one cancel key must be live ("veto unavailable"). All live cancel keys must sign; if none is live and `need_live` is false, no signature is needed (fixed destination). An alarm (height, `cancel_lock`, `announce_algs`) is recorded. Outputs use `cancel_suite`.

**A.6 `MIGRATE(dest_lock, trigger_algs, trigger_level, max_fee)`.** `max_fee` an integer $\ge 0$. Exactly one input and one output, to `dest_lock`, with $0 \le$ fee $\le$ `max_fee`. No witness. `trigger_algs` non-empty, distinct, registered. `trigger_level` $\in \{\mathsf{SUSPECT}, \mathsf{BROKEN}\}$. Some trigger algorithm has status $\ge$ `trigger_level` ("migration trigger inactive"). Outputs use the coin's suite.

**A.7 `CANARY(key)`.** The outpoint must be a registered canary with this exact branch ("unauthorized canary"). The key must sign. The claim is recorded. When the transaction is applied, for each algorithm whose pool it claims, consensus takes that algorithm's pool balance at that moment (the current block's own pool credit is added only after all transactions), gives the miner $\min(\text{balance}, \phi)$ as extra fee, and appends one extra output paying the rest to the lock of the transaction's output at index 0, at index equal to the number of signed outputs; the algorithm's pool entry is removed.

**A.8 `GUARDIAN(members, threshold, trigger_algs, min_broken, delay, veto_keys)`.** Members non-empty, each a non-empty tuple of valid keys from distinct families ("guardian keys share a family"); no key repeated across members. $1 \le$ `threshold` $\le$ number of members. `delay` $\ge 1$. $0 \le$ `min_broken` $\le |$`trigger_algs`$|$; trigger algorithms distinct and registered; veto keys valid if present. At least `min_broken` trigger algorithms are $\mathsf{BROKEN}$ ("guardian trigger inactive"). Every signed key index is live; every provided signature verifies. A member that signed some but not all of its live keys makes the transaction invalid ("incomplete guardian signature"). A member approves if it signed all its live keys and at least one of them is $\mathsf{ACTIVE}$; approvals $\ge$ `threshold` ("guardian threshold not met"). Announce shape and fee cap as in A.3; maturity $\ge$ height $+$ `delay`. The single output's lock root equals the root of [$\mathsf{Finalize}$, $\mathsf{Cancel}$(`veto_keys`, the coin's own lock root, sorted algorithm ids of approving members' live keys, the coin's suite, `need_live` = true)].

**A.9 End of block.** For each canary claim of algorithm $a$: $a \to \mathsf{BROKEN}$; every other algorithm of $a$'s family and every algorithm in $a$'s guard list is raised to at least $\mathsf{SUSPECT}$. Status never decreases. Alarms older than the window (20 blocks) are dropped. Only if the parameter `alarm_raises_suspect` is set (default **off**): an algorithm set named by alarms from at least `alarm_k` (3) distinct cancel destinations is raised to $\mathsf{SUSPECT}$.

**A.10 Upgrades and blocks.** An upgrade is authorized for an exact height and may: add algorithms from a fixed list (never replace one), raise statuses (never lower: "status downgrade"), add canaries (keys not already canaries or used), and switch the hash suite (must differ). The version rises by at most one; a node rejects versions above its rules ("unsupported protocol version"). A suite switch makes the block header carry a re-anchor record (previous tip, UTXO root under the new suite) ("wrong re-anchor" otherwise). Each block header commits to the state ("wrong state commitment"). Coins keep the suite their lock root was built in.

**A.11 Issuance (Experiment K).** The block subsidy halves every halving period and never falls below the tail amount (at least 1 unit when halving is on). Dev-fund share plus pool share must be strictly below 100% ("invalid issuance split"). During the dev-fund period the coinbase must contain the exact dev-fund output to the dev-fund lock ("wrong dev fund output"); after it, and in every block, the coinbase must match the subsidy split ("wrong coinbase subsidy or canary allocation"). The pool share is not an output: it is credited after all transactions of the block, by fixed weights, to the pool ledger of each algorithm that has an unclaimed canary and is not $\mathsf{BROKEN}$; rounding remainders, and the whole share when no algorithm qualifies, are not issued. Dev-fund outputs use the genesis hash suite.

**A.12 Wired outputs and veto.** A fallback tuple, including an empty tuple, marks a wired output. Roots must match the suite's length, and the stored integer delay must be at least two. Wired inputs exclude `GUARDIAN` and `CANARY`. The `SIG_ALL` announce uses a branch delay of at least two, a live tripwire key and all the usual active-family and signature checks. It commits to its exact final-output tuple and maturity in the signing digest. For any serial input, the signed preimage includes its spent output value and lock suite. The announce creates a single unwired pending output with three stored branches. Its maturity respects both delays, the final tuple is nonempty and correctly formed, its hash matches the commitment, and its total fits the pending balance. The stored `Veto` carries the by-value origin and suite, parent, signing version, opening digest, branch digest, live tripwire keys and exact final outputs.

The pending input accepts only the corresponding stored `FINALIZE`, `CANCEL` or `VETO`. Finalize includes the by-value output equality check. Cancel uses the original coin's stored fallback through `knock` and checks live cancel credentials. Veto uses the same fallback and requires one admitted evidence item or an empty witness when a recorded tripwire algorithm is broken. Slot evidence is two distinct fixed-width inputs hashing to a recorded public slot. It can mark the algorithm broken and, if a valid payee is supplied and funds are available, pay a separate pool bounty. Opening evidence is a collision at a level of a Merkle trace linked to the stored opening and original lock.

Equivocation names a recorded tripwire key and an alternate with one input naming an outpoint, one output and a different encoded output/commitment tuple. It accepts either the same parent with equal tripwire message bits, or the same parent or two serial parents with a fully signed alternate. The second route requires a `SigAll` branch that matches the recorded branch digest and contains the selected key. Every listed branch key must verify using its indexed signature, its algorithm's signing digest, the alternate outpoint, and the pending record's suite, version and serial spent pair. The alternate's own spend admission and inclusion are separate. [Exact predicates](../formal/E.md#ledger-evidence-predicates)

A wired idle migration requires a nonempty suffix and a valid registry trigger. Each knock-off checks one input, one principal output and a fee cap. It advances to the next root and retains the remaining suffix and delay, or marks the last stage frozen. A terminal frozen coin has no exit. Wired transactions bypass the seen-txid check and allocate serial identifiers to all created coins. Slot claims enter the normal end-of-block registry path where claims are enabled.

Rule 9: a cancel of a wired pending coin with no live cancel key is rejected ("cancel unavailable"). Rule 10: `pace` is a tuple of (delay, rest) pairs, one per remaining stage, each delay at least two; it requires a wired output, and its length must match the remaining suffix. A knock with `pace` creates `Output(value, fallback[0], fallback[1:], pace[0].delay, pace[1:])` and sets the new coin's `not_before` to the height plus `pace[0].rest`; a last-stage knock keeps the fields and sets `not_before` to 0. An announce below `not_before` is rejected ("coin cooling"); migration is not. `not_before` is ledger state and is not signed. Rule 12: on a wired coin a `SIG_ALL` announce additionally needs, for every key of the branch, live or not, a valid signature over its sighash ("missing branch signature"); a one-time key of the branch that is in the used set rejects it ("one-time key reused"), and a non-live one-time key that signs is added to the used set. The predicate is the one the fully signed equivocation route uses. Rule 11: a transaction with no inputs and no outputs may carry `commitments` and `claims`. A claim names a registered tripwire algorithm and two distinct values of its secret width with equal slot hash; it marks the algorithm $\mathsf{BROKEN}$ at the end of the block, with the family cascade. For an algorithm already $\mathsf{BROKEN}$ only a claim that takes the pool is accepted. A claim takes the pool only if the digest of (suite, "claim", algorithm, both values, payee) was recorded at least `claim_wait` blocks earlier. Report transactions are exempt from the minimum relay fee rate.

---

## TODO before submission

**Recorded reference work on 2026-12-05.** The earlier check filled in missing authors and titles and established the existing bibliography's reading levels. The tripwire follow-up in note 06 checked the texts behind [PW91], [IH07], [KKBF21] and [KKF19]. Those four entries have full-text coverage for the relevant sections.

**Full texts still to check**

- [SW23] — reconcile the original partial-summary reading with note 06's full-text access and targeted check of the tripwire-relevant material, including §4. Review Appendix D.5, the remaining part of §6 and the closing material for the other claims in this draft.
- Pedersen–Pfitzmann 1997 — publisher abstract only, with the SIAM PDF unavailable. Pfitzmann's 1996 book — abstract and contents, with the relevant chapters available only as previews. Van Heijst–Pedersen–Pfitzmann, CRYPTO ’92 proceedings — secondary summary, with the compressed PostScript still unread. This is distinct from the two-author efficient fail-stop paper available in full. Kim–Chang 2008 — abstract only. The 1990 formal model and other 1991 Compsec version were located in author records without readable text. [Note 06 reading table](../research_notes/查新/06_盲区补查.md#实际查阅的来源)
- [SoK-AFT26]: the last two thirds (references and appendix tables), before claiming that the guardian combination is not covered.
- [Geminis]: the README, paper and forum post line by line, and its test code; our reading is a relayed summary.
- [Drake18]: the whole thread line by line (read through a summary).
- [Stewart18], [IKS20]: whether commit-delay-reveal assumes the commitment precedes the attack.
- [Buldas17]: whether it states that commitments cannot be both unconditionally hiding and binding; otherwise find a primary source for that fact.
- [BuchmannEtAl19], [GDB16], [PROPYLA]: whether any states the authorization half of Statement 3's asymmetry.
- [ePrint-2017/754]: whether "degrades cubic over time" means per renewal.
- [CR90]: whether it supports the fixed-verifier-set sentence in Section 3.1 (no text obtained).
- [FIPS204], [FIPS205]: parameter-set names in the PDFs.
- [BitMEX26]: the BitMEX Research original (only a news report seen).
- [CKSW26], [CHURP], [QCAP], [Chaum21], [MQU06], [Babbush26], [Cojocaru-backbone] and the other abstract-only entries.

**Bibliographic data still resting on search records or Crossref only (confirm on the publisher page):** [BHS93] (pages missing), [BM14], [Buldas17], [BuchmannEtAl19], [CR90], [GDB16] (pages), [Harnik05], [HJKY95] (DOI, volume), [Joux04], [Lamport79], [LINCOS] (pages, DOI; also choose short or full paper), [MES16], [MQU06] (journal details), [NY89], [OY91] (DOI), [Pietrzak] (venue and year), [Rompel90], [Shamir79], [Stewart18] (journal details), [WC81]; [CKB] canonical repository URL; [BIP361] type field.

**Literature not yet searched or identified:**

- Confirm the separate Pfitzmann–Waidner pseudosignature source for Section 3.1. [PW91] is the fail-stop signature source in Section 10.
- Find a primary treatment that supports a lattice proof-of-forgery construction with independently delegated partial watch material, or keep it as an unimplemented question. Note 04 records a cursory check of SIS evidence and note 06 leaves the lattice citation network open.
- Extend the tripwire-specific search only if making a broader literature claim. Note 06 leaves early undeniable signatures, the Chaum–Roijakkers and Hanaoka lines, non-English archives, and unresolved forward-citation records open.
- The source usually credited for the polynomial-evaluation one-time MAC (later than [WC81]).
- Canetti et al. and other "everlasting security" papers named but not identified in the notes.
- Lightning watchtower griefing literature; "break-or-steal" disclosure-game literature.
- Delving Bitcoin threads 2024–2026 on canaries and migration; Jameson Lopp's related articles.
- Algorand, QRL, Nervos: any canary or migration mechanism.
- Prior discussion of the lattice canary gap (hash-derived ML-DSA keys cover forgery, not key recovery).
- The "PASTA" dynamic-committee proactive sharing reference was not found by the check; drop it unless whoever named it supplies a source.

**Facts, numbers and decisions:**

- Have a cryptographer review the per-family canary-key table in Section 5.2, especially the lattice row.
- Reproduce A–L, the local network run and the benchmarks from a clean checkout for Section 8. Preserve the run's revision and distinguish the baseline L dataset from the fully signed rule checks.
- Reproduce the checks of `QBTC.lean` and `Tripwire.lean` on a second machine.
- Have a cryptographer review [Theorem E](../formal/E.md) and T6's lifetime signing policy. Decide whether T6 should cover custom tripwire-only branches, and review the projected-digest premise for the Ethereum veto. Evaluate evidence across version changes, against equal-valued serial coins using a shared branch, and when the owner record omitted a non-live key. See the focused checks in E's findings.
- Decide whether the cancel key should use a family that is also in the cold branch (the prototype uses SHAKE, which is in the cold branch; one design document calls it a "third family").
- Confirm the claims table in Section 5.7, row "hot and cancel families broken secretly, owner online," against Experiment D (one design document says "stolen"; the experiment shows the coin returns to the cold lock if the tower cancels in time).
- Set a real cap for the miner's cut of a canary claim (Section 11, item 10).
- External audit of the rules in Appendix A.
