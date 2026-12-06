/-!
# QBTC formal core

Machine-checked versions of the abstract statements in `docs/03-形式化安全模型与不可能性.md`.
Core Lean 4 only (no Mathlib). Check with:  `lean formal/QBTC.lean`

These are the *logical skeletons* (deterministic, perfect-adversary versions). They show that
the impossibility arguments do not depend on any particular algorithm. They do NOT prove that
any concrete cryptographic primitive is secure.
-/

-- See Tripwire.lean for the tripwire vault's T7 theorem.
namespace QBTC

/-! ## Theorem 1 — a publicly verifiable signature always has an accepting forgery -/

structure SigScheme (SK PK Msg Sig : Type) where
  pkOf : SK → PK
  sign : SK → Msg → Sig
  vrfy : PK → Msg → Sig → Bool
  correct : ∀ sk m, vrfy (pkOf sk) m (sign sk m) = true

/-- For every honestly generated public key and every message an accepting signature exists.
An adversary without time limits finds it by running the public `vrfy` on every candidate. -/
theorem forgery_exists {SK PK Msg Sig : Type} (S : SigScheme SK PK Msg Sig)
    (pk : PK) (h : ∃ sk, S.pkOf sk = pk) (m : Msg) : ∃ σ, S.vrfy pk m σ = true :=
  match h with
  | ⟨sk, hsk⟩ => ⟨S.sign sk m, hsk ▸ S.correct sk m⟩

/-- If signatures can be enumerated, the exhaustive search has a finite stopping index. -/
theorem search_terminates {SK PK Msg Sig : Type} (S : SigScheme SK PK Msg Sig)
    (enum : Nat → Sig) (hsurj : ∀ σ, ∃ n, enum n = σ)
    (pk : PK) (h : ∃ sk, S.pkOf sk = pk) (m : Msg) : ∃ n, S.vrfy pk m (enum n) = true :=
  match forgery_exists S pk h m with
  | ⟨σ, hσ⟩ => match hsurj σ with
    | ⟨n, hn⟩ => ⟨n, hn ▸ hσ⟩

/-! ## Theorem 2 — the offline horizon

`W`   owner's secret            `C`   public commitment written on chain at deposit time
`Env` everything public that does not depend on the secret (other users, upgrades, new algorithms)
`St`  full public chain state   `Msg` whatever a returning claimant sends
The acceptance rule is arbitrary: it stands for the rules after ANY sequence of upgrades. -/

structure Protocol (W C Env St Rand Msg : Type) where
  commit   : W → C
  pubState : C → Env → St
  respond  : W → St → Rand → Msg
  accept   : St → Msg → Bool

variable {W C Env St Rand Msg : Type}

/-- Liveness: an honest owner who comes back is always accepted. -/
def Live (P : Protocol W C Env St Rand Msg) : Prop :=
  ∀ w env r, P.accept (P.pubState (P.commit w) env)
      (P.respond w (P.pubState (P.commit w) env) r) = true

/-- An adversary that can explain the public commitment by SOME secret. -/
def Inverter (P : Protocol W C Env St Rand Msg) (inv : C → W) : Prop :=
  ∀ w, P.commit (inv (P.commit w)) = P.commit w

/-- The chain's view of the adversary is literally the view of an honest owner whose secret is
`inv (commit w)`: same public state, same message. -/
theorem views_coincide (P : Protocol W C Env St Rand Msg) (inv : C → W)
    (hinv : Inverter P inv) (w : W) (env : Env) :
    P.pubState (P.commit (inv (P.commit w))) env = P.pubState (P.commit w) env := by
  rw [hinv w]

/-- Offline horizon theorem: with liveness, any inverter of the deposit-time commitment is
accepted — whatever the rules are. -/
theorem offline_horizon (P : Protocol W C Env St Rand Msg) (inv : C → W)
    (hinv : Inverter P inv) (hlive : Live P) :
    ∀ w env r, P.accept (P.pubState (P.commit w) env)
        (P.respond (inv (P.commit w)) (P.pubState (P.commit w) env) r) = true := by
  intro w env r
  have h := hlive (inv (P.commit w)) env r
  rw [hinv w] at h
  exact h

/-- Contrapositive: a rule set that rejects the inverter must also reject some honest owner
(safety can be kept only by giving up liveness, i.e. by freezing). -/
theorem safety_costs_liveness (P : Protocol W C Env St Rand Msg) (inv : C → W)
    (hinv : Inverter P inv) (w : W) (env : Env) (r : Rand)
    (hsafe : P.accept (P.pubState (P.commit w) env)
        (P.respond (inv (P.commit w)) (P.pubState (P.commit w) env) r) = false) :
    ¬ Live P := by
  intro hlive
  have h := offline_horizon P inv hinv hlive w env r
  rw [h] at hsafe
  exact Bool.noConfusion hsafe

/-! ## Proposition 5.1 — one-way-function combiner with independent inputs

If `B` inverts `F (x1, x2) = (f1 x1, f2 x2)` on its range, then `B` yields an inverter for `f1`
and one for `f2`. Contrapositive: if either `f1` or `f2` cannot be inverted, neither can `F`. -/

theorem owf_combiner_left {X1 X2 Y1 Y2 : Type} (f1 : X1 → Y1) (f2 : X2 → Y2)
    (B : Y1 × Y2 → X1 × X2)
    (hB : ∀ x1 x2, (f1 (B (f1 x1, f2 x2)).1, f2 (B (f1 x1, f2 x2)).2) = (f1 x1, f2 x2))
    (x0 : X2) : ∀ x1, f1 (B (f1 x1, f2 x0)).1 = f1 x1 := by
  intro x1
  exact (Prod.mk.inj (hB x1 x0)).1

theorem owf_combiner_right {X1 X2 Y1 Y2 : Type} (f1 : X1 → Y1) (f2 : X2 → Y2)
    (B : Y1 × Y2 → X1 × X2)
    (hB : ∀ x1 x2, (f1 (B (f1 x1, f2 x2)).1, f2 (B (f1 x1, f2 x2)).2) = (f1 x1, f2 x2))
    (x0 : X1) : ∀ x2, f2 (B (f1 x0, f2 x2)).2 = f2 x2 := by
  intro x2
  exact (Prod.mk.inj (hB x0 x2)).2

/-! ## Proposition 5.2 — AND composition of signatures

If the adversary can produce no accepting signature for one component, no AND-spend is accepted. -/

theorem and_unforgeable_left {S1 S2 : Type} (v1 : S1 → Bool) (v2 : S2 → Bool)
    (h : ∀ σ, v1 σ = false) : ∀ σ1 σ2, (v1 σ1 && v2 σ2) = false := by
  intro σ1 σ2
  rw [h σ1]
  rfl

theorem and_unforgeable_right {S1 S2 : Type} (v1 : S1 → Bool) (v2 : S2 → Bool)
    (h : ∀ σ, v2 σ = false) : ∀ σ1 σ2, (v1 σ1 && v2 σ2) = false := by
  intro σ1 σ2
  rw [h σ2]
  cases v1 σ1 <;> rfl

/-! ## Principle P3 — the ratchet: algorithm status never moves backwards -/

inductive Status where
  | active | suspect | broken
  deriving DecidableEq, Repr

def Status.rank : Status → Nat
  | .active => 0
  | .suspect => 1
  | .broken => 2

/-- The only state transition the protocol allows: move to the worse of the two. -/
def Status.advance (s t : Status) : Status :=
  if s.rank ≤ t.rank then t else s

theorem advance_ge_left (s t : Status) : s.rank ≤ (s.advance t).rank := by
  unfold Status.advance
  split
  · assumption
  · exact Nat.le_refl _

/-- After any sequence of events (canary claims, alarms, upgrades), status is at least what it was. -/
theorem ratchet (s : Status) (events : List Status) :
    s.rank ≤ (events.foldl Status.advance s).rank := by
  induction events generalizing s with
  | nil => exact Nat.le_refl _
  | cons e es ih => exact Nat.le_trans (advance_ge_left s e) (ih (s.advance e))

/-- Once broken, always broken. -/
theorem broken_is_final (events : List Status) :
    events.foldl Status.advance Status.broken = Status.broken := by
  have h := ratchet Status.broken events
  generalize events.foldl Status.advance Status.broken = s at h
  cases s with
  | active => exact absurd h (by decide)
  | suspect => exact absurd h (by decide)
  | broken => rfl

/-! ## Guardian layer (docs/06) — which parts are information-theoretic

The on-chain part of the guardian layer is a threshold of ordinary signatures, i.e. another
`SigScheme`; `forgery_exists` applies to it unchanged. What does NOT depend on any hardness
assumption is the secrecy of shares. Skeleton: 2-of-2 XOR sharing of one bit. -/

/-- Shares of the bit `s` under randomness `r`. -/
def share2 (s r : Bool) : Bool × Bool := (r, xor s r)

theorem share2_reconstruct (s r : Bool) : xor (share2 s r).1 (share2 s r).2 = s := by
  cases s <;> cases r <;> rfl

/-- The first share alone: whatever value is observed, every secret explains it,
by exactly one choice of randomness. No amount of computation can tell the secrets apart. -/
theorem share2_first_hides (v s : Bool) :
    ∃ r, (share2 s r).1 = v ∧ ∀ r', (share2 s r').1 = v → r' = r :=
  ⟨v, rfl, fun _ h => h⟩

/-- The same for the second share alone. -/
theorem share2_second_hides (v s : Bool) :
    ∃ r, (share2 s r).2 = v ∧ ∀ r', (share2 s r').2 = v → r' = r := by
  refine ⟨xor s v, ?_, ?_⟩
  · cases s <;> cases v <;> rfl
  · intro r'
    cases s <;> cases v <;> cases r' <;> decide

/-- Proactive refresh: adding a sharing of zero (`z` to both shares) changes both shares
and keeps the secret. -/
theorem refresh_keeps_secret (s r z : Bool) :
    xor (xor (share2 s r).1 z) (xor (share2 s r).2 z) = s := by
  cases s <;> cases r <;> cases z <;> rfl

/-- After a refresh, an old first share and a new second share no longer determine the secret:
for every such mixed pair and every secret there is randomness explaining it. -/
theorem mixed_epochs_hide (v₁ v₂ s : Bool) :
    ∃ r z, (share2 s r).1 = v₁ ∧ xor (share2 s r).2 z = v₂ := by
  refine ⟨v₁, xor (xor s v₁) v₂, rfl, ?_⟩
  cases s <;> cases v₁ <;> cases v₂ <;> rfl

/-- Relay skeleton for statement G1. `ok n`: at epoch `n` the coin sits under a lock with at
least one unbroken family. `relay`: while that holds, honest guardians re-lock it under the
algorithms of the next epoch. Then the coin is never at the horizon. Contrast with
`offline_horizon`, where the lock is fixed at deposit time. The hypotheses are exactly the
trust assumptions: an honest threshold, and breaks that are public and gradual. -/
theorem relay_forever (ok : Nat → Prop) (h0 : ok 0) (relay : ∀ n, ok n → ok (n + 1)) :
    ∀ n, ok n := by
  intro n
  induction n with
  | zero => exact h0
  | succ k ih => exact relay k ih

/-! ## Tripwire (docs/07-绊线设计.md)

Skeletons only. `H` is any function; nothing here assumes it is hard to invert.
-/

/-- T5, counting core. A guesser `g` sees only `H x`. On the inputs where it is right, `H` is
injective: two different inputs with the same output cannot both be guessed. So the guesser is right
on at most one input per output value, i.e. on at most `|Y|` of the `|X|` inputs, whatever its
computing power. -/
theorem guess_hits_inject {X Y : Type} (H : X → Y) (g : Y → X) (x x' : X)
    (hx : g (H x) = x) (hx' : g (H x') = x') (same : H x = H x') : x = x' := by
  rw [← hx, ← hx', same]

/-- A forged reveal that verifies but is not the owner's value is a collision of `H`:
publicly checkable evidence that needs no key. -/
theorem forgery_is_collision {X Y : Type} (H : X → Y) (y : Y) (real shown : X)
    (hreal : H real = y) (hshown : H shown = y) (differs : shown ≠ real) :
    shown ≠ real ∧ H shown = H real :=
  ⟨differs, by rw [hshown, hreal]⟩

/-- T6, logical half. The watcher holds exactly the value the owner reveals, so from an honest spend
it has no pair of different values to show. (That it cannot COMPUTE a second preimage is the
computational half and is not proved here.) -/
theorem watcher_cannot_frame_owner {X : Type} (held shown : X) (honest : shown = held) :
    ¬ (shown ≠ held) :=
  fun differs => differs honest

/-- T7, rule skeleton. The ledger finalizes a spend only if no evidence was heard during the delay.
If one watcher holds evidence and its message gets in, the spend does not finalize, whoever signed
it and however. Liveness of the watcher and of the ledger are hypotheses, not conclusions. -/
theorem vetoed_spend_never_finalizes (finalizes evidence heard : Prop)
    (rule : finalizes → ¬ (evidence ∧ heard)) (he : evidence) (hh : heard) : ¬ finalizes :=
  fun f => rule f ⟨he, hh⟩

/-- Leak isolation. Watchers hold different positions. A forger who knows one watcher's values can
match that watcher's position, and still shows a different value at any position it had to guess
wrong; the watcher of that position has its collision. -/
theorem other_watcher_still_has_evidence {X Y : Type} (H : X → Y)
    (realA realB shownA shownB : X) (_leaked : shownA = realA)
    (verifies : H shownB = H realB) (missed : shownB ≠ realB) :
    shownB ≠ realB ∧ H shownB = H realB :=
  ⟨missed, verifies⟩

end QBTC
