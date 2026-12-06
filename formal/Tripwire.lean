/-! A single tripwire vault on an honest, by-value ledger. See T7.md for the
projection from consensus and the hypotheses on watcher and finalizer inclusion. -/

namespace Tripwire

inductive Actor where
  | owner
  | adversary
  | watcher
  deriving DecidableEq

inductive Evidence where
  | slotCollision
  | openingCollision
  | equivocation

inductive Knock where
  | veto (evidence : Evidence)
  | vetoBroken
  | cancel
  | migrate

structure Vault (Lock : Type) where
  locks : List Lock
  delay : Nat

structure Announcement (Outputs : Type) where
  /-- Who authorized the recorded intent. A relayer preserves this origin. -/
  origin : Actor
  outputs : Outputs
  maturity : Nat

inductive Action (Outputs : Type) where
  | announce (announcement : Announcement Outputs)
  | finalize (actor : Actor) (outputs : Outputs)
  | knock (actor : Actor) (reason : Knock)

structure Event (Outputs : Type) where
  height : Nat
  action : Action Outputs

inductive State (vault : Vault Lock) (Outputs : Type) where
  | idle (stage : Fin vault.locks.length)
  | pending (stage : Fin vault.locks.length) (announcement : Announcement Outputs)
  | frozen (stage : Fin vault.locks.length)
  | finalized (stage : Fin vault.locks.length) (announcement : Announcement Outputs)

variable {Lock Outputs : Type} {vault : Vault Lock}

def State.stage : State vault Outputs → Fin vault.locks.length
  | .idle k | .pending k _ | .frozen k | .finalized k _ => k

def State.lock (state : State vault Outputs) : Lock :=
  vault.locks.get state.stage

def State.knocksUsed : State vault Outputs → Nat
  | .frozen k => k.val + 1
  | state => state.stage.val

def State.announcement : State vault Outputs → Option (Announcement Outputs)
  | .pending _ a | .finalized _ a => some a
  | _ => none

def State.terminal : State vault Outputs → Prop
  | .frozen _ | .finalized _ _ => True
  | _ => False

def knockTarget (k : Fin vault.locks.length) : State vault Outputs :=
  if next : k.val + 1 < vault.locks.length then .idle ⟨k.val + 1, next⟩ else .frozen k

/-- Cryptographic and registry admission checks are abstracted away. Migrate
retains the consensus restriction that an idle coin must have a next stage. -/
inductive Step (vault : Vault Lock) :
    Nat → State vault Outputs → Action Outputs → State vault Outputs → Prop
  | announce {h k a} (window : h + vault.delay ≤ a.maturity) :
      Step vault h (.idle k) (.announce a) (.pending k a)
  | finalize {h k a actor} (mature : a.maturity ≤ h) :
      Step vault h (.pending k a) (.finalize actor a.outputs) (.finalized k a)
  | cancel {h k a actor} :
      Step vault h (.pending k a) (.knock actor .cancel) (knockTarget k)
  | veto {h k a actor evidence} :
      Step vault h (.pending k a) (.knock actor (.veto evidence)) (knockTarget k)
  | vetoBroken {h k a actor} :
      Step vault h (.pending k a) (.knock actor .vetoBroken) (knockTarget k)
  | migrate {h k actor} (next : k.val + 1 < vault.locks.length) :
      Step vault h (.idle k) (.knock actor .migrate) (knockTarget k)

/-- The list records only accepted spends of this lineage, in ledger order.
The same height may occur twice. Empty or unrelated blocks leave no event. -/
inductive Trace (vault : Vault Lock) :
    Nat → State vault Outputs → List (Event Outputs) → Nat → State vault Outputs → Prop
  | nil : Trace vault h state [] h state
  | cons (ordered : h ≤ atHeight) (step : Step vault atHeight state action next)
      (tail : Trace vault atHeight next events endHeight finish) :
      Trace vault h state (⟨atHeight, action⟩ :: events) endHeight finish

variable {h atHeight endHeight : Nat} {s t : State vault Outputs}
  {action : Action Outputs} {events : List (Event Outputs)}

def Action.knockCost : Action Outputs → Nat
  | .knock _ _ => 1
  | _ => 0

def knockCount : List (Event Outputs) → Nat
  | [] => 0
  | event :: rest => event.action.knockCost + knockCount rest

private theorem knockTarget_stage_monotone (k : Fin vault.locks.length) :
    k.val ≤ (knockTarget (Outputs := Outputs) k).stage.val := by
  unfold knockTarget
  split
  · exact Nat.le_succ _
  · exact Nat.le_refl _

theorem Step.stage_monotone (step : Step vault h s action t) :
    s.stage.val ≤ t.stage.val := by
  cases step with
  | announce | finalize => exact Nat.le_refl _
  | cancel | veto | vetoBroken | migrate => exact knockTarget_stage_monotone _

theorem Trace.stage_monotone (trace : Trace vault h s events endHeight t) :
    s.stage.val ≤ t.stage.val := by
  induction trace with
  | nil => exact Nat.le_refl _
  | cons _ step _ ih => exact Nat.le_trans step.stage_monotone ih

private theorem knockTarget_knocksUsed (k : Fin vault.locks.length) :
    (knockTarget (Outputs := Outputs) k).knocksUsed = k.val + 1 := by
  unfold knockTarget
  split <;> rfl

theorem Step.knocks_accounted (step : Step vault h s action t) :
    t.knocksUsed = s.knocksUsed + action.knockCost := by
  cases step with
  | announce | finalize => rfl
  | cancel | veto | vetoBroken | migrate => exact knockTarget_knocksUsed _

theorem Trace.knocks_accounted (trace : Trace vault h s events endHeight t) :
    t.knocksUsed = s.knocksUsed + knockCount events := by
  induction trace with
  | nil => simp [knockCount]
  | cons _ step _ ih =>
    rw [ih, step.knocks_accounted]
    simp [knockCount, Nat.add_assoc]

theorem State.knocksUsed_le (state : State vault Outputs) :
    state.knocksUsed ≤ vault.locks.length := by
  cases state <;> simp [State.knocksUsed, State.stage] <;> omega

theorem Trace.knock_bound {k : Fin vault.locks.length}
    (initial : k.val = 0) (trace : Trace vault h (.idle k) events endHeight t) :
    knockCount events ≤ vault.locks.length := by
  have accounted : t.knocksUsed = knockCount events := by
    simpa [State.knocksUsed, State.stage, initial] using trace.knocks_accounted
  exact accounted ▸ t.knocksUsed_le

theorem Step.no_spend_from_terminal (terminal : s.terminal) :
    ¬ Step vault h s action t := by
  intro step
  cases step <;> exact terminal

theorem Trace.terminal (trace : Trace vault h s events endHeight t)
    (terminal : s.terminal) : events = [] ∧ endHeight = h ∧ t = s := by
  cases trace with
  | nil => exact ⟨rfl, rfl, rfl⟩
  | cons _ step _ => exact False.elim (step.no_spend_from_terminal terminal)

theorem Trace.on_owner_chain (_ : Trace vault h s events endHeight t) :
    ∃ k : Fin vault.locks.length,
      t.lock = vault.locks.get k ∧
      (t = .idle k ∨ (∃ a, t = .pending k a) ∨
       t = .frozen k ∨ (∃ a, t = .finalized k a)) := by
  cases t <;> simp [State.lock, State.stage] <;> exact ⟨_, rfl, by simp⟩

/-- The next spend, if it is a knock, consumes the pending coin created by
the announce. No other spend can intervene on this single-coin lineage. -/
def NextKnockAt (timely : Nat → Prop) : List (Event Outputs) → Prop
  | ⟨h, .knock _ _⟩ :: _ => timely h
  | _ => False

private theorem NextKnockAt.imp {p q : Nat → Prop}
    (response : NextKnockAt p events) (implies : ∀ height, p height → q height) :
    NextKnockAt q events := by
  cases events with
  | nil => exact response
  | cons event _ =>
    obtain ⟨height, action⟩ := event
    cases action with
    | knock => exact implies height response
    | announce | finalize => exact response

/-- W requires an included knock strictly before maturity for each non-owner
announce in the finite trace, including an announce near its end. -/
def W : List (Event Outputs) → Prop
  | ⟨_, .announce a⟩ :: rest =>
      (a.origin ≠ .owner → NextKnockAt (· < a.maturity) rest) ∧ W rest
  | _ :: rest => W rest
  | [] => True

/-- Only provenance matters here. A non-owner pending state may occur while
the watcher response is still outstanding. -/
private def ownerRecord (state : State vault Outputs) : Prop :=
  ∀ a, state.announcement = some a → a.origin = .owner

private theorem Trace.owner_record_or_knock
    (trace : Trace vault h s events endHeight t) (watched : W events)
    (initial : ownerRecord s ∨ NextKnockAt (fun _ => True) events) :
    ownerRecord t := by
  induction trace with
  | nil => exact initial.resolve_right id
  | cons _ step _ ih =>
    cases step with
    | @announce _ a _ =>
      have protection := watched.1
      apply ih watched.2
      by_cases owner : a.origin = .owner
      · left
        intro record eq
        cases eq
        exact owner
      · exact Or.inr (NextKnockAt.imp (protection owner) (fun _ _ => trivial))
    | finalize _ =>
      apply ih watched
      exact Or.inl (initial.resolve_right id)
    | cancel | veto | vetoBroken | migrate =>
      apply ih watched
      left
      simp [ownerRecord, knockTarget]
      split <;> simp [State.announcement]

private theorem Trace.announcement_origin {a : Announcement Outputs}
    (trace : Trace vault h s events endHeight t) (recorded : t.announcement = some a) :
    s.announcement = some a ∨ ∃ height, (⟨height, .announce a⟩ : Event Outputs) ∈ events := by
  induction trace with
  | nil => exact Or.inl recorded
  | cons _ step _ ih =>
    rcases ih recorded with prior | ⟨height, inTail⟩
    · cases step with
      | announce _ =>
        cases prior
        exact Or.inr ⟨_, List.mem_cons_self⟩
      | finalize _ => exact Or.inl prior
      | cancel | veto | vetoBroken | migrate =>
        simp [knockTarget] at prior
        split at prior <;> simp [State.announcement] at prior
    · exact Or.inr ⟨height, List.mem_cons_of_mem _ inTail⟩

private theorem Step.finalize_action {k : Fin vault.locks.length} {a : Announcement Outputs}
    (step : Step vault h s action t) (finished : t = .finalized k a) :
    ∃ actor, action = .finalize actor a.outputs := by
  cases step with
  | announce _ => cases finished
  | finalize _ =>
    cases finished
    exact ⟨_, rfl⟩
  | cancel | veto | vetoBroken | migrate =>
    unfold knockTarget at finished
    split at finished <;> cases finished

private theorem Trace.finalize_event {k : Fin vault.locks.length} {a : Announcement Outputs}
    (trace : Trace vault h s events endHeight t) (finished : t = .finalized k a) :
    s = .finalized k a ∨
      ∃ actor, events.getLast? = some ⟨endHeight, .finalize actor a.outputs⟩ := by
  induction trace with
  | nil => exact Or.inl finished
  | cons _ step tail ih =>
    rcases ih finished with alreadyFinalized | ⟨actor, lastEvent⟩
    · cases alreadyFinalized
      obtain ⟨rfl, rfl, _⟩ := tail.terminal trivial
      obtain ⟨actor, rfl⟩ := step.finalize_action rfl
      exact Or.inr ⟨actor, rfl⟩
    · exact Or.inr ⟨actor, by simp [List.getLast?_cons, lastEvent]⟩

/-- T7. Every finalization from idle under W carries the exact output value
of an earlier owner announce on the same lineage. -/
theorem t7_safety {k last : Fin vault.locks.length} {a : Announcement Outputs}
    (trace : Trace vault h (.idle k) events endHeight (.finalized last a))
    (watched : W events) :
    a.origin = .owner ∧
    (∃ height, (⟨height, .announce a⟩ : Event Outputs) ∈ events) ∧
    (∃ actor, events.getLast? = some ⟨endHeight, .finalize actor a.outputs⟩) := by
  have owned := trace.owner_record_or_knock watched (Or.inl (by simp [ownerRecord, State.announcement]))
  exact ⟨owned a rfl, (trace.announcement_origin rfl).resolve_left (by simp [State.announcement]),
    (trace.finalize_event rfl).resolve_left (by simp)⟩

def NoKnock : List (Event Outputs) → Prop
  | [] => True
  | event :: rest => event.action.knockCost = 0 ∧ NoKnock rest

/-- A matching finalization is enabled at maturity on the abstract ledger
if analysis starts with the owner's still-pending announce. -/
theorem finalize_enabled_at_maturity {k : Fin vault.locks.length}
    {a : Announcement Outputs} (actor : Actor) :
    Step vault a.maturity (.pending k a) (.finalize actor a.outputs) (.finalized k a) :=
  .finalize (Nat.le_refl _)

/-- T6's trace companion. The premise supplies an included spend at maturity.
The remaining pending coin then has exactly one possible output value. -/
theorem t6_finalizes_at_maturity {k : Fin vault.locks.length} {a : Announcement Outputs}
    {later : List (Event Outputs)} (owner : a.origin = .owner)
    (trace : Trace vault h (.pending k a) (⟨a.maturity, action⟩ :: later) endHeight t)
    (undisturbed : NoKnock (⟨a.maturity, action⟩ :: later)) :
    a.origin = .owner ∧ (∃ actor, action = .finalize actor a.outputs) ∧
      later = [] ∧ t = .finalized k a := by
  cases trace with
  | cons _ step tail =>
    cases step with
    | finalize _ =>
      obtain ⟨empty, _, finished⟩ := tail.terminal trivial
      exact ⟨owner, ⟨_, rfl⟩, empty, finished⟩
    | cancel | veto | vetoBroken => simp [NoKnock, Action.knockCost] at undisturbed

/-- Response means successful ledger inclusion, measured from the announce. -/
def RespondsWithin (r : Nat) : List (Event Outputs) → Prop
  | ⟨h, .announce a⟩ :: rest =>
      (a.origin ≠ .owner → NextKnockAt (· ≤ h + r) rest) ∧ RespondsWithin r rest
  | _ :: rest => RespondsWithin r rest
  | [] => True

theorem watcher_window (trace : Trace vault h s events endHeight t) {r : Nat}
    (within : RespondsWithin r events) (fast : r < vault.delay) : W events := by
  induction trace with
  | nil => trivial
  | cons _ step _ ih =>
    cases step with
    | announce window =>
      refine ⟨fun nonowner => NextKnockAt.imp (within.1 nonowner) ?_, ih within.2⟩
      intro height timely
      omega
    | finalize | cancel | veto | vetoBroken | migrate => exact ih within

/-- The pending instance has been consumed by the end of this block. -/
def NextSpendBy (deadline : Nat) : List (Event Outputs) → Prop
  | event :: _ => event.height ≤ deadline
  | [] => False

/-- For each elapsed non-owner deadline, either a knock has consumed the
pending instance by then or a finalization has already consumed it. A deadline
at a block height includes all transactions in that block. -/
def ConditionalWatcher (r observedThrough : Nat) : List (Event Outputs) → Prop
  | ⟨h, .announce a⟩ :: rest =>
      (a.origin ≠ .owner → h + r ≤ observedThrough → NextSpendBy (h + r) rest) ∧
      ConditionalWatcher r observedThrough rest
  | _ :: rest => ConditionalWatcher r observedThrough rest
  | [] => True

/-- The observed block prefix reaches every non-owner response deadline.
Its height can exceed the height of the last spend on this lineage. -/
def DeadlinesCovered (r observedThrough : Nat) (events : List (Event Outputs)) : Prop :=
  ∀ h a, (⟨h, .announce a⟩ : Event Outputs) ∈ events →
    a.origin ≠ .owner → h + r ≤ observedThrough

private theorem Trace.knock_of_spend_before_maturity {k : Fin vault.locks.length}
    {a : Announcement Outputs} {deadline : Nat}
    (trace : Trace vault h (.pending k a) events endHeight t)
    (spent : NextSpendBy deadline events) (immature : deadline < a.maturity) :
    NextKnockAt (· ≤ deadline) events := by
  cases trace with
  | nil => exact spent
  | cons _ step _ =>
    cases step with
    | finalize mature => exact False.elim (Nat.not_le_of_gt immature (Nat.le_trans mature spent))
    | cancel | veto | vetoBroken => exact spent

theorem conditional_watcher_window (trace : Trace vault h s events endHeight t)
    {r observedThrough : Nat} (watcher : ConditionalWatcher r observedThrough events)
    (complete : DeadlinesCovered r observedThrough events) (fast : r < vault.delay) :
    W events := by
  apply watcher_window trace ?_ fast
  induction trace with
  | nil => trivial
  | cons _ step tail ih =>
    have coveredTail : DeadlinesCovered r observedThrough _ :=
      fun h a member nonowner => complete h a (List.mem_cons_of_mem _ member) nonowner
    cases step with
    | announce window =>
      refine ⟨fun nonowner => ?_, ih watcher.2 coveredTail⟩
      have due := complete _ _ List.mem_cons_self nonowner
      exact tail.knock_of_spend_before_maturity (watcher.1 nonowner due) (by omega)
    | finalize | cancel | veto | vetoBroken | migrate => exact ih watcher coveredTail

private def exampleVault (d : Nat) : Vault Unit := ⟨[()], d⟩
private def exampleStage (d : Nat) : Fin (exampleVault d).locks.length := ⟨0, Nat.zero_lt_succ _⟩
private def forged (d : Nat) : Announcement (List Nat) := ⟨.adversary, [7], d⟩

/-- A knock at maturity satisfies a response budget r ≥ d and violates W.
In this trace the ledger includes the knock and the coin freezes. -/
theorem window_can_fail (d r : Nat) (late : d ≤ r) :
    ∃ events : List (Event (List Nat)),
      Trace (exampleVault d) 0 (.idle (exampleStage d)) events d (.frozen (exampleStage d)) ∧
      RespondsWithin r events ∧ ¬ W events := by
  refine ⟨[⟨0, .announce (forged d)⟩, ⟨d, .knock .watcher (.veto .slotCollision)⟩],
    .cons (Nat.le_refl _) (.announce (by simp [exampleVault, forged]))
      (.cons (Nat.zero_le _) .veto .nil), ?_, ?_⟩
  · simpa [RespondsWithin, NextKnockAt, forged] using late
  · simp [W, NextKnockAt, forged]

/-- At the response deadline the pending instance is already gone, even
when finalization occurs in the deadline block itself. -/
theorem conditional_window_allows_forgery (d r : Nat) (late : d ≤ r) :
    ∃ events : List (Event (List Nat)),
      Trace (exampleVault d) 0 (.idle (exampleStage d)) events d
        (.finalized (exampleStage d) (forged d)) ∧
      DeadlinesCovered r r events ∧ ConditionalWatcher r r events ∧
      (forged d).origin ≠ .owner ∧ ¬ W events := by
  refine ⟨[⟨0, .announce (forged d)⟩, ⟨d, .finalize .adversary [7]⟩],
    .cons (Nat.le_refl _) (.announce (by simp [exampleVault, forged]))
      (.cons (Nat.zero_le _) (.finalize (Nat.le_refl _)) .nil), ?_, ?_, by simp [forged], ?_⟩
  · intro h a member _
    simp at member
    obtain ⟨rfl, _⟩ := member
    simp
  · simpa [ConditionalWatcher, NextSpendBy, forged] using late
  · simp [W, NextKnockAt, forged]

/-- With no watcher, the forged outputs can be finalized exactly at maturity. -/
theorem without_w_forgery_finalizes :
    ∃ events,
      Trace (exampleVault 2) 0 (.idle (exampleStage 2)) events 2
        (.finalized (exampleStage 2) (forged 2)) ∧
      (forged 2).origin ≠ .owner ∧ ¬ W events := by
  refine ⟨[⟨0, .announce (forged 2)⟩, ⟨2, .finalize .adversary [7]⟩],
    .cons (by decide) (.announce (by decide)) (.cons (by decide) (.finalize (by decide)) .nil),
    by decide, ?_⟩
  simp [W, NextKnockAt, forged]

end Tripwire
