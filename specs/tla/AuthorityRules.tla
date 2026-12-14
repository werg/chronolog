---- MODULE AuthorityRules ----
\* Bounded model of programmable authority (docs/SOVEREIGN_DOMAINS.md §5, §7). The authority domain
\* folds its facts in authored order (slots 1..2). The rule set in force at a slot is the one the
\* facts before it bound: a rotation fact is judged by the rules in force at its own position. A fact
\* stands if the rules allow it and the pinned hook (any deterministic function of the fact: here
\* an arbitrary answer chosen when the fact is written) also allows it, so a hook only narrows. A
\* rotation to a set under which nobody could rotate again (bricking) is refused.
\*
\* Two replicas receive facts in any order. A replica's final cut passes a slot only once it holds
\* that slot's fact or the slot is closed (no fact will be accepted there: late). Decisions at or
\* below the cut are recorded and must never change, must agree between replicas, and must equal
\* what the full fold gives.
EXTENDS Naturals

Slots == 1..2
Reps == {1, 2}
P == {"p", "q"}
Acts == {"to1", "to2", "to0", "w"}

Target(a) == IF a = "to1" THEN "R1" ELSE IF a = "to2" THEN "R2" ELSE IF a = "to0" THEN "R0" ELSE "none"
\* R1: p administers; R2: q administers; R0: nobody does. Members write under R1 and R2.
Admin(R) == IF R = "R1" THEN {"p"} ELSE IF R = "R2" THEN {"q"} ELSE {}
Writers(R) == IF R = "R0" THEN {} ELSE P
RulesAllow(R, f) == IF f.act = "w" THEN f.author \in Writers(R) ELSE f.author \in Admin(R)
\* The non-bricking check: someone can still rotate under the target set
Live(X) == Admin(X) # {}
Ok(R, f) == RulesAllow(R, f) /\ f.hook /\ (f.act = "w" \/ Live(Target(f.act)))
After(R, f) == IF Ok(R, f) /\ f.act # "w" THEN Target(f.act) ELSE R

VARIABLES fact, closed, held, cut, decided
vars == <<fact, closed, held, cut, decided>>

None == [author |-> "none", act |-> "none", hook |-> FALSE]
Created(k) == fact[k] # None

Step(H, k, R) == IF k \in H THEN After(R, fact[k]) ELSE R
RulesAt(H, k) ==
  IF k = 1 THEN "R1"
  ELSE IF k = 2 THEN Step(H, 1, "R1")
  ELSE Step(H, 2, Step(H, 1, "R1"))
Outcome(H, k) == IF k \notin H THEN "none" ELSE IF Ok(RulesAt(H, k), fact[k]) THEN "acc" ELSE "ref"
All == {k \in Slots : Created(k)}

Init ==
  /\ fact = [k \in Slots |-> None]
  /\ closed = {}
  /\ held = [r \in Reps |-> {}]
  /\ cut = [r \in Reps |-> 0]
  /\ decided = [r \in Reps |-> [k \in Slots |-> "none"]]

Write(k, a, act, h) ==
  /\ ~Created(k)
  /\ k \notin closed
  /\ fact' = [fact EXCEPT ![k] = [author |-> a, act |-> act, hook |-> h]]
  /\ UNCHANGED <<closed, held, cut, decided>>

\* No fact will stand at slot k (the window closed with nothing listed)
Close(k) ==
  /\ ~Created(k)
  /\ k \notin closed
  /\ closed' = closed \cup {k}
  /\ UNCHANGED <<fact, held, cut, decided>>

Deliver(r, k) ==
  /\ Created(k)
  /\ held' = [held EXCEPT ![r] = held[r] \cup {k}]
  /\ UNCHANGED <<fact, closed, cut, decided>>

\* The final cut passes the next slot only once it is held or closed, and records its decision
Advance(r) ==
  /\ cut[r] < 2
  /\ (cut[r] + 1) \in held[r] \/ (cut[r] + 1) \in closed
  /\ cut' = [cut EXCEPT ![r] = cut[r] + 1]
  /\ decided' = [decided EXCEPT ![r][cut[r] + 1] = Outcome(held[r], cut[r] + 1)]
  /\ UNCHANGED <<fact, closed, held>>

Next ==
  \/ \E k \in Slots, a \in P, act \in Acts, h \in BOOLEAN : Write(k, a, act, h)
  \/ \E k \in Slots : Close(k)
  \/ \E r \in Reps, k \in Slots : Deliver(r, k)
  \/ \E r \in Reps : Advance(r)

\* A decided fact stood under the rules in force at its position, and its hook allowed it
RulesBound == \A r \in Reps, k \in Slots : decided[r][k] = "acc" => RulesAllow(RulesAt(All, k), fact[k])
HookNarrows == \A r \in Reps, k \in Slots : decided[r][k] = "acc" => fact[k].hook
\* What a replica decided never changes, and is what the full fold gives
DecidedStable == \A r \in Reps, k \in Slots : k <= cut[r] => decided[r][k] = Outcome(All, k)
Agreement == \A k \in Slots : (decided[1][k] # "none" /\ decided[2][k] # "none") => decided[1][k] = decided[2][k]
\* Whatever rotations stand, someone can still rotate the rules
NeverBricked == Live(RulesAt(All, 3))
====
