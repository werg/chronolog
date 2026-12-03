---- MODULE LegacyStoreMigration ----
\* Local upgrade of a shared legacy CAS: retain all physical bodies, then install
\* only grants selected from the frozen, authenticated pre-upgrade log evidence.
\* New references are adversarial; hashes/links never amend the selected grants.
\* Durable phase, selection, owners and grants survive a lost reply or crash.
EXTENDS Naturals

Nodes == {1, 2, 3, 4}
Scopes == {"alpha", "beta", "new"}
LegacyScopes == {"alpha", "beta"}
FrozenRoots(s) == IF s = "alpha" THEN {1, 3} ELSE IF s = "beta" THEN {2, 3} ELSE {}

VARIABLES phase, selected, retained, grants, newRefs, alive, present, gcRan
vars == <<phase, selected, retained, grants, newRefs, alive, present, gcRan>>

Init ==
  /\ phase = "preparing"
  /\ selected = [s \in Scopes |-> {}]
  /\ retained = {}
  /\ grants = [s \in Scopes |-> {}]
  /\ newRefs = {}
  /\ alive = TRUE
  /\ present = Nodes
  /\ gcRan = FALSE

Select ==
  /\ alive
  /\ phase = "preparing"
  /\ selected' = [s \in Scopes |-> IF s \in LegacyScopes THEN FrozenRoots(s) ELSE {}]
  /\ phase' = "selected"
  /\ UNCHANGED <<retained, grants, newRefs, alive, present, gcRan>>

Retain(n) ==
  /\ alive
  /\ phase = "selected"
  /\ n \in Nodes
  /\ retained' = retained \cup {n}
  /\ UNCHANGED <<phase, selected, grants, newRefs, alive, present, gcRan>>

StartInstalling ==
  /\ alive
  /\ phase = "selected"
  /\ retained = Nodes
  /\ phase' = "installing"
  /\ UNCHANGED <<selected, retained, grants, newRefs, alive, present, gcRan>>

Install(s, n) ==
  /\ alive
  /\ phase = "installing"
  /\ s \in Scopes
  /\ n \in selected[s]
  /\ grants' = [grants EXCEPT ![s] = @ \cup {n}]
  /\ UNCHANGED <<phase, selected, retained, newRefs, alive, present, gcRan>>

Finish ==
  /\ alive
  /\ phase = "installing"
  /\ grants = selected
  /\ retained = Nodes
  /\ phase' = "ready"
  /\ UNCHANGED <<selected, retained, grants, newRefs, alive, present, gcRan>>

Reference(n) ==
  /\ alive
  /\ n \in Nodes
  /\ newRefs' = newRefs \cup {n}
  /\ UNCHANGED <<phase, selected, retained, grants, alive, present, gcRan>>

Collect ==
  /\ alive
  /\ retained = Nodes
  /\ phase \in {"installing", "ready"}
  /\ present' = present \cap retained
  /\ gcRan' = TRUE
  /\ UNCHANGED <<phase, selected, retained, grants, newRefs, alive>>

Crash ==
  /\ alive
  /\ alive' = FALSE
  /\ UNCHANGED <<phase, selected, retained, grants, newRefs, present, gcRan>>

Resume ==
  /\ ~alive
  /\ alive' = TRUE
  /\ UNCHANGED <<phase, selected, retained, grants, newRefs, present, gcRan>>

Next ==
  \/ Select
  \/ \E n \in Nodes : Retain(n) \/ Reference(n)
  \/ StartInstalling
  \/ \E s \in Scopes, n \in Nodes : Install(s, n)
  \/ Finish
  \/ Collect
  \/ Crash
  \/ Resume

TypeOK ==
  /\ phase \in {"preparing", "selected", "installing", "ready"}
  /\ selected \in [Scopes -> SUBSET Nodes]
  /\ retained \subseteq Nodes
  /\ grants \in [Scopes -> SUBSET Nodes]
  /\ newRefs \subseteq Nodes
  /\ alive \in BOOLEAN
  /\ present \subseteq Nodes
  /\ gcRan \in BOOLEAN

SelectionFrozen == phase # "preparing" => selected = [s \in Scopes |-> FrozenRoots(s)]
GrantsRequireSelection == \A s \in Scopes : grants[s] \subseteq selected[s]
NoNewScopeGrant == grants["new"] = {}
UnknownStaysUngranted == \A s \in Scopes : 4 \notin grants[s]
NoPrematureCollection == gcRan => retained = Nodes
NoLegacyDataLoss == present = Nodes
ReadyIsComplete == phase = "ready" => (retained = Nodes /\ grants = selected)
====
