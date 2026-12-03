---- MODULE StrictReplayAncestry ----
\* Strict verification must not inherit the weaker assurance of compatibility
\* replay or a memo populated before the strict request. Wrapping another valid
\* suffix around an asserted prefix does not change that prefix's provenance.
EXTENDS Naturals

VARIABLES origin, depth, trustedShortcut, memoized, strictAccepted
vars == <<origin, depth, trustedShortcut, memoized, strictAccepted>>

Init ==
  /\ origin = "root"
  /\ depth = 0
  /\ trustedShortcut = FALSE
  /\ memoized = FALSE
  /\ strictAccepted = FALSE

ChooseInput(o, t) ==
  /\ o \in {"root", "asserted-state", "branch"}
  /\ t \in BOOLEAN
  /\ origin' = o
  /\ depth' = 0
  /\ trustedShortcut' = t
  /\ memoized' = FALSE
  /\ strictAccepted' = FALSE

AppendSuffix ==
  /\ depth < 3
  /\ depth' = depth + 1
  /\ memoized' = FALSE
  /\ strictAccepted' = FALSE
  /\ UNCHANGED <<origin, trustedShortcut>>

CompatibilityReplay ==
  /\ memoized' = ~trustedShortcut
  /\ UNCHANGED <<origin, depth, trustedShortcut, strictAccepted>>

StrictReplay ==
  /\ strictAccepted' = (origin = "root" /\ ~trustedShortcut)
  /\ UNCHANGED <<origin, depth, trustedShortcut, memoized>>

Next ==
  \/ \E o \in {"root", "asserted-state", "branch"}, t \in BOOLEAN : ChooseInput(o, t)
  \/ AppendSuffix
  \/ CompatibilityReplay
  \/ StrictReplay

TypeOK ==
  /\ origin \in {"root", "asserted-state", "branch"}
  /\ depth \in 0..3
  /\ trustedShortcut \in BOOLEAN
  /\ memoized \in BOOLEAN
  /\ strictAccepted \in BOOLEAN

StrictRequiresRoot == strictAccepted => (origin = "root" /\ ~trustedShortcut)
MemoCannotAuthorizeState == (memoized /\ origin = "asserted-state") => ~strictAccepted
====
