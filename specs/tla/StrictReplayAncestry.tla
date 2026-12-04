---- MODULE StrictReplayAncestry ----
EXTENDS Naturals
VARIABLES origin, depth, signedClaim, foreignMemo, recomputed, accepted
vars == <<origin, depth, signedClaim, foreignMemo, recomputed, accepted>>
Init ==
  /\ origin = "root"
  /\ depth = 0
  /\ signedClaim = FALSE
  /\ foreignMemo = FALSE
  /\ recomputed = FALSE
  /\ accepted = FALSE
ChooseInput(o) ==
  /\ o \in {"root", "asserted-state", "branch"}
  /\ origin' = o
  /\ depth' = 0
  /\ signedClaim' = FALSE
  /\ foreignMemo' = FALSE
  /\ recomputed' = FALSE
  /\ accepted' = FALSE
AppendSuffix ==
  /\ depth < 3
  /\ depth' = depth + 1
  /\ recomputed' = FALSE
  /\ accepted' = FALSE
  /\ UNCHANGED <<origin, signedClaim, foreignMemo>>
ReceiveClaim ==
  /\ signedClaim' = TRUE
  /\ UNCHANGED <<origin, depth, foreignMemo, recomputed, accepted>>
LoadForeignMemo ==
  /\ foreignMemo' = TRUE
  /\ UNCHANGED <<origin, depth, signedClaim, recomputed, accepted>>
Replay ==
  /\ recomputed' = (origin = "root")
  /\ UNCHANGED <<origin, depth, signedClaim, foreignMemo, accepted>>
Accept ==
  /\ accepted' = recomputed
  /\ UNCHANGED <<origin, depth, signedClaim, foreignMemo, recomputed>>
Next ==
  \/ \E o \in {"root", "asserted-state", "branch"} : ChooseInput(o)
  \/ AppendSuffix
  \/ ReceiveClaim
  \/ LoadForeignMemo
  \/ Replay
  \/ Accept
TypeOK ==
  /\ origin \in {"root", "asserted-state", "branch"}
  /\ depth \in 0..3
  /\ signedClaim \in BOOLEAN
  /\ foreignMemo \in BOOLEAN
  /\ recomputed \in BOOLEAN
  /\ accepted \in BOOLEAN
StrictRequiresRoot == accepted => (origin = "root" /\ recomputed)
MemoCannotAuthorizeState == (foreignMemo /\ origin = "asserted-state") => ~accepted
====
