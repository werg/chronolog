---- MODULE PageLogCheckpoint ----
\* Page-log boot and reopen, distinct from TopicKernel snapshot verification.
\* A cold reader has one checkpoint at height 2 and a tail of two facts.
\* Each fault isolates a failed check, including unavailable private content.
\* Honest execution by an eligible signer is assumed, as in CRDT_CONTRACT.md.
\* A public checkpoint's bundle also carries its program working set: an altered node of it is the
\* "content" fault. On reopen the device may hold its own kept fold: "valid" when its digest of
\* the facts, authority and base it folded matches, "stale" when it does not, "none" otherwise.
EXTENDS Naturals

VARIABLES trust, eligibleAtClaim, eligibleNow, fault, kept, phase, base, cursor, folded, start, stopped

Inputs == <<trust, eligibleAtClaim, eligibleNow, fault, kept>>
Faults == {"none", "format", "chain", "authority", "signature", "root", "content"}
Height == 2
Tip == 4

Init ==
  /\ trust \in {"owners", "none"}
  /\ eligibleAtClaim \in BOOLEAN
  /\ eligibleNow \in BOOLEAN
  /\ fault \in Faults
  /\ kept \in {"valid", "stale", "none"}
  /\ phase = "cold"
  /\ base = 0 /\ cursor = 0 /\ folded = 0 /\ start = 0 /\ stopped = 0

\* The authority proof is tied to the domain statement, not to today's membership.
MayInstall ==
  /\ trust = "owners"
  /\ fault # "format"
  /\ fault # "chain"
  /\ fault # "authority"
  /\ fault # "signature"
  /\ eligibleAtClaim
  /\ fault # "root"
  /\ fault # "content"

Boot ==
  /\ phase = "cold"
  /\ phase' = "ready"
  /\ base' = IF MayInstall THEN Height ELSE 0
  /\ cursor' = IF MayInstall THEN Height ELSE 0
  /\ start' = IF MayInstall THEN Height ELSE 0
  /\ UNCHANGED <<Inputs, folded, stopped>>

Fold ==
  /\ phase # "cold" /\ cursor < Tip
  /\ cursor' = cursor + 1
  /\ folded' = folded + 1
  /\ UNCHANGED <<Inputs, phase, base, start, stopped>>

\* The reader still has its validated durable base. Count folds since restart. A valid kept fold
\* resumes where the device stopped; any other goes again from the base.
Resume == IF kept = "valid" THEN cursor ELSE base
Reopen ==
  /\ phase = "ready"
  /\ phase' = "warm"
  /\ stopped' = cursor
  /\ cursor' = Resume
  /\ start' = Resume
  /\ folded' = 0
  /\ UNCHANGED <<Inputs, base>>

Next == Boot \/ Fold \/ Reopen

TypeOK ==
  /\ phase \in {"cold", "ready", "warm"}
  /\ base \in {0, Height}
  /\ cursor \in 0..Tip /\ folded \in 0..Tip /\ start \in 0..Tip /\ stopped \in 0..Tip
ParanoidReplays == trust = "none" => base = 0
ValidBaseOnly == base = Height => (eligibleAtClaim /\ fault = "none")
PreferValidBase ==
  (phase # "cold" /\ trust = "owners" /\ eligibleAtClaim /\ fault = "none") => base = Height
\* Each open folds only facts past where it started, never before its base
TailOnly == cursor = start + folded /\ start >= base
\* A warm open with a valid kept fold folds nothing the device folded before it closed
KeptFoldResumes == (phase = "warm" /\ kept = "valid") => start = stopped
\* A kept fold whose digest does not match is never resumed from
StaleKeptRefolds == (phase = "warm" /\ kept # "valid") => start = base
====
