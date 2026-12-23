---- MODULE PageLogCheckpoint ----
\* Page-log boot and reopen, distinct from TopicKernel snapshot verification.
\* A cold reader has one checkpoint at height 2 and a tail of two facts.
\* Each fault isolates a failed check, including unavailable private content.
\* Honest execution by an eligible signer is assumed, as in CRDT_CONTRACT.md.
\* A public checkpoint's bundle also carries its program working set: an altered node of it is the
\* "content" fault. On reopen the device may hold its own kept fold: "valid" when its digest of
\* the facts, authority and base it folded matches, "stale" when it does not, "none" otherwise.
\* The authority has a checkpoint of its own, cut at `authorityCut`: it says how the authority stands
\* there, not how it stood before. The service gives the authority's history before that cut, or none,
\* or one that leaves a fact out or counts one refused as late ("partial").
EXTENDS Naturals

VARIABLES trust, eligibleAtClaim, eligibleNow, fault, kept, authorityCut, history, phase, base, cursor, folded, start, stopped, from, misjudged

Inputs == <<trust, eligibleAtClaim, eligibleNow, fault, kept, authorityCut, history>>
Faults == {"none", "format", "chain", "authority", "signature", "root", "content"}
Height == 2
Tip == 4

Init ==
  /\ trust \in {"owners", "none"}
  /\ eligibleAtClaim \in BOOLEAN
  /\ eligibleNow \in BOOLEAN
  /\ fault \in Faults
  /\ kept \in {"valid", "stale", "none"}
  /\ authorityCut \in 0..Tip
  /\ history \in {"whole", "partial", "none"}
  /\ from = 0 /\ misjudged = FALSE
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
  /\ from' = IF trust = "owners" THEN authorityCut ELSE 0
  /\ UNCHANGED <<Inputs, folded, stopped, misjudged>>

\* The authority's checkpoint names the facts it was folded from: only those count as its history
MayTakeHistory == history = "whole"
TakeHistory ==
  /\ phase # "cold" /\ from > 0
  /\ MayTakeHistory
  /\ from' = 0
  /\ misjudged' = (misjudged \/ history # "whole")
  /\ UNCHANGED <<Inputs, phase, base, cursor, folded, start, stopped>>

\* The authority answers for the time of the next fact, and of each one after it
Covered == cursor >= from
Fold ==
  /\ phase # "cold" /\ cursor < Tip
  /\ Covered
  /\ cursor' = cursor + 1
  /\ folded' = folded + 1
  /\ misjudged' = (misjudged \/ cursor < from)
  /\ UNCHANGED <<Inputs, phase, base, start, stopped, from>>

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
  /\ UNCHANGED <<Inputs, base, from, misjudged>>

Next == Boot \/ TakeHistory \/ Fold \/ Reopen

TypeOK ==
  /\ phase \in {"cold", "ready", "warm"}
  /\ base \in {0, Height}
  /\ from \in 0..Tip /\ misjudged \in BOOLEAN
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
\* Every fold judges a fact by the authority as it stood at the fact's time, as a full replay does
JudgedByItsTime == ~misjudged
====
