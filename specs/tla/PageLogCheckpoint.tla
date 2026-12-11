---- MODULE PageLogCheckpoint ----
\* Page-log boot and reopen, distinct from TopicKernel snapshot verification.
\* A cold reader has one checkpoint at height 2 and a tail of two facts.
\* Each fault isolates a failed check, including unavailable private content.
\* Honest execution by an eligible signer is assumed, as in CRDT_CONTRACT.md.
EXTENDS Naturals

VARIABLES trust, eligibleAtClaim, eligibleNow, fault, phase, base, cursor, folded

Inputs == <<trust, eligibleAtClaim, eligibleNow, fault>>
Faults == {"none", "format", "chain", "authority", "signature", "root", "content"}
Height == 2
Tip == 4

Init ==
  /\ trust \in {"owners", "none"}
  /\ eligibleAtClaim \in BOOLEAN
  /\ eligibleNow \in BOOLEAN
  /\ fault \in Faults
  /\ phase = "cold"
  /\ base = 0 /\ cursor = 0 /\ folded = 0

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
  /\ UNCHANGED <<Inputs, folded>>

Fold ==
  /\ phase # "cold" /\ cursor < Tip
  /\ cursor' = cursor + 1
  /\ folded' = folded + 1
  /\ UNCHANGED <<Inputs, phase, base>>

\* The reader still has its validated durable base. Count folds since restart.
Reopen ==
  /\ phase = "ready"
  /\ phase' = "warm"
  /\ cursor' = base
  /\ folded' = 0
  /\ UNCHANGED <<Inputs, base>>

Next == Boot \/ Fold \/ Reopen

TypeOK ==
  /\ phase \in {"cold", "ready", "warm"}
  /\ base \in {0, Height}
  /\ cursor \in 0..Tip /\ folded \in 0..Tip
ParanoidReplays == trust = "none" => base = 0
ValidBaseOnly == base = Height => (eligibleAtClaim /\ fault = "none")
PreferValidBase ==
  (phase # "cold" /\ trust = "owners" /\ eligibleAtClaim /\ fault = "none") => base = Height
TailOnly == cursor = base + folded
====
