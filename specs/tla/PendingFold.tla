---- MODULE PendingFold ----
\* A lazy replica folding a domain whose facts each ask for a derivation (a process step) that
\* another device ran (packages/peer-session/src/log-session.ts and
\* `claims-needed.ts`: how long a step is waited for goes by what the run would take here. That is
\* `grace`, which may pass at any time, also at once, and whom the replica asks changes nothing but when a claim arrives,
\* and neither does which device claims, since a claim may come at any time or never;
\* packages/materializer/src/derivation-table.ts; docs/LAZY_REPLICAS.md). The fold is sequential:
\* it takes a fact's step from a claim when one arrived, runs it when the user acts on the domain
\* (a write or a simulation) or the grace for a late claim passed, and otherwise stops before that
\* fact, pending: the fact has no outcome yet and nothing after it is folded. A claim that arrives
\* later folds on from the pending fact, never again from the start. The user's own write goes out at
\* once, before any of this, and is claimed in an entry of its own once it folded behind all of them;
\* a release (a final read, a checkpoint) runs the pending steps first. LazyReplicas.tla models one step's work and verification;
\* this model adds the order of a domain's facts.
EXTENDS Naturals

CONSTANTS N

Facts == 1..N

VARIABLES
  claimed,  \* A claim for the fact's step reached the replica
  basis,    \* How the replica knows the fact's step: "none", "claimed" or "executed"
  pos,      \* The fold holds facts 1..pos
  folds,    \* How many times each fact was folded to an outcome
  ran,      \* Steps run here, and whether a claim had arrived when each ran
  claimAtRun,
  act,      \* The user acts on the domain
  grace,    \* The grace for a late claim of this fact's step passed
  sent,     \* The user's own write is out
  attested, \* What the user's own write came to is claimed
  released  \* A result left the replica

vars == <<claimed, basis, pos, folds, ran, claimAtRun, act, grace, sent, attested, released>>

Init ==
  /\ claimed = [f \in Facts |-> FALSE]
  /\ basis = [f \in Facts |-> "none"]
  /\ pos = 0
  /\ folds = [f \in Facts |-> 0]
  /\ ran = [f \in Facts |-> FALSE]
  /\ claimAtRun = [f \in Facts |-> FALSE]
  /\ act = FALSE /\ grace = [f \in Facts |-> FALSE] /\ sent = FALSE /\ attested = FALSE /\ released = FALSE

\* A claim for one fact's step arrives; the fold goes on from where it stopped
ClaimArrives(f) ==
  /\ ~claimed[f]
  /\ claimed' = [claimed EXCEPT ![f] = TRUE]
  /\ UNCHANGED <<basis, pos, folds, ran, claimAtRun, act, grace, sent, attested, released>>

\* The next fact folds from its claim, or from a run here when it is needed; otherwise it waits
FoldNext ==
  /\ pos < N
  /\ LET f == pos + 1 IN
     \/ /\ basis[f] # "none" \/ claimed[f]
        /\ basis' = [basis EXCEPT ![f] = IF basis[f] = "none" THEN "claimed" ELSE basis[f]]
        /\ UNCHANGED <<ran, claimAtRun>>
     \/ /\ basis[f] = "none" /\ ~claimed[f]
        /\ act \/ grace[f]
        /\ basis' = [basis EXCEPT ![f] = "executed"]
        /\ ran' = [ran EXCEPT ![f] = TRUE]
        /\ claimAtRun' = [claimAtRun EXCEPT ![f] = claimed[f]]
  /\ pos' = pos + 1
  /\ folds' = [folds EXCEPT ![pos + 1] = folds[pos + 1] + 1]
  /\ UNCHANGED <<claimed, act, grace, sent, attested, released>>

Act == ~act /\ act' = TRUE /\ UNCHANGED <<claimed, basis, pos, folds, ran, claimAtRun, grace, sent, attested, released>>
Grace(f) == ~grace[f] /\ grace' = [grace EXCEPT ![f] = TRUE] /\ UNCHANGED <<claimed, basis, pos, folds, ran, claimAtRun, act, sent, attested, released>>

\* The user's write goes out wherever the fold stands, and its steps are needed here from then on
OwnWrite ==
  /\ ~sent
  /\ sent' = TRUE /\ act' = TRUE
  /\ UNCHANGED <<claimed, basis, pos, folds, ran, claimAtRun, grace, attested, released>>

\* What it came to is claimed, once it folded behind every fact before it
Attest ==
  /\ sent /\ ~attested
  /\ pos = N
  /\ attested' = TRUE
  /\ UNCHANGED <<claimed, basis, pos, folds, ran, claimAtRun, act, grace, sent, released>>

\* A final read or a checkpoint leaves the replica: nothing it rests on is pending
Release ==
  /\ ~released
  /\ pos = N
  /\ released' = TRUE
  /\ UNCHANGED <<claimed, basis, pos, folds, ran, claimAtRun, act, grace, sent, attested>>

Next ==
  \/ \E f \in Facts : ClaimArrives(f) \/ Grace(f)
  \/ FoldNext \/ Act \/ OwnWrite \/ Attest \/ Release

TypeOK ==
  /\ claimed \in [Facts -> BOOLEAN]
  /\ basis \in [Facts -> {"none", "claimed", "executed"}]
  /\ pos \in 0..N
  /\ folds \in [Facts -> 0..2]
  /\ ran \in [Facts -> BOOLEAN] /\ claimAtRun \in [Facts -> BOOLEAN]
  /\ act \in BOOLEAN /\ grace \in [Facts -> BOOLEAN] /\ sent \in BOOLEAN /\ attested \in BOOLEAN /\ released \in BOOLEAN

\* The fold holds a prefix: every fact in it has an answer, and none after a pending one
FoldedPrefixAnswered == \A f \in Facts : f <= pos => basis[f] # "none"
\* A claim that arrives late folds on from the pending fact: no fact is folded twice
FoldsOnce == \A f \in Facts : folds[f] <= 1
\* A step runs here only with no claim for it, and only when needed
UnclaimedRunsOnNeed == \A f \in Facts : ran[f] => (~claimAtRun[f] /\ (act \/ grace[f]))
\* What a write came to is claimed only after it is out and on the whole fold, and a release rests on no pending step
AttestOnWholeFold == attested => (sent /\ pos = N)
ReleaseWhole == released => \A f \in Facts : basis[f] # "none"
====
