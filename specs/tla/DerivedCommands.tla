---- MODULE DerivedCommands ----
\* One machine command (a `chronolog:derive` derivation) folded by two replicas: a paranoid one,
\* which always executes, and a trusting one, which takes the submitter's claim when the claim's
\* read set holds for the drive as ordered. A concurrent drive write may be ordered before the
\* command (the drive the fold sees, `at`, may differ from the one the submitter saw, `seen`); the
\* command may or may not have read the file it wrote; the claim may be honest or not; a replica
\* may lack a content node (a host fault) until it fetches it.
\*
\* Releases are of two kinds. An irreversible release (a final read, an effect, an HTTP answer used
\* for one) follows the replica's release policy, `always` by default: only an executed answer. A
\* replica that opts out (`never`) releases a claimed one only once its claim's window closed
\* unchallenged. A published checkpoint follows the checkpoint policy: under `never` it may rest on
\* an unchallenged claim, since its readers trust the publisher's fold; under `always` it may not.
\* Display never waits on either: what a replica shows is its fold, whatever its basis.
\*
\* Assumptions: execution is deterministic; a run that observes the same values computes the same
\* output (read-set completeness); a dishonest claim that holds for the drive is challenged by some
\* executing replica before its challenge window closes.
\*
\* A challenged claim is never taken again as a claim's word: a trusting replica that rewinds it
\* executes the command (a page log's verifier re-executes an overturned answer, `onOverturn`).
EXTENDS Naturals
VARIABLES out, basis, missing, challenged, closed, released, reads, seen, at, honest, standing, published, effectVerify, checkpointVerify
vars == <<out, basis, missing, challenged, closed, released, reads, seen, at, honest, standing, published, effectVerify, checkpointVerify>>
Replicas == {"paranoid", "truster"}
\* The signer's standing (docs/AUTHORITY_MODEL.md): whether some grant gives it `decide` on the page,
\* whether that grant reaches it only through its sign-in (a grant to a group that sign-ins fill, or to its
\* account, for a key that has not joined), whether its fact carries a verified credential for that
\* sign-in, and whether its key or account is banned.
Standings == [holdsDecide : BOOLEAN, viaSignIn : BOOLEAN, verifiedCredential : BOOLEAN, banned : BOOLEAN]
CanDecide(s) == ~s.banned /\ s.holdsDecide /\ (s.viaSignIn => s.verifiedCredential)
decider == CanDecide(standing)
Other(o) == IF o = "accept" THEN "reject" ELSE "accept"
\* The command's outcome on the drive at version v: it depends on v only if it read the written file.
Truth(v) == IF reads /\ v = 1 THEN "reject" ELSE "accept"
Claimed == IF honest THEN Truth(seen) ELSE Other(Truth(seen))
\* The claim's read set holds for the drive as ordered.
Valid == ~reads \/ seen = at
Init ==
  /\ reads \in BOOLEAN /\ seen \in 0..1 /\ at \in 0..1 /\ honest \in BOOLEAN /\ standing \in Standings
  /\ out = [r \in Replicas |-> "none"]
  /\ basis = [r \in Replicas |-> "none"]
  /\ missing \in [Replicas -> BOOLEAN]
  /\ challenged = FALSE /\ closed = FALSE
  /\ released = [r \in Replicas |-> FALSE]
  /\ published = [r \in Replicas |-> FALSE]
  /\ effectVerify \in {"always", "never"} /\ checkpointVerify \in {"always", "never"}
Execute(r) ==
  /\ basis[r] = "none" /\ ~missing[r]
  /\ (r = "paranoid" \/ ~Valid \/ ~decider \/ challenged)
  /\ out' = [out EXCEPT ![r] = Truth(at)]
  /\ basis' = [basis EXCEPT ![r] = "executed"]
  /\ UNCHANGED <<missing, challenged, closed, released, reads, seen, at, honest, standing, published, effectVerify, checkpointVerify>>
FoldClaim(r) ==
  /\ basis[r] = "none" /\ r = "truster" /\ Valid /\ decider /\ ~challenged
  /\ out' = [out EXCEPT ![r] = Claimed]
  /\ basis' = [basis EXCEPT ![r] = "claimed"]
  /\ UNCHANGED <<missing, challenged, closed, released, reads, seen, at, honest, standing, published, effectVerify, checkpointVerify>>
Fetch(r) ==
  /\ missing[r]
  /\ missing' = [missing EXCEPT ![r] = FALSE]
  /\ UNCHANGED <<out, basis, challenged, closed, released, reads, seen, at, honest, standing, published, effectVerify, checkpointVerify>>
Challenge ==
  /\ ~challenged /\ ~closed /\ Valid /\ decider /\ Claimed # Truth(at)
  /\ \E r \in Replicas : basis[r] = "executed"
  /\ challenged' = TRUE
  /\ UNCHANGED <<out, basis, missing, closed, released, reads, seen, at, honest, standing, published, effectVerify, checkpointVerify>>
Rewind(r) ==
  /\ basis[r] = "claimed" /\ challenged
  /\ out' = [out EXCEPT ![r] = "none"]
  /\ basis' = [basis EXCEPT ![r] = "none"]
  /\ UNCHANGED <<missing, challenged, closed, released, reads, seen, at, honest, standing, published, effectVerify, checkpointVerify>>
Close ==
  /\ ~closed /\ (honest \/ challenged \/ ~Valid \/ ~decider)
  /\ closed' = TRUE
  /\ UNCHANGED <<out, basis, missing, challenged, released, reads, seen, at, honest, standing, published, effectVerify, checkpointVerify>>
Release(r) ==
  /\ ~released[r] /\ out[r] # "none"
  /\ (basis[r] = "executed" \/ (basis[r] = "claimed" /\ effectVerify = "never" /\ closed /\ ~challenged))
  /\ released' = [released EXCEPT ![r] = TRUE]
  /\ UNCHANGED <<out, basis, missing, challenged, closed, reads, seen, at, honest, standing, published, effectVerify, checkpointVerify>>
Publish(r) ==
  /\ ~published[r] /\ out[r] # "none"
  /\ (basis[r] = "executed" \/ (basis[r] = "claimed" /\ checkpointVerify = "never" /\ ~challenged))
  /\ published' = [published EXCEPT ![r] = TRUE]
  /\ UNCHANGED <<out, basis, missing, challenged, closed, released, reads, seen, at, honest, standing, effectVerify, checkpointVerify>>
Next ==
  \/ \E r \in Replicas : Execute(r) \/ FoldClaim(r) \/ Fetch(r) \/ Rewind(r) \/ Release(r) \/ Publish(r)
  \/ Challenge \/ Close
TypeOK ==
  /\ out \in [Replicas -> {"none", "accept", "reject"}]
  /\ basis \in [Replicas -> {"none", "executed", "claimed"}]
  /\ missing \in [Replicas -> BOOLEAN]
  /\ challenged \in BOOLEAN /\ closed \in BOOLEAN
  /\ released \in [Replicas -> BOOLEAN] /\ published \in [Replicas -> BOOLEAN]
  /\ effectVerify \in {"always", "never"} /\ checkpointVerify \in {"always", "never"}
  /\ reads \in BOOLEAN /\ seen \in 0..1 /\ at \in 0..1 /\ honest \in BOOLEAN /\ standing \in Standings
\* A replica's result is final when it executed, or took a claim whose window closed unchallenged.
Final(r) == basis[r] = "executed" \/ (basis[r] = "claimed" /\ closed /\ ~challenged)
ParanoidNeverFromClaims == basis["paranoid"] # "claimed"
NoBannedClaim == \A r \in Replicas : basis[r] = "claimed" => ~standing.banned
SignInRequiresCredential == \A r \in Replicas :
  (basis[r] = "claimed" /\ standing.viaSignIn) => standing.verifiedCredential
ClaimRequiresDecider == \A r \in Replicas : basis[r] = "claimed" => decider
\* An irreversible release rests on a claim only when the replica opted out of verifying it, and the
\* claim's window closed unchallenged.
NoReleaseFromChallengeableClaim == \A r \in Replicas : (released[r] /\ basis[r] = "claimed") => (closed /\ effectVerify = "never")
\* Under `always`, a published checkpoint rests on executed answers only.
CheckpointUnderAlwaysExecuted == \A r \in Replicas : (published[r] /\ checkpointVerify = "always") => basis[r] = "executed"
ReleasedIsExecutionResult == \A r \in Replicas : released[r] => out[r] = Truth(at)
\* No fact is accepted on one replica and rejected on another, once both are final.
FinalResultsAgree == \A r1, r2 \in Replicas : (Final(r1) /\ Final(r2)) => out[r1] = out[r2]
====
