---- MODULE LazyReplicas ----
\* One derivation (a process step in another device's fact) folded by two replicas: an eager one,
\* which executes every derivation it folds, and a lazy one, which pays only for what its user
\* demands (docs/LAZY_REPLICAS.md). The lazy replica takes an eligible claim when one arrived. With
\* none it leaves the step pending until its user acts on the step's topic or the grace for a late
\* claim passes, and then executes it. It re-executes a claimed step only when its verification
\* policy selects the step (`always`, or `sampled` picking it) or its user asks (explicit verify).
\* It reads the step's content (the process state the output names) only when something observes
\* the topic or it executes the step. It releases a result (a final read, an effect, a checkpoint)
\* only from a claimed or executed answer, and under `always` only from an executed one.
\*
\* Assumptions: execution is deterministic (an honest claim names the output execution gives); the
\* claim is eligible (DerivedCommands checks deciders, read sets and bans). Demand is local: a
\* lease rises (observe, act) and is released, any number of times; work done under a lease stays
\* done, so the checks name the demand at the moment of the work (`actAtExec`, `seenAtFetch`).
EXTENDS Naturals
VARIABLES out, basis, fetched, claimed, honest, demand, graceOver, explicit, execWhy, claimAtExec, released, policy, picked, actAtExec, seenAtFetch
vars == <<out, basis, fetched, claimed, honest, demand, graceOver, explicit, execWhy, claimAtExec, released, policy, picked, actAtExec, seenAtFetch>>
Replicas == {"eager", "lazy"}
Rank(l) == IF l = "none" THEN 0 ELSE IF l = "observe" THEN 1 ELSE 2
Truth == "accept"
Claimed == IF honest THEN Truth ELSE "reject"
\* The verification policy selects this step: always, a sampled pick, or the user's explicit verify.
Selected == policy = "always" \/ (policy = "sampled" /\ picked) \/ explicit
Init ==
  /\ out = [r \in Replicas |-> "none"]
  /\ basis = [r \in Replicas |-> "none"]
  /\ fetched = [r \in Replicas |-> FALSE]
  /\ claimed = FALSE /\ honest \in BOOLEAN
  /\ demand = "none" /\ graceOver = FALSE /\ explicit = FALSE
  /\ execWhy = "none" /\ claimAtExec = FALSE
  /\ released = [r \in Replicas |-> FALSE]
  /\ policy \in {"never", "sampled", "always"} /\ picked \in BOOLEAN
  /\ actAtExec = FALSE /\ seenAtFetch = FALSE
\* A claim reaches the replicas, of whichever device that ran it, after the write itself (it may never arrive: offline, or too large to send).
ClaimArrives ==
  /\ ~claimed
  /\ claimed' = TRUE
  /\ UNCHANGED <<out, basis, fetched, honest, demand, graceOver, explicit, execWhy, claimAtExec, released, policy, picked, actAtExec, seenAtFetch>>
\* The lazy replica's user opens (observe) or interacts with (act) the step's topic.
Demand(l) ==
  /\ Rank(l) > Rank(demand)
  /\ demand' = l
  /\ UNCHANGED <<out, basis, fetched, claimed, honest, graceOver, explicit, execWhy, claimAtExec, released, policy, picked, actAtExec, seenAtFetch>>
\* The window closes: the lease is released (and may be taken again).
ReleaseLease ==
  /\ demand # "none"
  /\ demand' = "none"
  /\ UNCHANGED <<out, basis, fetched, claimed, honest, graceOver, explicit, execWhy, claimAtExec, released, policy, picked, actAtExec, seenAtFetch>>
GraceElapses ==
  /\ ~graceOver
  /\ graceOver' = TRUE
  /\ UNCHANGED <<out, basis, fetched, claimed, honest, demand, explicit, execWhy, claimAtExec, released, policy, picked, actAtExec, seenAtFetch>>
\* The user presses Verify.
ExplicitVerify ==
  /\ ~explicit
  /\ explicit' = TRUE
  /\ UNCHANGED <<out, basis, fetched, claimed, honest, demand, graceOver, execWhy, claimAtExec, released, policy, picked, actAtExec, seenAtFetch>>
EagerExecute ==
  /\ basis["eager"] = "none"
  /\ out' = [out EXCEPT !["eager"] = Truth]
  /\ basis' = [basis EXCEPT !["eager"] = "executed"]
  /\ fetched' = [fetched EXCEPT !["eager"] = TRUE]
  /\ UNCHANGED <<claimed, honest, demand, graceOver, explicit, execWhy, claimAtExec, released, policy, picked, actAtExec, seenAtFetch>>
\* No claim yet and nobody needs the step here: the fold records it pending, unexecuted.
Defer ==
  /\ basis["lazy"] = "none" /\ ~claimed
  /\ demand # "act" /\ ~graceOver
  /\ basis' = [basis EXCEPT !["lazy"] = "pending"]
  /\ UNCHANGED <<out, fetched, claimed, honest, demand, graceOver, explicit, execWhy, claimAtExec, released, policy, picked, actAtExec, seenAtFetch>>
TakeClaim ==
  /\ basis["lazy"] \in {"none", "pending"} /\ claimed
  /\ out' = [out EXCEPT !["lazy"] = Claimed]
  /\ basis' = [basis EXCEPT !["lazy"] = "claimed"]
  /\ UNCHANGED <<fetched, claimed, honest, demand, graceOver, explicit, execWhy, claimAtExec, released, policy, picked, actAtExec, seenAtFetch>>
\* No claim, and the user acts on the topic or the grace passed: run it here (fetching its state).
LazyExecute ==
  /\ basis["lazy"] \in {"none", "pending"}
  /\ ~claimed
  /\ (demand = "act" \/ graceOver)
  /\ out' = [out EXCEPT !["lazy"] = Truth]
  /\ basis' = [basis EXCEPT !["lazy"] = "executed"]
  /\ fetched' = [fetched EXCEPT !["lazy"] = TRUE]
  /\ execWhy' = "unclaimed" /\ claimAtExec' = claimed /\ actAtExec' = (demand = "act")
  /\ UNCHANGED <<claimed, honest, demand, graceOver, explicit, released, policy, picked, seenAtFetch>>
\* Re-execute a claimed answer the policy selects; a contradicted claim is replaced (overturned).
Verify ==
  /\ basis["lazy"] = "claimed" /\ Selected
  /\ out' = [out EXCEPT !["lazy"] = Truth]
  /\ basis' = [basis EXCEPT !["lazy"] = "executed"]
  /\ fetched' = [fetched EXCEPT !["lazy"] = TRUE]
  /\ execWhy' = "verify" /\ claimAtExec' = claimed
  /\ UNCHANGED <<claimed, honest, demand, graceOver, explicit, released, policy, picked, actAtExec, seenAtFetch>>
\* Something observes the topic: it renders from the output, reading the content it names.
Read ==
  /\ ~fetched["lazy"] /\ basis["lazy"] \in {"claimed", "executed"}
  /\ demand # "none"
  /\ fetched' = [fetched EXCEPT !["lazy"] = TRUE] /\ seenAtFetch' = (demand # "none")
  /\ UNCHANGED <<out, basis, claimed, honest, demand, graceOver, explicit, execWhy, claimAtExec, released, policy, picked, actAtExec>>
Release(r) ==
  /\ ~released[r] /\ basis[r] \in {"claimed", "executed"}
  /\ (policy = "always" => basis[r] = "executed")
  /\ released' = [released EXCEPT ![r] = TRUE]
  /\ UNCHANGED <<out, basis, fetched, claimed, honest, demand, graceOver, explicit, execWhy, claimAtExec, policy, picked, actAtExec, seenAtFetch>>
Next ==
  \/ ClaimArrives \/ GraceElapses \/ ExplicitVerify \/ EagerExecute
  \/ \E l \in {"observe", "act"} : Demand(l)
  \/ ReleaseLease
  \/ Defer \/ TakeClaim \/ LazyExecute \/ Verify \/ Read
  \/ \E r \in Replicas : Release(r)
TypeOK ==
  /\ out \in [Replicas -> {"none", "accept", "reject"}]
  /\ basis \in [Replicas -> {"none", "pending", "claimed", "executed"}]
  /\ fetched \in [Replicas -> BOOLEAN]
  /\ claimed \in BOOLEAN /\ honest \in BOOLEAN /\ graceOver \in BOOLEAN /\ explicit \in BOOLEAN
  /\ demand \in {"none", "observe", "act"}
  /\ execWhy \in {"none", "unclaimed", "verify"} /\ claimAtExec \in BOOLEAN
  /\ released \in [Replicas -> BOOLEAN]
  /\ policy \in {"never", "sampled", "always"} /\ picked \in BOOLEAN
  /\ actAtExec \in BOOLEAN /\ seenAtFetch \in BOOLEAN
\* The lazy replica runs a step only when no claim answers it, or to verify a claim its policy picks.
NoExecutionOverAcceptableClaim == execWhy = "unclaimed" => ~claimAtExec
VerifiesOnlySelected == execWhy = "verify" => Selected
\* It runs an unclaimed step only for a user acting on it or after the grace for a late claim.
UnclaimedRunsOnNeed == execWhy = "unclaimed" => (actAtExec \/ graceOver)
\* It fetches a step's content only when something observes the topic or it executes the step.
FetchOnlyOnDemand == fetched["lazy"] => (seenAtFetch \/ execWhy # "none")
PendingNeverReleased == \A r \in Replicas : released[r] => basis[r] \in {"claimed", "executed"}
AlwaysReleasesExecuted == \A r \in Replicas : (policy = "always" /\ released[r]) => basis[r] = "executed"
\* Tier 1: what the lazy replica executed (directly or verifying a claim) is what the eager one has.
ExecutedAgree == (basis["lazy"] = "executed" /\ basis["eager"] = "executed") => out["lazy"] = out["eager"]
\* An honest claim gives the eager replica's state without running anything.
HonestClaimAgrees == (honest /\ basis["lazy"] = "claimed" /\ basis["eager"] = "executed") => out["lazy"] = out["eager"]
====
