---- MODULE EffectReleaseAndDelivery ----
\* Models prefix-stable on-log effect release coupled to a durable fenced delivery supervisor
\* and cooperative (durable dedup) vs uncooperative (deduplication = none) sinks across
\* crashes, lost replies, lease expiry, and reconciliation.
EXTENDS Naturals

VARIABLES prefixStable, released, status, attempts, lease, mode, sideEffects, sinkReceipt

vars == <<prefixStable, released, status, attempts, lease, mode, sideEffects, sinkReceipt>>

Init ==
  /\ prefixStable \in BOOLEAN
  /\ released = FALSE
  /\ status = "none"
  /\ attempts = 0
  /\ lease = FALSE
  /\ mode \in {"cooperative", "uncooperative"}
  /\ sideEffects = 0
  /\ sinkReceipt = FALSE

\* Only a prefix-stable settled capture can authorize a release.
AuthorizeRelease ==
  /\ ~released
  /\ prefixStable = TRUE
  /\ released' = TRUE
  /\ UNCHANGED <<prefixStable, status, attempts, lease, mode, sideEffects, sinkReceipt>>

\* Sender durably acquires dispatch lease before contacting sink.
\* Never dispatches from completed, active lease, or uncooperative unknown state.
AcquireDispatch ==
  /\ released
  /\ attempts < 2
  /\ status # "completed"
  /\ ~(status = "dispatching" /\ lease)
  /\ ~(mode = "uncooperative" /\ attempts > 0)
  /\ status' = "dispatching"
  /\ attempts' = attempts + 1
  /\ lease' = TRUE
  /\ UNCHANGED <<prefixStable, released, mode, sideEffects, sinkReceipt>>

\* Sink executes the side effect (cooperative sink deduplicates if receipt already stored)
\* and reply arrives cleanly.
DispatchSuccess ==
  /\ status = "dispatching"
  /\ lease
  /\ sideEffects' = IF mode = "cooperative" /\ sinkReceipt THEN sideEffects ELSE sideEffects + 1
  /\ sinkReceipt' = TRUE
  /\ status' = "completed"
  /\ lease' = FALSE
  /\ UNCHANGED <<prefixStable, released, attempts, mode>>

\* Sink executes the side effect, but reply or sender ACK is lost -> outcomeUnknown.
DispatchLostReply ==
  /\ status = "dispatching"
  /\ lease
  /\ sideEffects' = IF mode = "cooperative" /\ sinkReceipt THEN sideEffects ELSE sideEffects + 1
  /\ sinkReceipt' = TRUE
  /\ status' = "unknown"
  /\ lease' = FALSE
  /\ UNCHANGED <<prefixStable, released, attempts, mode>>

\* Worker crashes or lease expires mid-dispatch without side effect yet occurring.
LeaseExpire ==
  /\ status = "dispatching"
  /\ lease
  /\ lease' = FALSE
  /\ UNCHANGED <<prefixStable, released, status, attempts, mode, sideEffects, sinkReceipt>>

\* Reconciliation lookup finds the committed sink receipt and finishes without re-dispatching.
ReconcileFound ==
  /\ status \in {"dispatching", "unknown"}
  /\ ~lease
  /\ sinkReceipt
  /\ status' = "completed"
  /\ UNCHANGED <<prefixStable, released, attempts, lease, mode, sideEffects, sinkReceipt>>

Stutter == UNCHANGED vars

Next ==
  \/ AuthorizeRelease
  \/ AcquireDispatch
  \/ DispatchSuccess
  \/ DispatchLostReply
  \/ LeaseExpire
  \/ ReconcileFound
  \/ Stutter

TypeOK ==
  /\ prefixStable \in BOOLEAN
  /\ released \in BOOLEAN
  /\ status \in {"none", "dispatching", "unknown", "completed"}
  /\ attempts \in 0..2
  /\ lease \in BOOLEAN
  /\ mode \in {"cooperative", "uncooperative"}
  /\ sideEffects \in 0..2
  /\ sinkReceipt \in BOOLEAN

ReleaseRequiresPrefixStability == released => prefixStable
AtMostOnceSideEffect == sideEffects <= 1
CompletedImpliesReceipt == (status = "completed") => sinkReceipt
UncooperativeSingleAttempt == (mode = "uncooperative") => attempts <= 1

====
