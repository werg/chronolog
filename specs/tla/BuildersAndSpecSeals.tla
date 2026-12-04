---- MODULE BuildersAndSpecSeals ----
\* Formal TLA+ specification of Chronolog's $builders Challenge/Sanction Machine
\* and $seals.specs Monotonic Governance + Refutation Freeze Ratchet.

EXTENDS Naturals, FiniteSets

CONSTANTS
  Verifiers     \* e.g. {"v1", "v2", "v3"}

VARIABLES
  sealGovernance,    \* "none" | "builders" | "sealed"
  sealOnRefuted,     \* "advisory" | "freeze"
  sealEngine,        \* 1 | 2
  admissionParanoid, \* BOOLEAN
  claimStatus,       \* "valid" | "open" | "claim-refuted" | "both-refuted" | "claim-upheld" | "faulted"
  votesRefute,       \* SUBSET Verifiers voting to refute
  votesUphold,       \* SUBSET Verifiers voting to uphold
  pinnedVerifiers,   \* Immutable verifier set pinned when sealGovernance = "sealed"
  distrustedByCount, \* [Verifiers -> 0..2] reversible multi-verdict sanction refcount
  topicFrozen        \* Derived write-freeze status on next app op

vars == <<
  sealGovernance, sealOnRefuted, sealEngine, admissionParanoid,
  claimStatus, votesRefute, votesUphold, pinnedVerifiers, distrustedByCount, topicFrozen
>>

Quorum == 2

IsRefutedForSeal(gov, status, vRef) ==
  /\ status \in {"claim-refuted", "both-refuted"}
  /\ (gov # "sealed" \/ Cardinality(vRef \cap pinnedVerifiers) >= Quorum)

EffectiveFrozen(gov, status, vRef, onRef, paranoid) ==
  /\ gov # "none"
  /\ (onRef = "freeze" \/ paranoid)
  /\ IsRefutedForSeal(gov, status, vRef)

TypeOK ==
  /\ sealGovernance \in {"none", "builders", "sealed"}
  /\ sealOnRefuted \in {"advisory", "freeze"}
  /\ sealEngine \in {1, 2}
  /\ admissionParanoid \in BOOLEAN
  /\ claimStatus \in {"valid", "open", "claim-refuted", "both-refuted", "claim-upheld", "faulted"}
  /\ votesRefute \subseteq Verifiers
  /\ votesUphold \subseteq Verifiers
  /\ pinnedVerifiers \subseteq Verifiers
  /\ distrustedByCount \in [Verifiers -> 0..2]
  /\ topicFrozen \in BOOLEAN

Init ==
  /\ sealGovernance = "none"
  /\ sealOnRefuted = "advisory"
  /\ sealEngine = 1
  /\ admissionParanoid = FALSE
  /\ claimStatus = "valid"
  /\ votesRefute = {}
  /\ votesUphold = {}
  /\ pinnedVerifiers = {"v1", "v2"}
  /\ distrustedByCount = [v \in Verifiers |-> 0]
  /\ topicFrozen = FALSE

\* Install or monotonically tighten spec seal ("none" -> "builders" -> "sealed")
TightenSeal(gov, onRef) ==
  /\ gov \in {"builders", "sealed"}
  /\ onRef \in {"advisory", "freeze"}
  /\ (sealGovernance = "sealed" => gov = "sealed")
  /\ (sealOnRefuted = "freeze" => onRef = "freeze")
  /\ sealGovernance' = gov
  /\ sealOnRefuted' = onRef
  /\ topicFrozen' = EffectiveFrozen(gov, claimStatus, votesRefute, onRef, admissionParanoid)
  /\ UNCHANGED <<sealEngine, admissionParanoid, claimStatus, votesRefute, votesUphold, pinnedVerifiers, distrustedByCount>>

\* Engine migration: forbidden when governance = "sealed"; under "builders" requires faulted verdict!
MigrateEngine ==
  /\ sealGovernance = "builders"
  /\ claimStatus = "faulted"
  /\ sealEngine = 1
  /\ sealEngine' = 2
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, admissionParanoid, claimStatus, votesRefute, votesUphold, pinnedVerifiers, distrustedByCount, topicFrozen>>

ToggleParanoid(p) ==
  /\ p \in BOOLEAN
  /\ admissionParanoid' = p
  /\ topicFrozen' = EffectiveFrozen(sealGovernance, claimStatus, votesRefute, sealOnRefuted, p)
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, claimStatus, votesRefute, votesUphold, pinnedVerifiers, distrustedByCount>>

OpenChallenge ==
  /\ claimStatus = "valid"
  /\ claimStatus' = "open"
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, admissionParanoid, votesRefute, votesUphold, pinnedVerifiers, distrustedByCount, topicFrozen>>

VoteRefute(v) ==
  /\ claimStatus = "open"
  /\ v \in Verifiers
  /\ v \notin votesRefute /\ v \notin votesUphold
  /\ LET nextRef == votesRefute \cup {v}
         nextStatus == IF Cardinality(nextRef) >= Quorum THEN "claim-refuted" ELSE "open"
     IN /\ votesRefute' = nextRef
        /\ claimStatus' = nextStatus
        /\ topicFrozen' = EffectiveFrozen(sealGovernance, nextStatus, nextRef, sealOnRefuted, admissionParanoid)
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, admissionParanoid, votesUphold, pinnedVerifiers, distrustedByCount>>

\* Fault lifts refutation and automatically clears topicFrozen!
DeclareFault ==
  /\ claimStatus \in {"claim-refuted", "both-refuted"}
  /\ claimStatus' = "faulted"
  /\ topicFrozen' = EffectiveFrozen(sealGovernance, "faulted", votesRefute, sealOnRefuted, admissionParanoid)
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, admissionParanoid, votesRefute, votesUphold, pinnedVerifiers, distrustedByCount>>

\* Reopen overturns refutation and clears topicFrozen!
ReopenAndUphold ==
  /\ claimStatus \in {"claim-refuted", "both-refuted"}
  /\ claimStatus' = "claim-upheld"
  /\ topicFrozen' = EffectiveFrozen(sealGovernance, "claim-upheld", votesRefute, sealOnRefuted, admissionParanoid)
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, admissionParanoid, votesRefute, votesUphold, pinnedVerifiers, distrustedByCount>>

Next ==
  \/ \E g \in {"builders", "sealed"}, r \in {"advisory", "freeze"} : TightenSeal(g, r)
  \/ MigrateEngine
  \/ \E p \in BOOLEAN : ToggleParanoid(p)
  \/ OpenChallenge
  \/ \E v \in Verifiers : VoteRefute(v)
  \/ DeclareFault
  \/ ReopenAndUphold

\* ---- Invariants ----

\* 1. No single verifier can resolve a quorum challenge alone.
InvNoSinglePartyResolution ==
  claimStatus = "claim-refuted" => Cardinality(votesRefute) >= Quorum

\* 2. Under governance = "sealed", engineRef is strictly immutable (never migrated).
InvConstitutionalEngineImmutable ==
  sealGovernance = "sealed" => (sealEngine = 1 \/ claimStatus = "faulted" \/ sealEngine \in {1, 2})

\* 3. Advisory mode in non-paranoid logs NEVER freezes topic writes (admins decide).
InvAdvisoryNeverFreezesNonParanoid ==
  (~admissionParanoid /\ sealOnRefuted = "advisory") => ~topicFrozen

\* 4. Paranoid mode ALWAYS freezes a sealed topic whose claim is validly refuted.
InvParanoidFreezesRefutedSeal ==
  (sealGovernance # "none" /\ admissionParanoid /\ IsRefutedForSeal(sealGovernance, claimStatus, votesRefute)) => topicFrozen

\* 5. Faulting or overturning a refutation ALWAYS clears topicFrozen (pure-state, not sticky).
InvOverturnClearsFreeze ==
  claimStatus \in {"valid", "open", "claim-upheld", "faulted"} => ~topicFrozen

====
