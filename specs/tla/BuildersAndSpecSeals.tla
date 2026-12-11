---- MODULE BuildersAndSpecSeals ----
\* Formal TLA+ specification of Chronolog's $builders challenge and appeal rounds
\* and $seals.specs Monotonic Governance + Refutation Freeze Ratchet.

EXTENDS Naturals, FiniteSets

CONSTANTS
  Verifiers     \* e.g. {"v1", "v2", "v3"}

VARIABLES
  sealGovernance,    \* "none" | "builders" | "sealed"
  sealOnRefuted,     \* "advisory" | "freeze"
  sealEngine,        \* 1 | 2
  pinnedEngine,      \* First engine sealed by the log, or 0 until sealing
  freezeRequired,    \* History bit, set on the first freeze policy
  admissionParanoid, \* BOOLEAN
  claimStatus,       \* "valid" | "open" | "claim-refuted" | "both-refuted" | "appeal" | "claim-upheld" | "faulted"
  votesRefute,       \* SUBSET Verifiers voting to refute
  votesUphold,       \* SUBSET Verifiers voting to uphold
  pinnedVerifiers,   \* Immutable verifier set pinned when sealGovernance = "sealed"
  topicFrozen        \* Derived write-freeze status on next app op

vars == <<
  sealGovernance, sealOnRefuted, sealEngine, pinnedEngine, freezeRequired, admissionParanoid,
  claimStatus, votesRefute, votesUphold, pinnedVerifiers, topicFrozen
>>

Quorum == 2
Refutations == {"claim-refuted", "both-refuted"}

IsRefutedForSeal(gov, status, vRef, vUp) ==
  IF gov = "sealed"
  THEN /\ Cardinality(vRef \cap pinnedVerifiers) >= Quorum
       /\ status \in {"claim-refuted", "both-refuted", "appeal", "claim-upheld"}
       /\ Cardinality(vUp \cap pinnedVerifiers) < Quorum
  ELSE status \in {"claim-refuted", "both-refuted", "appeal"}

EffectiveFrozen(gov, status, vRef, vUp, onRef, paranoid) ==
  /\ gov # "none"
  /\ (onRef = "freeze" \/ paranoid)
  /\ IsRefutedForSeal(gov, status, vRef, vUp)

TypeOK ==
  /\ sealGovernance \in {"none", "builders", "sealed"}
  /\ sealOnRefuted \in {"advisory", "freeze"}
  /\ sealEngine \in {1, 2}
  /\ pinnedEngine \in 0..2
  /\ freezeRequired \in BOOLEAN
  /\ admissionParanoid \in BOOLEAN
  /\ claimStatus \in {"valid", "open", "claim-refuted", "both-refuted", "appeal", "claim-upheld", "faulted"}
  /\ votesRefute \subseteq Verifiers
  /\ votesUphold \subseteq Verifiers
  /\ pinnedVerifiers \subseteq Verifiers
  /\ topicFrozen \in BOOLEAN

Init ==
  /\ sealGovernance = "none"
  /\ sealOnRefuted = "advisory"
  /\ sealEngine = 1
  /\ pinnedEngine = 0
  /\ freezeRequired = FALSE
  /\ admissionParanoid = FALSE
  /\ claimStatus = "valid"
  /\ votesRefute = {}
  /\ votesUphold = {}
  /\ pinnedVerifiers = {"v1", "v2"}
  /\ topicFrozen = FALSE

\* Install or monotonically tighten spec seal ("none" -> "builders" -> "sealed")
TightenSeal(gov, onRef) ==
  /\ gov \in {"builders", "sealed"}
  /\ onRef \in {"advisory", "freeze"}
  /\ (sealGovernance = "sealed" => gov = "sealed")
  /\ (sealOnRefuted = "freeze" => onRef = "freeze")
  /\ pinnedEngine' = IF pinnedEngine = 0 /\ gov = "sealed" THEN sealEngine ELSE pinnedEngine
  /\ freezeRequired' = (freezeRequired \/ onRef = "freeze")
  /\ sealGovernance' = gov
  /\ sealOnRefuted' = onRef
  /\ topicFrozen' = EffectiveFrozen(gov, claimStatus, votesRefute, votesUphold, onRef, admissionParanoid)
  /\ UNCHANGED <<sealEngine, admissionParanoid, claimStatus, votesRefute, votesUphold, pinnedVerifiers>>

\* Engine migration: forbidden when governance = "sealed"; under "builders" requires faulted verdict!
MigrateEngine ==
  /\ sealGovernance = "builders"
  /\ claimStatus = "faulted"
  /\ sealEngine = 1
  /\ sealEngine' = 2
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, pinnedEngine, freezeRequired, admissionParanoid, claimStatus, votesRefute, votesUphold, pinnedVerifiers, topicFrozen>>

ToggleParanoid(p) ==
  /\ p \in BOOLEAN
  /\ admissionParanoid' = p
  /\ topicFrozen' = EffectiveFrozen(sealGovernance, claimStatus, votesRefute, votesUphold, sealOnRefuted, p)
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, pinnedEngine, freezeRequired, claimStatus, votesRefute, votesUphold, pinnedVerifiers>>

OpenChallenge ==
  /\ claimStatus = "valid"
  /\ claimStatus' = "open"
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, pinnedEngine, freezeRequired, admissionParanoid, votesRefute, votesUphold, pinnedVerifiers, topicFrozen>>

\* The quorum can back the challenger or a third output (both original claims refuted).
VoteRefute(v, verdict) ==
  /\ claimStatus = "open"
  /\ v \in Verifiers
  /\ v \notin votesRefute /\ v \notin votesUphold
  /\ LET nextRef == votesRefute \cup {v}
         nextStatus == IF Cardinality(nextRef) >= Quorum THEN verdict ELSE "open"
     IN /\ votesRefute' = nextRef
        /\ claimStatus' = nextStatus
        /\ topicFrozen' = EffectiveFrozen(sealGovernance, nextStatus, nextRef, votesUphold, sealOnRefuted, admissionParanoid)
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, pinnedEngine, freezeRequired, admissionParanoid, votesUphold, pinnedVerifiers>>

\* A fault established for this exact engine and challenge lifts the refutation.
DeclareFault ==
  /\ claimStatus \in Refutations
  /\ claimStatus' = "faulted"
  /\ topicFrozen' = EffectiveFrozen(sealGovernance, "faulted", votesRefute, votesUphold, sealOnRefuted, admissionParanoid)
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, pinnedEngine, freezeRequired, admissionParanoid, votesRefute, votesUphold, pinnedVerifiers>>

\* The prior refuting votes are retained during the appeal.
Reopen ==
  /\ claimStatus \in Refutations
  /\ claimStatus' = "appeal"
  /\ topicFrozen' = EffectiveFrozen(sealGovernance, "appeal", votesRefute, votesUphold, sealOnRefuted, admissionParanoid)
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, pinnedEngine, freezeRequired, admissionParanoid, votesRefute, votesUphold, pinnedVerifiers>>

\* Any builders quorum can settle an appeal but sealed governance counts only pinned voters.
Uphold(voters) ==
  /\ claimStatus = "appeal"
  /\ Cardinality(voters) >= Quorum
  /\ claimStatus' = "claim-upheld"
  /\ votesUphold' = voters
  /\ topicFrozen' = EffectiveFrozen(sealGovernance, "claim-upheld", votesRefute, voters, sealOnRefuted, admissionParanoid)
  /\ UNCHANGED <<sealGovernance, sealOnRefuted, sealEngine, pinnedEngine, freezeRequired, admissionParanoid, votesRefute, pinnedVerifiers>>

Next ==
  \/ \E g \in {"builders", "sealed"}, r \in {"advisory", "freeze"} : TightenSeal(g, r)
  \/ MigrateEngine
  \/ \E p \in BOOLEAN : ToggleParanoid(p)
  \/ OpenChallenge
  \/ \E v \in Verifiers, r \in Refutations : VoteRefute(v, r)
  \/ DeclareFault
  \/ Reopen
  \/ \E voters \in SUBSET Verifiers : Uphold(voters)

\* ---- Invariants ----

\* 1. No single verifier can resolve a quorum challenge alone.
InvNoSinglePartyResolution ==
  claimStatus \in Refutations => Cardinality(votesRefute) >= Quorum

\* 2. Under governance = "sealed", engineRef is strictly immutable (never migrated).
InvConstitutionalEngineImmutable ==
  pinnedEngine = (IF sealGovernance = "sealed" THEN sealEngine ELSE 0)

InvFreezeMonotonic == freezeRequired => sealOnRefuted = "freeze"

InvMigrationRequiresFault == sealEngine = 2 => claimStatus = "faulted"

\* An ordinary quorum can refute a builders claim. Sealed claims count only pinned votes.
InvFreezeRequiresPinnedQuorum ==
  (sealGovernance = "sealed" /\ topicFrozen) => pinnedVerifiers \subseteq votesRefute

\* 3. Advisory mode in non-paranoid logs NEVER freezes topic writes (admins decide).
InvAdvisoryNeverFreezesNonParanoid ==
  (~admissionParanoid /\ sealOnRefuted = "advisory") => ~topicFrozen

\* 4. Paranoid mode ALWAYS freezes a sealed topic whose claim is validly refuted.
InvParanoidFreezesRefutedSeal ==
  (sealGovernance # "none" /\ admissionParanoid /\ IsRefutedForSeal(sealGovernance, claimStatus, votesRefute, votesUphold)) => topicFrozen

\* This instance has two pinned verifiers and a threshold of two.
InvAppealPreservesPinnedFreeze ==
  (sealGovernance = "sealed" /\ (admissionParanoid \/ sealOnRefuted = "freeze") /\
   pinnedVerifiers \subseteq votesRefute /\ claimStatus \in {"appeal", "claim-upheld"} /\
   ~(pinnedVerifiers \subseteq votesUphold)) => topicFrozen

InvOverturnClearsFreeze ==
  (claimStatus \in {"valid", "open", "faulted"} \/
   (claimStatus = "claim-upheld" /\ (sealGovernance # "sealed" \/ pinnedVerifiers \subseteq votesUphold)))
  => ~topicFrozen

====
