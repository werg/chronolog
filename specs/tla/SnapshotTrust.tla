---- MODULE SnapshotTrust ----
\* Formal TLA+ specification of Chronolog's Snapshot Trust & Revocation protocol
\* (docs/CRDT_CONTRACT.md §4 & §7, packages/peer-session/src/snapshot.ts).
\*
\* Models:
\* - snapshotTrust policy: "verify" | "administrators" | "none"
\* - $admission.mode: "normal" | "paranoid" (paranoid forces effective trust = "none")
\* - Admin addition & removal (removing an admin downgrades/drops their bundles)
\* - Honest and forged (Byzantine) bundles from sealers
\* - Provisional adoption, reload persistence, background replay settlement/audit
\* - Explicit auditSnapshot() for trusted control bundles
\* - Own local cache sealing & checkpoint signing guard (CHECKPOINT_BASE_AUDIT_REQUIRED)
\* - In-memory #rejectedBundles (cleared on reload) vs persisted rejection

EXTENDS Naturals, FiniteSets

CONSTANTS
  Sealers,         \* Set of device public keys, e.g. {"s1", "s2"}
  Frontiers        \* Small set of frontier versions, e.g. {1, 2}

VARIABLES
  trustPolicy,       \* Stored $admission.snapshotTrust \in {"verify", "administrators", "none"}
  admissionMode,     \* $admission.mode \in {"normal", "paranoid"}
  admins,            \* Current active administrators (\subseteq Sealers)
  removedAdmins,     \* Permanently removed administrators (\subseteq Sealers)
  adoptedKind,       \* "none" | "provisional" | "admin-trusted" | "replayed"
  adoptedSealer,     \* Sealer of currently adopted foreign bundle, or "none"
  adoptedFrontier,   \* Frontier of currently adopted bundle (0 if none)
  adoptedScope,      \* "none" | "app" | "control"
  adoptedForged,     \* TRUE if the adopted bundle's roots do not match true replay
  ownCacheSealed,    \* TRUE if current adopted state was sealed into unconditional local cache
  checkpointSigned,  \* TRUE if current adopted state was used to sign an admission checkpoint
  rejectedMem,       \* In-memory #rejectedBundles: subset of Sealers \X Frontiers
  factsHeld          \* TRUE once all covered signed ops have arrived locally

vars == <<
  trustPolicy, admissionMode, admins, removedAdmins,
  adoptedKind, adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged,
  ownCacheSealed, checkpointSigned, rejectedMem, factsHeld
>>

EffectiveTrust ==
  IF admissionMode = "paranoid" THEN "none" ELSE trustPolicy

IsCurrentAdmin(s) == s \in admins /\ s \notin removedAdmins

TypeOK ==
  /\ trustPolicy \in {"verify", "administrators", "none"}
  /\ admissionMode \in {"normal", "paranoid"}
  /\ admins \subseteq Sealers
  /\ removedAdmins \subseteq Sealers
  /\ adoptedKind \in {"none", "provisional", "admin-trusted", "replayed"}
  /\ adoptedSealer \in Sealers \cup {"none"}
  /\ adoptedFrontier \in {0} \cup Frontiers
  /\ adoptedScope \in {"none", "app", "control"}
  /\ adoptedForged \in BOOLEAN
  /\ ownCacheSealed \in BOOLEAN
  /\ checkpointSigned \in BOOLEAN
  /\ rejectedMem \subseteq (Sealers \X Frontiers)
  /\ factsHeld \in BOOLEAN

Init ==
  /\ trustPolicy = "verify"
  /\ admissionMode = "normal"
  /\ admins = Sealers
  /\ removedAdmins = {}
  /\ adoptedKind = "none"
  /\ adoptedSealer = "none"
  /\ adoptedFrontier = 0
  /\ adoptedScope = "none"
  /\ adoptedForged = FALSE
  /\ ownCacheSealed = FALSE
  /\ checkpointSigned = FALSE
  /\ rejectedMem = {}
  /\ factsHeld = FALSE

\* Policy transition: setSnapshotTrust (re-evaluates active admin-trusted state)
SetTrustPolicy(p) ==
  /\ p \in {"verify", "administrators", "none"}
  /\ trustPolicy' = p
  /\ LET eff == IF admissionMode = "paranoid" THEN "none" ELSE p
     IN IF adoptedKind = "admin-trusted" /\ eff # "administrators"
        THEN IF adoptedScope = "control"
             THEN /\ adoptedKind' = "none"
                  /\ adoptedSealer' = "none"
                  /\ adoptedFrontier' = 0
                  /\ adoptedScope' = "none"
                  /\ adoptedForged' = FALSE
                  /\ ownCacheSealed' = FALSE
                  /\ checkpointSigned' = FALSE
             ELSE /\ adoptedKind' = "provisional"
                  /\ UNCHANGED <<adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged, ownCacheSealed, checkpointSigned>>
        ELSE UNCHANGED <<adoptedKind, adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged, ownCacheSealed, checkpointSigned>>
  /\ UNCHANGED <<admissionMode, admins, removedAdmins, rejectedMem, factsHeld>>

\* Toggle paranoid mode (re-judges admin-trusted state immediately)
SetAdmissionMode(m) ==
  /\ m \in {"normal", "paranoid"}
  /\ admissionMode' = m
  /\ IF m = "paranoid" /\ adoptedKind = "admin-trusted"
     THEN IF adoptedScope = "control"
          THEN /\ adoptedKind' = "none"
               /\ adoptedSealer' = "none"
               /\ adoptedFrontier' = 0
               /\ adoptedScope' = "none"
               /\ adoptedForged' = FALSE
               /\ ownCacheSealed' = FALSE
               /\ checkpointSigned' = FALSE
          ELSE /\ adoptedKind' = "provisional"
               /\ UNCHANGED <<adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged, ownCacheSealed, checkpointSigned>>
     ELSE UNCHANGED <<adoptedKind, adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged, ownCacheSealed, checkpointSigned>>
  /\ UNCHANGED <<trustPolicy, admins, removedAdmins, rejectedMem, factsHeld>>

\* Remove an administrator: immediately re-judges any admin-trusted bundle they sealed!
RemoveAdmin(s) ==
  /\ s \in admins
  /\ admins' = admins \ {s}
  /\ removedAdmins' = removedAdmins \cup {s}
  /\ IF adoptedKind = "admin-trusted" /\ adoptedSealer = s
     THEN IF adoptedScope = "control"
          THEN /\ adoptedKind' = "none"
               /\ adoptedSealer' = "none"
               /\ adoptedFrontier' = 0
               /\ adoptedScope' = "none"
               /\ adoptedForged' = FALSE
               /\ ownCacheSealed' = FALSE
               /\ checkpointSigned' = FALSE
          ELSE /\ adoptedKind' = "provisional"
               /\ UNCHANGED <<adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged, ownCacheSealed, checkpointSigned>>
     ELSE UNCHANGED <<adoptedKind, adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged, ownCacheSealed, checkpointSigned>>
  /\ UNCHANGED <<trustPolicy, admissionMode, rejectedMem, factsHeld>>

\* Receive a peer snapshot bundle (honest or forged)
AdoptForeignBundle(s, f, scope, forged) ==
  /\ s \in Sealers
  /\ f \in Frontiers
  /\ scope \in {"app", "control"}
  /\ forged \in BOOLEAN
  /\ adoptedKind = "none"
  /\ <<s, f>> \notin rejectedMem
  /\ EffectiveTrust # "none"
  /\ LET nextKind ==
       IF EffectiveTrust = "administrators" /\ IsCurrentAdmin(s)
       THEN "admin-trusted"
       ELSE "provisional"
     IN /\ adoptedKind' = nextKind
        /\ adoptedSealer' = s
        /\ adoptedFrontier' = f
        /\ adoptedScope' = scope
        /\ adoptedForged' = forged
        /\ ownCacheSealed' = FALSE
        /\ checkpointSigned' = FALSE
  /\ UNCHANGED <<trustPolicy, admissionMode, admins, removedAdmins, rejectedMem, factsHeld>>

\* All covered signed operations arrive locally
DeliverFacts ==
  /\ ~factsHeld
  /\ factsHeld' = TRUE
  /\ UNCHANGED <<
       trustPolicy, admissionMode, admins, removedAdmins,
       adoptedKind, adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged,
       ownCacheSealed, checkpointSigned, rejectedMem
     >>

\* Background replay settles provisional bundles (or app admin-trusted bundles),
\* OR explicit auditSnapshot() settles trusted control bundles.
SettleOrAudit ==
  /\ factsHeld
  /\ adoptedKind \in {"provisional", "admin-trusted"}
  /\ IF adoptedForged
     THEN \* Replay mismatch: discard bundle, record rejection, derive true replayed state
          /\ rejectedMem' = rejectedMem \cup {<<adoptedSealer, adoptedFrontier>>}
          /\ adoptedKind' = "replayed"
          /\ adoptedSealer' = "none"
          /\ adoptedForged' = FALSE
          /\ ownCacheSealed' = FALSE
          /\ checkpointSigned' = FALSE
          /\ UNCHANGED <<adoptedFrontier, adoptedScope>>
     ELSE \* Replay confirms bundle roots: promote to replayed!
          /\ adoptedKind' = "replayed"
          /\ adoptedSealer' = "none"
          /\ UNCHANGED <<adoptedFrontier, adoptedScope, adoptedForged, ownCacheSealed, checkpointSigned, rejectedMem>>
  /\ UNCHANGED <<trustPolicy, admissionMode, admins, removedAdmins, factsHeld>>

\* Seal current state into unconditional own local cache (ONLY allowed when replayed!)
SealOwnCache ==
  /\ adoptedKind = "replayed"
  /\ ~ownCacheSealed
  /\ ownCacheSealed' = TRUE
  /\ UNCHANGED <<
       trustPolicy, admissionMode, admins, removedAdmins,
       adoptedKind, adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged,
       checkpointSigned, rejectedMem, factsHeld
     >>

\* Sign admission checkpoint (ONLY allowed when replayed! CHECKPOINT_BASE_AUDIT_REQUIRED otherwise)
SignCheckpoint ==
  /\ adoptedKind = "replayed"
  /\ ~checkpointSigned
  /\ checkpointSigned' = TRUE
  /\ UNCHANGED <<
       trustPolicy, admissionMode, admins, removedAdmins,
       adoptedKind, adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged,
       ownCacheSealed, rejectedMem, factsHeld
     >>

\* Process reload: provisional & admin-trusted bundles persist across reload,
\* while in-memory #rejectedBundles clears (matching snapshot.ts current behavior).
Reload ==
  /\ rejectedMem' = {}
  /\ UNCHANGED <<
       trustPolicy, admissionMode, admins, removedAdmins,
       adoptedKind, adoptedSealer, adoptedFrontier, adoptedScope, adoptedForged,
       ownCacheSealed, checkpointSigned, factsHeld
     >>

Next ==
  \/ \E p \in {"verify", "administrators", "none"} : SetTrustPolicy(p)
  \/ \E m \in {"normal", "paranoid"} : SetAdmissionMode(m)
  \/ \E s \in Sealers : RemoveAdmin(s)
  \/ \E s \in Sealers, f \in Frontiers, sc \in {"app", "control"}, fg \in BOOLEAN :
       AdoptForeignBundle(s, f, sc, fg)
  \/ DeliverFacts
  \/ SettleOrAudit
  \/ SealOwnCache
  \/ SignCheckpoint
  \/ Reload

\* ---- Safety Invariants ----

\* 1. Paranoid mode ALWAYS forces effective trust to "none" and never leaves admin-trusted state active.
InvParanoidForcesNone ==
  admissionMode = "paranoid" => (EffectiveTrust = "none" /\ adoptedKind # "admin-trusted")

\* 2. A removed administrator's bundle is NEVER treated as admin-trusted.
InvRemovedAdminNeverTrusted ==
  adoptedKind = "admin-trusted" => IsCurrentAdmin(adoptedSealer)

\* 3. Provisional or un-audited admin-trusted state is NEVER sealed into unconditional own cache.
InvProvisionalNeverPromotedToOwnCache ==
  ownCacheSealed => (adoptedKind = "replayed" /\ ~adoptedForged)

\* 4. Un-audited / forged state is NEVER used to sign an admission checkpoint.
InvCheckpointRequiresReplayed ==
  checkpointSigned => (adoptedKind = "replayed" /\ ~adoptedForged)

\* 5. Replayed state can NEVER hold forged roots.
InvReplayedNeverForged ==
  adoptedKind = "replayed" => ~adoptedForged

====
