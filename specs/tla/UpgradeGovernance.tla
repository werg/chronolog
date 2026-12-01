---- MODULE UpgradeGovernance ----
\* Formal TLA+ specification of Chronolog's per-topic authority-only reducer
\* upgrade governance ($builders.topicPolicies + attestedReducers + $seals).

EXTENDS Naturals, FiniteSets

CONSTANTS
  Topics,       \* e.g. {"ledger", "notes"}
  Modules       \* e.g. {"v1", "v2", "evil"}

VARIABLES
  activeModule,      \* [Topics -> Modules \cup {"deleted"}]
  topicProtected,    \* [Topics -> BOOLEAN] (direct topicPolicies[t], allowAdminBypass = FALSE)
  wildcardProtected, \* BOOLEAN (topicPolicies["*"], allowAdminBypass = FALSE)
  wildcardExceptions, \* SUBSET Topics (exact topic policies overriding the wildcard)
  trustedDefaults,    \* BOOLEAN (the inherited authority defaults still name the trusted authority)
  policySeal,        \* "open" | "append-only" | "frozen"
  reducersSealed,    \* BOOLEAN ($seals.reducers["$reducers"])
  attestedModules,   \* SUBSET Modules (validly signed by non-distrusted authority)
  authorityDistrusted\* BOOLEAN (whether authority was sanctioned/distrusted)

vars == <<
  activeModule, topicProtected, wildcardProtected, wildcardExceptions, trustedDefaults,
  policySeal, reducersSealed, attestedModules, authorityDistrusted
>>

IsProtected(t) == topicProtected[t] \/ (wildcardProtected /\ t \notin wildcardExceptions)

TypeOK ==
  /\ activeModule \in [Topics -> Modules \cup {"deleted"}]
  /\ topicProtected \in [Topics -> BOOLEAN]
  /\ wildcardProtected \in BOOLEAN
  /\ wildcardExceptions \subseteq Topics
  /\ trustedDefaults \in BOOLEAN
  /\ policySeal \in {"open", "append-only", "frozen"}
  /\ reducersSealed \in BOOLEAN
  /\ attestedModules \subseteq Modules
  /\ authorityDistrusted \in BOOLEAN

Init ==
  /\ activeModule = [t \in Topics |-> "v1"]
  /\ topicProtected = [t \in Topics |-> IF t = "ledger" THEN TRUE ELSE FALSE]
  /\ wildcardProtected \in BOOLEAN
  /\ wildcardExceptions = {}
  /\ trustedDefaults = TRUE
  /\ policySeal = "append-only"
  /\ reducersSealed = TRUE
  /\ attestedModules = {"v1"}
  /\ authorityDistrusted = FALSE

\* Authority signs an approved release module (only when authority is not distrusted).
AuthoritySign(m) ==
  /\ m \in Modules
  /\ m # "evil"
  /\ ~authorityDistrusted
  /\ attestedModules' = attestedModules \cup {m}
  /\ UNCHANGED <<activeModule, topicProtected, wildcardProtected, wildcardExceptions, trustedDefaults, policySeal, reducersSealed, authorityDistrusted>>

\* Authority is sanctioned/distrusted in $builders.
DistrustAuthority ==
  /\ ~authorityDistrusted
  /\ authorityDistrusted' = TRUE
  /\ UNCHANGED <<activeModule, topicProtected, wildcardProtected, wildcardExceptions, trustedDefaults, policySeal, reducersSealed, attestedModules>>

\* Admin upgrades a topic (either direct binding or via import alias swap).
\* If protected (direct or wildcard) with reducersSealed, requires m \in attestedModules and non-distrusted authority.
AdminUpgradeTopic(t, m) ==
  /\ t \in Topics
  /\ m \in Modules
  /\ activeModule[t] # "deleted"
  /\ (IsProtected(t) /\ reducersSealed) => (m \in attestedModules /\ ~authorityDistrusted)
  /\ activeModule' = [activeModule EXCEPT ![t] = m]
  /\ UNCHANGED <<topicProtected, wildcardProtected, wildcardExceptions, trustedDefaults, policySeal, reducersSealed, attestedModules, authorityDistrusted>>

\* Admin attempts to delete a topic; forbidden for any protected topic.
AdminDeleteTopic(t) ==
  /\ t \in Topics
  /\ activeModule[t] # "deleted"
  /\ ~(IsProtected(t) /\ reducersSealed)
  /\ activeModule' = [activeModule EXCEPT ![t] = "deleted"]
  /\ UNCHANGED <<topicProtected, wildcardProtected, wildcardExceptions, trustedDefaults, policySeal, reducersSealed, attestedModules, authorityDistrusted>>

\* Admin adds protection to an unprotected topic (allowed under open or append-only, forbidden under frozen).
AdminProtectTopic(t) ==
  /\ t \in Topics
  /\ policySeal # "frozen"
  /\ ~wildcardProtected \/ policySeal = "open"
  /\ ~topicProtected[t]
  /\ activeModule[t] \in attestedModules
  /\ topicProtected' = [topicProtected EXCEPT ![t] = TRUE]
  /\ UNCHANGED <<activeModule, wildcardProtected, wildcardExceptions, trustedDefaults, policySeal, reducersSealed, attestedModules, authorityDistrusted>>

\* Admin tries to remove a topic policy (only possible when policySeal = "open").
AdminRemovePolicy(t) ==
  /\ t \in Topics
  /\ policySeal = "open"
  /\ topicProtected[t]
  /\ topicProtected' = [topicProtected EXCEPT ![t] = FALSE]
  /\ UNCHANGED <<activeModule, wildcardProtected, wildcardExceptions, trustedDefaults, policySeal, reducersSealed, attestedModules, authorityDistrusted>>

\* The existing protected policies in this model inherit the authority defaults.
AdminChangeInheritedAuthority ==
  /\ policySeal = "open"
  /\ trustedDefaults' = FALSE
  /\ UNCHANGED <<activeModule, topicProtected, wildcardProtected, wildcardExceptions, policySeal, reducersSealed, attestedModules, authorityDistrusted>>

AdminAddWildcardException(t) ==
  /\ t \in Topics
  /\ wildcardProtected
  /\ policySeal = "open"
  /\ ~topicProtected[t]
  /\ wildcardExceptions' = wildcardExceptions \cup {t}
  /\ UNCHANGED <<activeModule, topicProtected, wildcardProtected, trustedDefaults, policySeal, reducersSealed, attestedModules, authorityDistrusted>>

\* Admin monotonically tightens policySeal ("open" -> "append-only" -> "frozen").
TightenPolicySeal(nextSeal) ==
  /\ nextSeal \in {"append-only", "frozen"}
  /\ (policySeal = "frozen" => nextSeal = "frozen")
  /\ (policySeal = "append-only" => nextSeal \in {"append-only", "frozen"})
  /\ policySeal' = nextSeal
  /\ UNCHANGED <<activeModule, topicProtected, wildcardProtected, wildcardExceptions, trustedDefaults, reducersSealed, attestedModules, authorityDistrusted>>

Next ==
  \/ \E m \in Modules : AuthoritySign(m)
  \/ DistrustAuthority
  \/ \E t \in Topics, m \in Modules : AdminUpgradeTopic(t, m)
  \/ \E t \in Topics : AdminDeleteTopic(t)
  \/ \E t \in Topics : AdminProtectTopic(t)
  \/ \E t \in Topics : AdminRemovePolicy(t)
  \/ AdminChangeInheritedAuthority
  \/ \E t \in Topics : AdminAddWildcardException(t)
  \/ \E s \in {"append-only", "frozen"} : TightenPolicySeal(s)

\* ---- Invariants ----

\* 1. Every protected topic always runs an authority-attested module (never an unattested/evil admin push).
InvProtectedTopicAlwaysAttested ==
  \A t \in Topics : (IsProtected(t) /\ reducersSealed) => activeModule[t] \in attestedModules

\* 2. No protected topic can ever be deleted while $reducers is sealed.
InvProtectedTopicNeverDeleted ==
  \A t \in Topics : (IsProtected(t) /\ reducersSealed) => activeModule[t] # "deleted"

\* 3. Once sealed as append-only or frozen, ledger's initial protection can never be removed.
InvSealedPolicyNeverWeakened ==
  policySeal \in {"append-only", "frozen"} =>
    /\ topicProtected["ledger"]
    /\ trustedDefaults
    /\ wildcardProtected => wildcardExceptions = {}

\* 4. An unattested "evil" module can never run on a protected topic.
InvEvilNeverRunsOnProtected ==
  \A t \in Topics : IsProtected(t) => activeModule[t] # "evil"

====
