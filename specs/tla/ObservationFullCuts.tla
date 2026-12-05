---- MODULE ObservationFullCuts ----
EXTENDS Naturals, FiniteSets
\* Abstract observation readiness, not a proof of signature cryptography or application code.
\* Authenticated originals remain facts even when ordinary execution rejects a command.
\* Every newly learned input joins the required cut; a verdict is produced only by replay.
VARIABLES required, authenticated, executed, claim
vars == <<required, authenticated, executed, claim>>
Facts == {"grant", "revoke"}
Decision(cut) == IF "grant" \in cut /\ "revoke" \notin cut THEN "allow" ELSE "deny"
Init == /\ required = {} /\ authenticated = {} /\ executed = {} /\ claim = "none"
Discover(fact) == /\ fact \in Facts
                  /\ required' = required \cup {fact}
                  /\ claim' = IF fact \in executed THEN claim ELSE "none"
                  /\ UNCHANGED <<authenticated, executed>>
Authenticate(fact) == /\ fact \in Facts
                      /\ authenticated' = authenticated \cup {fact}
                      /\ UNCHANGED <<required, executed, claim>>
Replay == /\ required \subseteq authenticated
          /\ executed' = required
          /\ claim' = Decision(required)
          /\ UNCHANGED <<required, authenticated>>
Next == (\E fact \in Facts: Discover(fact) \/ Authenticate(fact)) \/ Replay
TypeOK == /\ required \subseteq Facts /\ authenticated \subseteq Facts /\ executed \subseteq Facts
          /\ claim \in {"none", "allow", "deny"}
NoCompleteWithoutOriginals == claim # "none" => executed \subseteq authenticated
NoStaleCoverage == claim # "none" => required \subseteq executed
NoMissedRevocation == "revoke" \in required => claim # "allow"
====
