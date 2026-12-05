---- MODULE ReplaySequencePages ----
EXTENDS Naturals
\* Shared complete-cut replay continuation (abstract cache/readiness model). Version 1 introduces a
\* late earlier revocation; context 1 introduces a revocation in another domain.
\* Cached execution is valid only for the identical complete input cut, context and prefix.
VARIABLES version, context, cursor, revoked, claim
vars == <<version, context, cursor, revoked, claim>>
Length == IF version = 0 THEN 2 ELSE 3
Init == /\ version = 0 /\ context = 0 /\ cursor = 0 /\ revoked = FALSE /\ claim = "none"
VerifyPage == /\ cursor < Length
              /\ revoked' = (revoked \/ ((version = 1 \/ context = 1) /\ cursor = 0))
              /\ cursor' = cursor + 1
              /\ UNCHANGED <<version, context, claim>>
LateEarlier == /\ version = 0 /\ version' = 1
               /\ cursor' = 0 /\ revoked' = FALSE /\ claim' = "none"
               /\ UNCHANGED context
LearnContext == /\ context = 0 /\ context' = 1
                /\ cursor' = 0 /\ revoked' = FALSE /\ claim' = "none"
                /\ UNCHANGED version
ReuseCachedPrefix == /\ version = 0 /\ context = 0
                     /\ cursor' = Length /\ revoked' = FALSE /\ claim' = "none"
                     /\ UNCHANGED <<version, context>>
Publish == /\ cursor = Length
           /\ claim' = IF revoked THEN "deny" ELSE "allow"
           /\ UNCHANGED <<version, context, cursor, revoked>>
Next == VerifyPage \/ LateEarlier \/ LearnContext \/ ReuseCachedPrefix \/ Publish
TypeOK == /\ version \in 0..1 /\ context \in 0..1 /\ cursor \in 0..3 /\ revoked \in BOOLEAN
          /\ claim \in {"none", "allow", "deny"}
NoIncompleteVerdict == claim # "none" => cursor = Length
NoStalePrefixPermission == version = 1 => claim # "allow"
NoStaleContextPermission == context = 1 => claim # "allow"
====
