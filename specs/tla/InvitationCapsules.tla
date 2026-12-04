---- MODULE InvitationCapsules ----
EXTENDS Naturals, FiniteSets
\* Exact-recipient permits disclose keys but never confer ordinary membership.
VARIABLES epoch, permit, grant, joined, exposed, everExposed, unauthorizedWrite
vars == <<epoch, permit, grant, joined, exposed, everExposed, unauthorizedWrite>>
Init == /\ epoch = 0 /\ permit = "none" /\ grant = TRUE /\ joined = FALSE
        /\ exposed = {} /\ everExposed = {} /\ unauthorizedWrite = FALSE
ReceiveAllowed == grant /\ permit = "live"
MemberAllowed == grant /\ joined
Debt == epoch \in exposed /\ ~(ReceiveAllowed \/ MemberAllowed)
Prepare == /\ permit = "none" /\ grant
           /\ permit' = "live"
           /\ UNCHANGED <<epoch, grant, joined, exposed, everExposed, unauthorizedWrite>>
Disclose == /\ ReceiveAllowed
            /\ exposed' = exposed \cup {epoch}
            /\ everExposed' = everExposed \cup {epoch}
            /\ UNCHANGED <<epoch, permit, grant, joined, unauthorizedWrite>>
Join == /\ ReceiveAllowed /\ epoch \in exposed
        /\ joined' = TRUE
        /\ UNCHANGED <<epoch, permit, grant, exposed, everExposed, unauthorizedWrite>>
RevokePermit == /\ permit = "live" /\ permit' = "revoked"
                /\ UNCHANGED <<epoch, grant, joined, exposed, everExposed, unauthorizedWrite>>
RevokeSource == /\ grant /\ grant' = FALSE
                /\ UNCHANGED <<epoch, permit, joined, exposed, everExposed, unauthorizedWrite>>
Rotate == /\ epoch = 0 /\ epoch' = 1
          /\ permit' = "revoked"
          /\ UNCHANGED <<grant, joined, exposed, everExposed, unauthorizedWrite>>
Write == /\ MemberAllowed
         /\ unauthorizedWrite' = ~MemberAllowed
         /\ UNCHANGED <<epoch, permit, grant, joined, exposed, everExposed>>
Next == Prepare \/ Disclose \/ Join \/ RevokePermit \/ RevokeSource \/ Rotate \/ Write
TypeOK == /\ epoch \in 0..1 /\ permit \in {"none", "live", "revoked"}
          /\ grant \in BOOLEAN /\ joined \in BOOLEAN /\ unauthorizedWrite \in BOOLEAN
          /\ exposed \subseteq 0..1 /\ everExposed \subseteq 0..1
NoPermissionByPossession == ~unauthorizedWrite
ExposureSurvivesRevocation == exposed = everExposed
RevokedDisclosureRequiresRotation == (~grant /\ epoch \in everExposed) => Debt
====
