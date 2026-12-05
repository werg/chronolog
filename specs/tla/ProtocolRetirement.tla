---- MODULE ProtocolRetirement ----
\* Two decision positions and two values. Verified acceptance is an external oracle;
\* this model checks the durable retirement contract, not consensus agreement.
\* Fencing and archival are separate atomic writes, so every intermediate crash state
\* remains reachable. Application restore never modifies signing safety.
EXTENDS Naturals, FiniteSets
Positions == {1,2}
Values == {1,2}
VARIABLES fence, captured, closedThrough, certified, journal, signed, archived,
          archivedSigned, published, unsafeSigning, appSnapshot
vars == <<fence,captured,closedThrough,certified,journal,signed,archived,archivedSigned,published,unsafeSigning,appSnapshot>>
Init == /\ fence = 0 /\ captured = 0 /\ closedThrough = 0 /\ certified = {}
        /\ journal = [p \in Positions |-> 0] /\ signed = [p \in Positions |-> 0]
        /\ archived = [p \in Positions |-> 0] /\ archivedSigned = [p \in Positions |-> 0]
        /\ published = {} /\ unsafeSigning = FALSE /\ appSnapshot = 0
Capture == /\ captured' = fence
           /\ UNCHANGED <<fence,closedThrough,certified,journal,signed,archived,archivedSigned,published,unsafeSigning,appSnapshot>>
Takeover == /\ fence < 1 /\ fence' = fence + 1
            /\ UNCHANGED <<captured,closedThrough,certified,journal,signed,archived,archivedSigned,published,unsafeSigning,appSnapshot>>
Persist(p,v) == /\ p \in Positions /\ v \in Values /\ captured = fence /\ p > closedThrough
                 /\ (journal[p] = 0 \/ journal[p] = v)
                 /\ journal' = [journal EXCEPT ![p] = v]
                 /\ UNCHANGED <<fence,captured,closedThrough,certified,signed,archived,archivedSigned,published,unsafeSigning,appSnapshot>>
Sign(p) == /\ p \in Positions /\ captured = fence /\ journal[p] # 0 /\ signed[p] = 0 /\ p > closedThrough
           /\ signed' = [signed EXCEPT ![p] = journal[p]]
           /\ unsafeSigning' = (p <= closedThrough)
           /\ UNCHANGED <<fence,captured,closedThrough,certified,journal,archived,archivedSigned,published,appSnapshot>>
Certify(p) == /\ p \in Positions /\ certified' = certified \cup {p}
              /\ UNCHANGED <<fence,captured,closedThrough,journal,signed,archived,archivedSigned,published,unsafeSigning,appSnapshot>>
FenceRetirement(p) == /\ p \in certified /\ captured = fence /\ p > closedThrough
                      /\ closedThrough' = p
                      /\ UNCHANGED <<fence,captured,certified,journal,signed,archived,archivedSigned,published,unsafeSigning,appSnapshot>>
Archive(p) == /\ p \in Positions /\ captured = fence /\ p <= closedThrough /\ journal[p] # 0
              /\ archived' = [archived EXCEPT ![p] = journal[p]]
              /\ archivedSigned' = [archivedSigned EXCEPT ![p] = signed[p]]
              /\ journal' = [journal EXCEPT ![p] = 0] /\ signed' = [signed EXCEPT ![p] = 0]
              /\ UNCHANGED <<fence,captured,closedThrough,certified,published,unsafeSigning,appSnapshot>>
Publish(p) == /\ p \in Positions /\ captured = fence /\ (signed[p] # 0 \/ archivedSigned[p] # 0)
              /\ published' = published \cup {<<p,IF signed[p] # 0 THEN signed[p] ELSE archivedSigned[p]>>}
              /\ UNCHANGED <<fence,captured,closedThrough,certified,journal,signed,archived,archivedSigned,unsafeSigning,appSnapshot>>
RestoreApplication == /\ appSnapshot' = IF appSnapshot = 0 THEN 1 ELSE 0
                      /\ UNCHANGED <<fence,captured,closedThrough,certified,journal,signed,archived,archivedSigned,published,unsafeSigning>>
Next == Capture \/ Takeover \/ (\E p \in Positions, v \in Values : Persist(p,v))
        \/ (\E p \in Positions : Sign(p) \/ Certify(p) \/ FenceRetirement(p) \/ Archive(p) \/ Publish(p))
        \/ RestoreApplication
TypeOK == /\ fence \in 0..1 /\ captured \in 0..1 /\ closedThrough \in 0..2
          /\ certified \subseteq Positions /\ appSnapshot \in 0..1 /\ unsafeSigning \in BOOLEAN
          /\ journal \in [Positions -> 0..2] /\ signed \in [Positions -> 0..2]
          /\ archived \in [Positions -> 0..2] /\ archivedSigned \in [Positions -> 0..2]
NoRetiredSigning == ~unsafeSigning
DurableBeforeSigning == \A p \in Positions : signed[p] = 0 \/ signed[p] = journal[p]
ArchivedIdentity == \A p \in Positions : archivedSigned[p] = 0 \/ archivedSigned[p] = archived[p]
ArchivedFence == \A p \in Positions : archived[p] = 0 \/ p <= closedThrough
NoEquivocation == \A p \in Positions : Cardinality({entry \in published : entry[1] = p}) <= 1
====
