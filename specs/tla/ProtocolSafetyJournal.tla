---- MODULE ProtocolSafetyJournal ----
\* Bounded durable-host model: one vote slot, two candidate values and three fences.
\* Application restore is independent of signing safety. Physical storage durability
\* is assumed; actual conditional-store crash tests exercise that implementation seam.
EXTENDS Naturals, FiniteSets
VARIABLES fence, captured, journalVote, signedVote, published, appSnapshot, unsafePublication
vars == <<fence,captured,journalVote,signedVote,published,appSnapshot,unsafePublication>>
Init == /\ fence = 0 /\ captured = 0 /\ journalVote = 0 /\ signedVote = 0
        /\ published = {} /\ appSnapshot = 0 /\ unsafePublication = FALSE
Capture == /\ captured' = fence
           /\ UNCHANGED <<fence,journalVote,signedVote,published,appSnapshot,unsafePublication>>
Takeover == /\ fence < 2 /\ fence' = fence + 1
            /\ UNCHANGED <<captured,journalVote,signedVote,published,appSnapshot,unsafePublication>>
Persist(v) == /\ v \in 1..2 /\ captured = fence
              /\ (journalVote = 0 \/ journalVote = v)
              /\ journalVote' = v
              /\ UNCHANGED <<fence,captured,signedVote,published,appSnapshot,unsafePublication>>
Sign == /\ journalVote # 0 /\ captured = fence
        /\ signedVote' = journalVote
        /\ UNCHANGED <<fence,captured,journalVote,published,appSnapshot,unsafePublication>>
Publish == /\ signedVote # 0 /\ captured = fence
           /\ published' = published \cup {signedVote}
           /\ unsafePublication' = (captured # fence)
           /\ UNCHANGED <<fence,captured,journalVote,signedVote,appSnapshot>>
RestoreApplication == /\ appSnapshot' = IF appSnapshot = 0 THEN 1 ELSE 0
                      /\ UNCHANGED <<fence,captured,journalVote,signedVote,published,unsafePublication>>
Next == Capture \/ Takeover \/ (\E v \in 1..2 : Persist(v)) \/ Sign \/ Publish \/ RestoreApplication
TypeOK == /\ fence \in 0..2 /\ captured \in 0..2 /\ journalVote \in 0..2
          /\ signedVote \in 0..2 /\ published \subseteq {1,2}
          /\ appSnapshot \in 0..1 /\ unsafePublication \in BOOLEAN
NoEquivocation == Cardinality(published) <= 1
DurableBeforeSigning == signedVote = 0 \/ signedVote = journalVote
DurableBeforePublication == published \subseteq {journalVote}
NoFencedPublication == ~unsafePublication
====
