---- MODULE AtomicOwnerDomains ----
\* Two owners published through one durable fence; one pending transaction and one captured read.
EXTENDS Naturals
VARIABLES revision, a, b, pending, base, target, reading, readBase, readA, readB, visible
vars == <<revision,a,b,pending,base,target,reading,readBase,readA,readB,visible>>
Init == /\ revision = 0 /\ a = 0 /\ b = 0 /\ pending = FALSE /\ base = 0 /\ target = 0
        /\ reading = FALSE /\ readBase = 0 /\ readA = 0 /\ readB = 0 /\ visible = FALSE
Prepare == /\ ~pending /\ revision < 2 /\ pending' = TRUE /\ base' = revision /\ target' = revision + 1
           /\ UNCHANGED <<revision,a,b,reading,readBase,readA,readB,visible>>
Publish == /\ pending /\ base = revision /\ revision < 2
           /\ revision' = revision + 1 /\ a' = target /\ b' = target /\ pending' = FALSE
           /\ UNCHANGED <<base,target,reading,readBase,readA,readB,visible>>
Competitor == /\ revision < 2 /\ revision' = revision + 1 /\ a' = revision + 1 /\ b' = revision + 1
              /\ UNCHANGED <<pending,base,target,reading,readBase,readA,readB,visible>>
Crash == /\ pending /\ pending' = FALSE
         /\ UNCHANGED <<revision,a,b,base,target,reading,readBase,readA,readB,visible>>
BeginRead == /\ ~reading /\ reading' = TRUE /\ readBase' = revision /\ readA' = a /\ visible' = FALSE
             /\ UNCHANGED <<revision,a,b,pending,base,target,readB>>
FinishRead == /\ reading /\ reading' = FALSE /\ readB' = b /\ visible' = (readBase = revision)
              /\ UNCHANGED <<revision,a,b,pending,base,target,readBase,readA>>
Next == Prepare \/ Publish \/ Competitor \/ Crash \/ BeginRead \/ FinishRead
TypeOK == /\ revision \in 0..2 /\ a \in 0..2 /\ b \in 0..2 /\ base \in 0..2 /\ target \in 0..2
          /\ readBase \in 0..2 /\ readA \in 0..2 /\ readB \in 0..2
          /\ pending \in BOOLEAN /\ reading \in BOOLEAN /\ visible \in BOOLEAN
AllOrNone == a = b
NoStalePublication == a = revision
CoherentRead == visible => readA = readB
====
