---- MODULE SpeculativePresentation ----
EXTENDS Naturals
VARIABLES candidate, originals, edited, durable, paranoid, member,
          basis, shown, readParanoid, readMember, authority, exported, cached
vars == <<candidate, originals, edited, durable, paranoid, member,
          basis, shown, readParanoid, readMember, authority, exported, cached>>
Verified == IF originals THEN 7 + edited ELSE edited
Init ==
  /\ candidate = 0 /\ originals = FALSE /\ edited = 0 /\ durable = FALSE
  /\ paranoid = FALSE /\ member = TRUE
  /\ basis = "replayed" /\ shown = 0 /\ readParanoid = FALSE /\ readMember = TRUE
  /\ authority = 0 /\ exported = 0 /\ cached = 0
Receive(v) ==
  /\ v \in {7, 9} /\ ~originals
  /\ candidate' = v
  /\ UNCHANGED <<originals, edited, durable, paranoid, member, basis, shown,
                 readParanoid, readMember, authority, exported, cached>>
Edit ==
  /\ edited = 0 /\ member
  /\ edited' = 1 /\ durable' = TRUE
  /\ UNCHANGED <<candidate, originals, paranoid, member, basis, shown,
                 readParanoid, readMember, authority, exported, cached>>
Policy(p, m) ==
  /\ paranoid' = p /\ member' = m
  /\ UNCHANGED <<candidate, originals, edited, durable, basis, shown,
                 readParanoid, readMember, authority, exported, cached>>
Read ==
  /\ basis' = IF candidate # 0 /\ ~paranoid /\ member THEN "provisional" ELSE "replayed"
  /\ shown' = IF candidate # 0 /\ ~paranoid /\ member THEN candidate + edited ELSE Verified
  /\ readParanoid' = paranoid /\ readMember' = member
  /\ UNCHANGED <<candidate, originals, edited, durable, paranoid, member, authority, exported, cached>>
Replay ==
  /\ originals' = TRUE /\ candidate' = 0
  /\ UNCHANGED <<edited, durable, paranoid, member, basis, shown,
                 readParanoid, readMember, authority, exported, cached>>
Export ==
  /\ exported' = Verified /\ cached' = Verified
  /\ authority' = IF originals THEN 1 ELSE 0
  /\ UNCHANGED <<candidate, originals, edited, durable, paranoid, member,
                 basis, shown, readParanoid, readMember>>
Next ==
  \/ \E v \in {7, 9} : Receive(v)
  \/ Edit
  \/ \E p \in BOOLEAN, m \in BOOLEAN : Policy(p, m)
  \/ Read \/ Replay \/ Export
TypeOK ==
  /\ candidate \in {0, 7, 9} /\ originals \in BOOLEAN
  /\ edited \in 0..1 /\ durable \in BOOLEAN /\ paranoid \in BOOLEAN /\ member \in BOOLEAN
  /\ basis \in {"replayed", "provisional"} /\ shown \in 0..10
  /\ readParanoid \in BOOLEAN /\ readMember \in BOOLEAN
  /\ authority \in 0..1 /\ exported \in 0..10 /\ cached \in 0..10
NoStrictPreview == (basis = "provisional") => (~readParanoid /\ readMember)
NoAuthorityFromPreview == authority = 1 => originals
NoCandidateExport == exported # 9 /\ exported # 10 /\ cached # 9 /\ cached # 10
EditsSurviveCorrection == edited = 1 => durable
====
