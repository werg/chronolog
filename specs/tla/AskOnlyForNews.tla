---- MODULE AskOnlyForNews ----
\* When a device asks its service for the entries of one domain, and when it needn't
\* (packages/peer-session/src/log-session.ts, `mayLack`, `#askNews` and `#pullDomain`; log-application.ts, `#heardChange`).
\* Every sync leaves out the domains of which this device knows that it has all (`sure`). It believes so from the moment
\* it asks, and whatever it hears meanwhile takes that back: the answer on its way may be older.
\*
\* The service stores entries 1..N in order. While a stream is open each one is told by a notice. A notice that names
\* something the device doesn't hold ends the belief. Links and notices bring entries too, and leave the cursor alone.
\* A stream that drops loses the notices on their way. When another opens the device can't tell what it missed, so it asks in one question
\* which domains have anything past its cursors (`LogService.newsSince`), and pulls only those.
\*
\* A stream that is dead and doesn't show it is left out: there the device asks the same question at its next sync after ten minutes.
EXTENDS Naturals
CONSTANT N

VARIABLES
  head,     \* Entries the service stores
  held,     \* Entries the device holds
  cursor,   \* It pulled all up to here
  sure,     \* It believes that it has all
  unsure,   \* It can't tell, and asks the question at its next sync
  open,     \* A stream is open
  told,     \* Entries whose notice is on its way
  asking,   \* "none", or what is on its way: the "question" or a "pull"
  answer    \* The service's answer to it: up to where it stores entries, 0 before it answered

vars == <<head, held, cursor, sure, unsure, open, told, asking, answer>>
Entries == 1..N

Init ==
  /\ head = 1 /\ held = {} /\ cursor = 0 /\ sure = FALSE /\ unsure = TRUE
  /\ open = FALSE /\ told = {} /\ asking = "none" /\ answer = 0

Store ==
  /\ head < N /\ head' = head + 1
  /\ told' = IF open THEN told \cup {head + 1} ELSE told
  /\ UNCHANGED <<held, cursor, sure, unsure, open, asking, answer>>

\* From a peer, or in the notice itself
Bring(i) ==
  /\ i <= head /\ i \notin held /\ held' = held \cup {i}
  /\ UNCHANGED <<head, cursor, sure, unsure, open, told, asking, answer>>

Hear(i) ==
  /\ i \in told /\ told' = told \ {i}
  /\ sure' = (sure /\ i \in held)
  /\ UNCHANGED <<head, held, cursor, unsure, open, asking, answer>>

Drop ==
  /\ open /\ open' = FALSE /\ told' = {}
  /\ UNCHANGED <<head, held, cursor, sure, unsure, asking, answer>>

Open ==
  /\ ~open /\ open' = TRUE /\ unsure' = TRUE /\ sure' = FALSE
  /\ UNCHANGED <<head, held, cursor, told, asking, answer>>

Question ==
  /\ asking = "none" /\ unsure
  /\ asking' = "question" /\ unsure' = FALSE /\ sure' = TRUE
  /\ UNCHANGED <<head, held, cursor, open, told, answer>>

Pull ==
  /\ asking = "none" /\ ~unsure /\ ~sure
  /\ asking' = "pull" /\ sure' = TRUE
  /\ UNCHANGED <<head, held, cursor, unsure, open, told, answer>>

Answer ==
  /\ asking # "none" /\ answer = 0 /\ answer' = head
  /\ UNCHANGED <<head, held, cursor, sure, unsure, open, told, asking>>

TakeAnswer ==
  /\ answer # 0 /\ asking' = "none" /\ answer' = 0
  /\ IF asking = "question"
     THEN sure' = (sure /\ cursor = answer) /\ UNCHANGED <<held, cursor>>
     ELSE held' = held \cup 1..answer /\ cursor' = answer /\ UNCHANGED sure
  /\ UNCHANGED <<head, unsure, open, told>>

\* The request got lost, and with it what the device believed
Fail ==
  /\ asking # "none" /\ asking' = "none" /\ answer' = 0 /\ sure' = FALSE
  /\ UNCHANGED <<head, held, cursor, unsure, open, told>>

Next ==
  \/ Store \/ Drop \/ Open \/ Question \/ Pull \/ Answer \/ TakeAnswer \/ Fail
  \/ \E i \in Entries : Bring(i) \/ Hear(i)

TypeOK ==
  /\ head \in 1..N /\ held \subseteq 1..head /\ cursor \in 0..head /\ told \subseteq 1..head
  /\ sure \in BOOLEAN /\ unsure \in BOOLEAN /\ open \in BOOLEAN
  /\ asking \in {"none", "question", "pull"} /\ answer \in 0..head
\* A pull goes on from the cursor, so nothing before it may be missing
CursorComplete == 1..cursor \subseteq held
\* With an open stream, whoever asks for nothing more, and has nothing on its way, has everything
NothingMissed == (open /\ sure /\ ~unsure /\ asking = "none" /\ told = {}) => held = 1..head
====
