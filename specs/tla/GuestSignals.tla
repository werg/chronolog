---- MODULE GuestSignals ----
\* Bounded model of who may send signals as a signed-in guest (packages/peer-session/src/
\* authority-credentials.ts `signedInGuestMaySignal`, log-session.ts `signedInGuest`,
\* log-service-runtime.ts; docs/PAGE_PEERS.md). One guest signer authors guest facts, each carrying
\* one of its sign-ins (an account credential with an issue and an expiry time) or none. A fact is
\* accepted when the log opens writes to signed-in guests and its sign-in holds at its time; any
\* other fact is refused. The relay and each device learn sign-ins only from the accepted facts they
\* fold, in any order, and keep the one that lasts longest per signer. At time `now` either one lets
\* the signer send signals when guest writes are open, the kept sign-in's window holds `now`, and
\* neither the signer's key nor the account is banned. Where anyone may write (`mode` "anyone"),
\* an anonymous signer may signal with no sign-in, but a ban still stops it: the ban is checked
\* before the anyone rule (`guestMaySignal`). The nearest refusals: no accepted fact with a
\* sign-in, a sign-in that expired, another signer's sign-in, a ban, in either mode.
EXTENDS Naturals, FiniteSets

CONSTANTS Tmax

Observers == {"relay", "device"}
\* Sign-ins of the signer: [issued, expires]; 0 is no sign-in
SignIns == {1, 2}
Issued == [c \in SignIns |-> IF c = 1 THEN 0 ELSE 1]
Expires == [c \in SignIns |-> IF c = 1 THEN 1 ELSE 2]
\* Facts: the sign-in each carries and its author time. Fact 3 carries sign-in 2 before it was
\* issued: the fold refuses it
Facts == {1, 2, 3}
Carries == [f \in Facts |-> IF f = 3 THEN 2 ELSE f]
At == [f \in Facts |-> IF f = 2 THEN 1 ELSE 0]
None == 0

VARIABLES
  now,       \* Time
  mode,      \* Who may write as a guest: "signedIn" or "anyone"
  open,      \* Guest writes are open
  banned,    \* The signer's key or account is banned
  accepted,  \* Facts the fold accepted
  refused,   \* Facts the fold refused
  seen,      \* Accepted facts each observer folded so far
  kept       \* The sign-in each observer keeps for the signer (None: none)

vars == <<now, mode, open, banned, accepted, refused, seen, kept>>

Holds(c, t) == c # None /\ Issued[c] <= t /\ t <= Expires[c]
Later(a, b) == IF a = None \/ Expires[b] > Expires[a] THEN b ELSE a

Init ==
  /\ now = 0
  /\ mode \in {"signedIn", "anyone"}
  /\ open \in BOOLEAN
  /\ banned = FALSE
  /\ accepted = {}
  /\ refused = {}
  /\ seen = [o \in Observers |-> {}]
  /\ kept = [o \in Observers |-> None]

\* The fold decides a guest fact: where only signed-in guests write, accepted only with a sign-in
\* valid at its time; where anyone writes, accepted when writes are open
Decide(f) ==
  /\ f \notin accepted \cup refused
  /\ IF open /\ (mode = "anyone" \/ Holds(Carries[f], At[f]))
       THEN accepted' = accepted \cup {f} /\ UNCHANGED refused
       ELSE refused' = refused \cup {f} /\ UNCHANGED accepted
  /\ UNCHANGED <<now, mode, open, banned, seen, kept>>

\* An observer folds an accepted fact and keeps the longer-lasting sign-in
Observe(o, f) ==
  /\ f \in accepted \ seen[o]
  /\ seen' = [seen EXCEPT ![o] = seen[o] \cup {f}]
  /\ kept' = [kept EXCEPT ![o] = Later(kept[o], Carries[f])]
  /\ UNCHANGED <<now, mode, open, banned, accepted, refused>>

Tick == now < Tmax /\ now' = now + 1 /\ UNCHANGED <<mode, open, banned, accepted, refused, seen, kept>>
Ban == ~banned /\ banned' = TRUE /\ UNCHANGED <<now, mode, open, accepted, refused, seen, kept>>

Next ==
  \/ \E f \in Facts : Decide(f)
  \/ \E o \in Observers, f \in Facts : Observe(o, f)
  \/ Tick
  \/ Ban

SignedInHolds(o) == kept[o] # None /\ Issued[kept[o]] <= now /\ now <= Expires[kept[o]]
\* The ban first, then the anyone rule, then the sign-in
MaySignal(o) == open /\ ~banned /\ (mode = "anyone" \/ SignedInHolds(o))

TypeOK ==
  /\ now \in 0..Tmax
  /\ mode \in {"signedIn", "anyone"}
  /\ accepted \cup refused \subseteq Facts
  /\ \A o \in Observers : seen[o] \subseteq Facts /\ kept[o] \in SignIns \cup {None}

\* Where only signed-in guests write: signals only on a sign-in an accepted fact of the signer
\* carried, while it holds, unbanned
OnlyAcceptedSignIns == \A o \in Observers :
  MaySignal(o) /\ mode = "signedIn" => ~banned /\ \E f \in accepted : Carries[f] # None /\ Holds(Carries[f], now)
\* An expired sign-in never signals, whatever earlier one was kept
NoSignalPastExpiry == \A o \in Observers : MaySignal(o) /\ mode = "signedIn" => now <= Expires[kept[o]]
\* A banned signer never signals, anonymous where anyone writes included
NoBannedSignal == \A o \in Observers : banned => ~MaySignal(o)
\* The relay and a device that folded the same accepted facts, in whatever order, decide alike
ObserversAgree == seen["relay"] = seen["device"] => MaySignal("relay") = MaySignal("device")
====
