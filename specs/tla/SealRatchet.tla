---- MODULE SealRatchet ----
\* Bounded model of the seal ratchet (docs/AUTHORITY_MODEL.md §2.7, docs/SOVEREIGN_DOMAINS.md §4)
\* over topic bindings and registry entries, as the authority fold applies them. Only accepted facts
\* are actions: a refused fact or a no-op leaves the state as it was (a stutter).
\* - seal: freezes a topic's binding (`bind` on the topic) or a registry entry (`registry:<name>`).
\*   Seals are only ever added.
\* - bind: refused on a sealed topic; on a bound topic an identical bind is a no-op and any other is
\*   refused (AUTHORITY_BIND_EXISTS); an unbound topic takes the binding.
\* - rebind(from, to, init?): `from` is the program hash and revision the author saw. Refused on a
\*   sealed topic (even a no-op), refused on an unbound one; a no-op when the topic runs `to` already
\*   with that initial state (or none given); refused (AUTHORITY_REBIND_STALE) unless `from` is the
\*   current program hash and revision; else the program moves to `to`, the recorded initial state
\*   to the given one, if any, and the revision up by one. Live state is never reset (the engine
\*   seeds only a topic without one), so the model keeps only the recorded initial state.
\* - registry_entry: refused on a sealed entry, else the entry's ref changes.
\* Any author may submit any fact, in any order; a rebind's `from` is any program hash and revision
\* the topic has had (`history`): a stale view or a replay, from before an A -> B -> A round trip too.
\*
\* `fresh` records whether every accepted change named the exact current program hash and revision
\* as its `from`: no stale fact applies, even one whose program hash is current again.
\* `frozenB` and `frozenR` hold what a seal froze.
EXTENDS Naturals

Topics == {"t1"}
Programs == {"p1", "p2", "p3"}
Inits == {0, 1}
Keep == 9
MaxRev == 3
Revs == 0..MaxRev
Names == {"n1"}
Refs == {"r1", "r2"}

NoBind == [prog |-> "none", init |-> 0, rev |-> 0]
Bindings == {NoBind} \cup [prog : Programs, init : Inits, rev : Revs]

VARIABLES binding, history, registry, sealedB, sealedR, frozenB, frozenR, fresh
vars == <<binding, history, registry, sealedB, sealedR, frozenB, frozenR, fresh>>

\* A change of a bound topic names its exact current program hash and revision
Fresh(old, new, from, fromRev) == old = NoBind \/ old = new \/ (from = old.prog /\ fromRev = old.rev)

Init ==
  /\ binding = [t \in Topics |-> NoBind]
  /\ history = [t \in Topics |-> {}]
  /\ registry = [n \in Names |-> "r1"]
  /\ sealedB = {}
  /\ sealedR = {}
  /\ frozenB = [t \in Topics |-> NoBind]
  /\ frozenR = [n \in Names |-> "r1"]
  /\ fresh = TRUE

SealBinding(t) ==
  /\ t \notin sealedB
  /\ sealedB' = sealedB \cup {t}
  /\ frozenB' = [frozenB EXCEPT ![t] = binding[t]]
  /\ UNCHANGED <<binding, history, registry, sealedR, frozenR, fresh>>

SealEntry(n) ==
  /\ n \notin sealedR
  /\ sealedR' = sealedR \cup {n}
  /\ frozenR' = [frozenR EXCEPT ![n] = registry[n]]
  /\ UNCHANGED <<binding, history, registry, sealedB, frozenB, fresh>>

Bind(t, p, i) ==
  /\ t \notin sealedB
  /\ binding[t] = NoBind
  /\ LET next == [prog |-> p, init |-> i, rev |-> 0]
     IN /\ binding' = [binding EXCEPT ![t] = next]
        /\ history' = [history EXCEPT ![t] = @ \cup {<<p, 0>>}]
        /\ fresh' = (fresh /\ Fresh(binding[t], next, "bind", 0))
  /\ UNCHANGED <<registry, sealedB, sealedR, frozenB, frozenR>>

Rebind(t, f, fr, p, io) ==
  /\ ~(t \in sealedB)
  /\ binding[t] # NoBind
  /\ ~(binding[t].prog = p /\ (io = Keep \/ io = binding[t].init))
  /\ binding[t].prog = f
  /\ binding[t].rev = fr
  /\ binding[t].rev < MaxRev
  /\ LET next == [prog |-> p, init |-> IF io = Keep THEN binding[t].init ELSE io, rev |-> binding[t].rev + 1]
     IN /\ binding' = [binding EXCEPT ![t] = next]
        /\ history' = [history EXCEPT ![t] = @ \cup {<<p, next.rev>>}]
        /\ fresh' = (fresh /\ Fresh(binding[t], next, f, fr))
  /\ UNCHANGED <<registry, sealedB, sealedR, frozenB, frozenR>>

Entry(n, r) ==
  /\ n \notin sealedR
  /\ registry[n] # r
  /\ registry' = [registry EXCEPT ![n] = r]
  /\ UNCHANGED <<binding, history, sealedB, sealedR, frozenB, frozenR, fresh>>

Next ==
  \/ \E t \in Topics : SealBinding(t)
  \/ \E n \in Names : SealEntry(n)
  \/ \E t \in Topics, p \in Programs, i \in Inits : Bind(t, p, i)
  \* Each bound is its own quantifier: a set bound by a variable bound before it (history[t]) is
  \* not read by the in-repo checker in one multi-bound \E
  \/ \E t \in Topics : \E from \in history[t] : \E p \in Programs, io \in Inits \cup {Keep} : Rebind(t, from[1], from[2], p, io)
  \/ \E n \in Names, r \in Refs : Entry(n, r)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ binding \in [Topics -> Bindings]
  /\ \A t \in Topics : history[t] \subseteq Programs \X Revs
  /\ registry \in [Names -> Refs]
  /\ sealedB \subseteq Topics
  /\ sealedR \subseteq Names
  /\ fresh \in BOOLEAN

\* Every accepted change of a bound topic named its exact current program hash and revision
FromFresh == fresh

\* A sealed binding never changes (bound or not when sealed), its initial state included
SealedBindingFrozen == \A t \in sealedB : binding[t] = frozenB[t]

\* A sealed registry entry never changes
SealedEntryFrozen == \A n \in sealedR : registry[n] = frozenR[n]
====
