---- MODULE SealRatchet ----
\* Bounded model of the seal ratchet (docs/AUTHORITY_MODEL.md §2.7, docs/SOVEREIGN_DOMAINS.md §4)
\* over topic bindings and registry entries, as the authority fold applies them. Only accepted facts
\* are actions: a refused fact or a no-op leaves the state as it was (a stutter).
\* - seal: freezes a topic's binding (`bind` on the topic) or a registry entry (`registry:<name>`).
\*   Seals are only ever added.
\* - bind: refused on a sealed topic; on a bound topic an identical bind is a no-op and any other is
\*   refused (AUTHORITY_BIND_EXISTS); an unbound topic takes the binding.
\* - rebind(from, to, init?): refused on a sealed topic (even a no-op), refused on an unbound one; a
\*   no-op when the topic runs `to` already with that initial state (or none given); refused
\*   (AUTHORITY_REBIND_STALE) unless `from` is the current program; else the program moves to `to`
\*   and the recorded initial state to the given one, if any. Live state is never reset (the engine
\*   seeds only a topic without one), so the model keeps only the recorded initial state.
\* - registry_entry: refused on a sealed entry, else the entry's ref changes.
\* Any author may submit any fact, with any `from` (a stale view, a replay, a forgery), in any order.
\*
\* `fresh` records whether every accepted change of a bound topic's program named the program it
\* replaced as its `from`: no stale fact flips a binding back to a program a later rebind replaced.
\* `frozenB` and `frozenR` hold what a seal froze.
EXTENDS Naturals

Topics == {"t1", "t2"}
Programs == {"p1", "p2", "p3"}
Inits == {0, 1}
Keep == 9
Names == {"n1"}
Refs == {"r1", "r2"}

NoBind == [prog |-> "none", init |-> 0]
Bindings == {NoBind} \cup [prog : Programs, init : Inits]

VARIABLES binding, registry, sealedB, sealedR, frozenB, frozenR, fresh
vars == <<binding, registry, sealedB, sealedR, frozenB, frozenR, fresh>>

\* A change of a bound topic's program names the program it replaced
Fresh(old, new, from) == old = NoBind \/ old.prog = new.prog \/ from = old.prog

Init ==
  /\ binding = [t \in Topics |-> NoBind]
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
  /\ UNCHANGED <<binding, registry, sealedR, frozenR, fresh>>

SealEntry(n) ==
  /\ n \notin sealedR
  /\ sealedR' = sealedR \cup {n}
  /\ frozenR' = [frozenR EXCEPT ![n] = registry[n]]
  /\ UNCHANGED <<binding, registry, sealedB, frozenB, fresh>>

Bind(t, p, i) ==
  /\ t \notin sealedB
  /\ binding[t] = NoBind
  /\ binding' = [binding EXCEPT ![t] = [prog |-> p, init |-> i]]
  /\ fresh' = (fresh /\ Fresh(binding[t], [prog |-> p, init |-> i], "bind"))
  /\ UNCHANGED <<registry, sealedB, sealedR, frozenB, frozenR>>

Rebind(t, f, p, io) ==
  /\ ~(t \in sealedB)
  /\ binding[t] # NoBind
  /\ ~(binding[t].prog = p /\ (io = Keep \/ io = binding[t].init))
  /\ binding[t].prog = f
  /\ LET next == [prog |-> p, init |-> IF io = Keep THEN binding[t].init ELSE io]
     IN /\ binding' = [binding EXCEPT ![t] = next]
        /\ fresh' = (fresh /\ Fresh(binding[t], next, f))
  /\ UNCHANGED <<registry, sealedB, sealedR, frozenB, frozenR>>

Entry(n, r) ==
  /\ n \notin sealedR
  /\ registry[n] # r
  /\ registry' = [registry EXCEPT ![n] = r]
  /\ UNCHANGED <<binding, sealedB, sealedR, frozenB, frozenR, fresh>>

Next ==
  \/ \E t \in Topics : SealBinding(t)
  \/ \E n \in Names : SealEntry(n)
  \/ \E t \in Topics, p \in Programs, i \in Inits : Bind(t, p, i)
  \/ \E t \in Topics, f \in Programs, p \in Programs, io \in Inits \cup {Keep} : Rebind(t, f, p, io)
  \/ \E n \in Names, r \in Refs : Entry(n, r)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ binding \in [Topics -> Bindings]
  /\ registry \in [Names -> Refs]
  /\ sealedB \subseteq Topics
  /\ sealedR \subseteq Names
  /\ fresh \in BOOLEAN

\* No accepted fact moved a bound topic to another program without naming the one it replaced
FromFresh == fresh

\* A sealed binding never changes (bound or not when sealed), its initial state included
SealedBindingFrozen == \A t \in sealedB : binding[t] = frozenB[t]

\* A sealed registry entry never changes
SealedEntryFrozen == \A n \in sealedR : registry[n] = frozenR[n]
====
