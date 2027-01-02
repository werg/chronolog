---- MODULE SealRatchet ----
\* Bounded model of what a seal keeps (docs/AUTHORITY_MODEL.md §2.7, docs/SOVEREIGN_DOMAINS.md §4): topic bindings and registry entries,
\* as the authority fold applies them. Only accepted facts are actions: a refused fact or a no-op leaves the state as it was (a stutter).
\* - seal: a rule without ways about `rebind`, for one topic, or about `registry:<name>`. Here nobody ends one, as nobody does at /.
\*   Who ends one further down, and that it holds for whoever governs below it, is in PowersProposals (`SealHolds`). A seal on
\*   one topic of a binding holds for all its topics.
\* - bind(ts): binds the topics `ts` together. Refused if one of them is sealed or bound
\*   (AUTHORITY_BIND_EXISTS; an identical bind is a no-op).
\* - rebind(ts, from, to, init?): `ts` are the topics of one binding, all of them, and any that nothing
\*   binds yet. `from` is the program hash and revision the author saw. Refused if one of `ts` is
\*   sealed (even a no-op), or none is bound; a no-op when just `ts` run `to` already
\*   with that initial state (or none given); refused (AUTHORITY_REBIND_STALE) unless `from` is the
\*   current program hash and revision; else the program moves to `to`, the recorded initial state
\*   to the given one, if any, and the revision up by one. Live state is never reset (the engine
\*   seeds only a topic without one), so the model keeps only the recorded initial state.
\* - registry_entry: refused on a sealed entry, else the entry's ref changes.
\* Any author may submit any fact, in any order; a rebind's `from` is any program hash and revision
\* the topic has had (`history`): a stale view or a replay, from before an A -> B -> A round trip too.
\* A topic's own reducer (`setReducer`, docs/TOPIC_TREE.md) goes by the same rule in its domain's order: the first
\* introduction is the bind, a change names the program hash and revision it replaces, and a seal ends it. Who may
\* do so has no states here: it only refuses what the model lets everybody send.
\*
\* `fresh` records whether every accepted change named the exact current program hash and revision
\* as its `from`: no stale fact applies, even one whose program hash is current again.
\* `frozenB` and `frozenR` hold what a seal froze.
EXTENDS Naturals

Topics == {"t1", "t2"}
Programs == {"p1", "p2"}
Inits == {0, 1}
Keep == 9
MaxRev == 2
Revs == 0..MaxRev
Names == {"n1"}
Refs == {"r1", "r2"}

NoBind == [prog |-> "none", init |-> 0, rev |-> 0, with |-> {}]
\* `with`: the topics bound together
Bindings == {NoBind} \cup [prog : Programs, init : Inits, rev : Revs, with : SUBSET Topics]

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

Bind(ts, p, i) ==
  /\ ts \cap sealedB = {}
  /\ \A t \in ts : binding[t] = NoBind
  /\ LET next == [prog |-> p, init |-> i, rev |-> 0, with |-> ts]
     IN /\ binding' = [t \in Topics |-> IF t \in ts THEN next ELSE binding[t]]
        /\ history' = [t \in Topics |-> IF t \in ts THEN history[t] \cup {<<p, 0>>} ELSE history[t]]
        /\ fresh' = (fresh /\ \A t \in ts : Fresh(binding[t], next, "bind", 0))
  /\ UNCHANGED <<registry, sealedB, sealedR, frozenB, frozenR>>

\* `t` is a topic of the binding that changes
Rebind(t, ts, f, fr, p, io) ==
  /\ ts \cap sealedB = {}
  /\ binding[t] # NoBind
  /\ binding[t].with \subseteq ts
  /\ \A u \in ts \ binding[t].with : binding[u] = NoBind
  /\ ~(binding[t].with = ts /\ binding[t].prog = p /\ (io = Keep \/ io = binding[t].init))
  /\ binding[t].prog = f
  /\ binding[t].rev = fr
  /\ binding[t].rev < MaxRev
  /\ LET next == [prog |-> p, init |-> IF io = Keep THEN binding[t].init ELSE io, rev |-> binding[t].rev + 1, with |-> ts]
     IN /\ binding' = [u \in Topics |-> IF u \in ts THEN next ELSE binding[u]]
        /\ history' = [u \in Topics |-> IF u \in ts THEN history[u] \cup {<<p, next.rev>>} ELSE history[u]]
        /\ fresh' = (fresh /\ \A u \in ts : Fresh(binding[u], next, f, fr))
  /\ UNCHANGED <<registry, sealedB, sealedR, frozenB, frozenR>>

Entry(n, r) ==
  /\ n \notin sealedR
  /\ registry[n] # r
  /\ registry' = [registry EXCEPT ![n] = r]
  /\ UNCHANGED <<binding, history, sealedB, sealedR, frozenB, frozenR, fresh>>

Next ==
  \/ \E t \in Topics : SealBinding(t)
  \/ \E n \in Names : SealEntry(n)
  \/ \E ts \in (SUBSET Topics) \ {{}}, p \in Programs, i \in Inits : Bind(ts, p, i)
  \* Each bound is its own quantifier: a set bound by a variable bound before it (history[t]) is
  \* not read by the in-repo checker in one multi-bound \E
  \/ \E t \in Topics : \E from \in history[t] : \E ts \in (SUBSET Topics) \ {{}}, p \in Programs, io \in Inits \cup {Keep} : t \in ts /\ Rebind(t, ts, from[1], from[2], p, io)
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

\* Topics bound together run one program, from one binding
OneBinding == \A t \in Topics : binding[t] # NoBind => /\ t \in binding[t].with
                                                     /\ \A u \in binding[t].with : binding[u] = binding[t]

\* A sealed registry entry never changes
SealedEntryFrozen == \A n \in sealedR : registry[n] = frozenR[n]
====
