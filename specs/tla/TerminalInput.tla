---- MODULE TerminalInput ----
\* Typed input to one shared process, from two tabs (packages/materializer/src/std/programs/
\* proc-tree.mjs, `deliver` and `expectedProcess`; docs/VERIFICATION.md). Facts fold in authored order,
\* and each tab authors on its own view: the prefix of the log it has seen, then its own facts.
\* A key typed as it comes (`key`) or an interrupt key (`intr`) is an append to the process's input
\* stream and names no position. A line naming the input it follows on its author's view (`line`,
\* `inputAfter`: the stream's last input, `lastInput`) lands only right after it. Another tab's resize or step (`resize`) and a write to another
\* process (`other`) are not input. An append is never refused for input reasons, a positioned line
\* never runs past input its author had not seen, and it is refused only for such input (or after
\* its author's own refused line, which its view still counted).
\* A guarded message names the process version at a read of a specific shared prefix.
\* A successful local transition (including a resize that steps) changes that version,
\* while another process does not. This guard is independent of typed input position.
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS MaxFacts

Authors == {"ada", "bob"}
Kinds == {"key", "line", "intr", "resize", "other", "guarded"}
IsInput(k) == k \in {"key", "line", "intr", "guarded"}

VARIABLES
  facts,    \* The log in authored order: author, kind, position named (lines), prefix seen
  lands,    \* Whether each fact landed in the fold
  lastAfter, \* The last input in the process's stream after each fact (0: none)
  seen      \* The prefix of the log each tab has seen

vars == <<facts, lands, lastAfter, seen>>

\* What moves the input stream
Counts(k) == IsInput(k)
Last(n) == IF n = 0 THEN 0 ELSE lastAfter[n]
\* The input a tab's view ends with: its own latest after the prefix it has seen, else the prefix's
Own(a, p) == {i \in (p + 1)..Len(facts) : facts[i].author = a /\ Counts(facts[i].kind)}
ViewLast(a, p) == IF Own(a, p) = {} THEN Last(p) ELSE CHOOSE i \in Own(a, p) : \A j \in Own(a, p) : j <= i
Guard(at, cur) == at = cur
Lands(k, at, cur) == k # "line" \/ Guard(at, cur)

SameProcess(p) == \A i \in (p + 1)..Len(facts) : ~lands[i] \/ facts[i].kind = "other"

Init ==
  /\ facts = << >> /\ lands = << >> /\ lastAfter = << >>
  /\ seen = [a \in Authors |-> 0]

Author(a, k) ==
  /\ Len(facts) < MaxFacts
  /\ LET pre == seen[a]
         at == IF k = "line" THEN ViewLast(a, pre) ELSE 0
         cur == Last(Len(facts))
         land == Lands(k, at, cur) /\ (k # "guarded" \/ SameProcess(pre))
     IN /\ facts' = Append(facts, [author |-> a, kind |-> k, at |-> at, pre |-> pre])
        /\ lands' = Append(lands, land)
        /\ lastAfter' = Append(lastAfter, IF land /\ Counts(k) THEN Len(facts) + 1 ELSE cur)
  /\ UNCHANGED seen

See(a) ==
  /\ seen[a] < Len(facts)
  /\ seen' = [seen EXCEPT ![a] = @ + 1]
  /\ UNCHANGED <<facts, lands, lastAfter>>

Next == \E a \in Authors : See(a) \/ \E k \in Kinds : Author(a, k)

TypeOK ==
  /\ Len(facts) <= MaxFacts /\ Len(lands) = Len(facts) /\ Len(lastAfter) = Len(facts)
  /\ \A a \in Authors : seen[a] \in 0..Len(facts)

\* Plain typing, an interrupt key, a resize, another process: never refused for input reasons
AppendsLand == \A i \in 1..Len(facts) : facts[i].kind \notin {"line", "guarded"} => lands[i]

\* A positioned line runs right after the input it names: no other input landed in between
NoMovedPrompt ==
  \A i \in 1..Len(facts) : (facts[i].kind = "line" /\ lands[i]) =>
    \A j \in 1..(i - 1) : (j > facts[i].at /\ IsInput(facts[j].kind)) => ~lands[j]

\* A positioned line is refused only for unseen input, or after its author's own refused line
RefusedOnlyByUnseenInput ==
  \A i \in 1..Len(facts) : (facts[i].kind = "line" /\ ~lands[i]) =>
    \E j \in 1..(i - 1) :
      \/ IsInput(facts[j].kind) /\ facts[j].author # facts[i].author /\ j > facts[i].pre
      \/ facts[j].author = facts[i].author /\ facts[j].kind \in {"line", "guarded"} /\ ~lands[j]

ProcessScoped ==
  \A i \in 1..Len(facts) : facts[i].kind = "guarded" =>
    (lands[i] = ~ (\E j \in 1..(i - 1) :
      j > facts[i].pre /\ lands[j] /\ facts[j].kind # "other"))
====
