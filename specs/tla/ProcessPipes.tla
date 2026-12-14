---- MODULE ProcessPipes ----
\* A pipe between processes of a job's tree (docs/WASI_PROCESSES.md#child-processes): writers that
\* write Total bytes between them and a reader that reads to end of file. Writer 1 runs from the
\* start; writer 2 is its fork, which holds the ends writer 1 holds when it forks. The pipe holds at
\* most Cap bytes and the process tree knows which processes hold each end. A read of an empty pipe
\* waits while a writer holds its end, and reads end of file once none does; a write to a full
\* pipe waits while the reader holds its end, and fails (EPIPE, ending the writer) once it does
\* not. A process that ends (exits or is killed) lets go of its ends. A step that changes the pipe
\* (its bytes or who holds it) wakes the processes waiting on it in the same fact. The model's
\* only choices are which process runs, when writer 1 forks and when one is killed. The reader
\* may also run inside its parent's step, which cannot stop: when it needs more than the pipe
\* holds, the step is given up (nothing read) and waits until the pipe changes, but only while a
\* writer can still add a byte.
EXTENDS Naturals
CONSTANTS Cap, Total
W == {1, 2}
VARIABLES buf, sent, got, w, r, rHolds
vars == <<buf, sent, got, w, r, rHolds>>

\* A writer holds the write end while it lives.
Holds(i) == w[i] \in {"run", "wait"}
AnyWriter == \E i \in W : Holds(i)

Init ==
  /\ buf = 0 /\ sent = 0 /\ got = 0
  /\ w = [i \in W |-> IF i = 1 THEN "run" ELSE "none"]
  /\ r = "run" /\ rHolds = TRUE

\* Waiting processes go on when the pipe changes.
WakeR == r' = IF r = "wait" THEN "run" ELSE r
WakeW(next) == [i \in W |-> IF next[i] = "wait" THEN "run" ELSE next[i]]

\* A writer writes a byte, or waits while the pipe is full, or fails once nobody reads.
Write(i) ==
  /\ w[i] = "run" /\ sent < Total
  /\ IF ~rHolds THEN w' = [w EXCEPT ![i] = "ended"] /\ WakeR /\ UNCHANGED <<buf, sent>>
     ELSE IF buf < Cap THEN buf' = buf + 1 /\ sent' = sent + 1 /\ WakeR /\ UNCHANGED w
     ELSE w' = [w EXCEPT ![i] = "wait"] /\ UNCHANGED <<buf, sent, r>>
  /\ UNCHANGED <<got, rHolds>>

\* A writer that has nothing left to write exits: its end closes.
WriterExits(i) ==
  /\ w[i] = "run" /\ sent = Total
  /\ w' = [w EXCEPT ![i] = "ended"] /\ WakeR
  /\ UNCHANGED <<buf, sent, got, rHolds>>

KillWriter(i) ==
  /\ w[i] \in {"run", "wait"}
  /\ w' = [w EXCEPT ![i] = "ended"] /\ WakeR
  /\ UNCHANGED <<buf, sent, got, rHolds>>

\* Writer 1 forks: the fork holds the write end and goes on from the same point.
Fork ==
  /\ w[2] = "none" /\ Holds(1)
  /\ w' = [w EXCEPT ![2] = w[1]]
  /\ UNCHANGED <<buf, sent, got, r, rHolds>>

\* The reader reads a byte, or waits while the pipe is empty and a writer holds its end, or reads end of file.
Read ==
  /\ r = "run"
  /\ IF buf > 0 THEN buf' = buf - 1 /\ got' = got + 1 /\ w' = WakeW(w) /\ UNCHANGED r
     ELSE IF AnyWriter THEN r' = "wait" /\ UNCHANGED <<buf, got, w>>
     ELSE r' = "eof" /\ UNCHANGED <<buf, got, w>>
  /\ UNCHANGED <<sent, rHolds>>

\* A reader inside its parent's step needs more than the pipe holds: the step is given up.
GiveUpRead ==
  /\ r = "run" /\ buf > 0 /\ buf < Cap /\ AnyWriter
  /\ r' = "wait"
  /\ UNCHANGED <<buf, sent, got, w, rHolds>>

\* After end of file the reader exits.
ReaderExits ==
  /\ r = "eof"
  /\ r' = "ended" /\ rHolds' = FALSE /\ w' = WakeW(w)
  /\ UNCHANGED <<buf, sent, got>>

KillReader ==
  /\ r \notin {"ended"}
  /\ r' = "ended" /\ rHolds' = FALSE /\ w' = WakeW(w)
  /\ UNCHANGED <<buf, sent, got>>

Next == Fork \/ Read \/ GiveUpRead \/ ReaderExits \/ KillReader \/
  \E i \in W : Write(i) \/ WriterExits(i) \/ KillWriter(i)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ buf \in Nat /\ sent \in 0..Total /\ got \in 0..Total
  /\ w \in [W -> {"none", "run", "wait", "ended"}] /\ r \in {"run", "wait", "eof", "ended"}
  /\ rHolds \in BOOLEAN

\* No byte is lost or made up.
Conserved == sent = got + buf
WithinCap == buf <= Cap
\* Nobody waits for what cannot change: a reader waits only on a pipe a writer holds and can still
\* add to, a writer only on a full pipe whose reader holds its end.
NoLostWakeup ==
  /\ (r = "wait" => buf < Cap /\ AnyWriter)
  /\ \A i \in W : w[i] = "wait" => buf = Cap /\ rHolds
\* A reader that ended holds no end.
EndedHoldsNothing == r = "ended" => ~rHolds
\* End of file comes only after every writer, the fork's too, let go and everything written was read.
EofAtEnd == r = "eof" => ~AnyWriter /\ buf = 0 /\ got = sent
====
