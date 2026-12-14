---- MODULE ProcessPipes ----
\* A pipe between two processes of a job's tree (docs/WASI_PROCESSES.md#child-processes): a writer
\* that wants to write Total bytes and a reader that reads to end of file. The pipe holds at most
\* Cap bytes and the process tree knows which processes hold each end. A read of an empty pipe
\* waits while the writer holds its end, and reads end of file once it does not; a write to a full
\* pipe waits while the reader holds its end, and fails (EPIPE, ending the writer) once it does
\* not. A process that ends (exits or is killed) lets go of its ends. A step that changes the pipe
\* (its bytes or who holds it) wakes the processes waiting on it in the same fact. The model's
\* only choices are which process runs and when one is killed.
EXTENDS Naturals
CONSTANTS Cap, Total
VARIABLES buf, sent, got, w, r, wHolds, rHolds
vars == <<buf, sent, got, w, r, wHolds, rHolds>>

Init ==
  /\ buf = 0 /\ sent = 0 /\ got = 0
  /\ w = "run" /\ r = "run" /\ wHolds = TRUE /\ rHolds = TRUE

\* A waiting process goes on when the pipe changes.
WakeR == r' = IF r = "wait" THEN "run" ELSE r
WakeW == w' = IF w = "wait" THEN "run" ELSE w

\* The writer writes a byte, or waits while the pipe is full, or fails once nobody reads.
Write ==
  /\ w = "run" /\ sent < Total
  /\ IF ~rHolds THEN w' = "ended" /\ wHolds' = FALSE /\ UNCHANGED <<buf, sent, r>>
     ELSE IF buf < Cap THEN buf' = buf + 1 /\ sent' = sent + 1 /\ WakeR /\ UNCHANGED <<w, wHolds>>
     ELSE w' = "wait" /\ UNCHANGED <<buf, sent, r, wHolds>>
  /\ UNCHANGED <<got, rHolds>>

\* The writer has written everything and exits: its end closes.
WriterExits ==
  /\ w = "run" /\ sent = Total
  /\ w' = "ended" /\ wHolds' = FALSE /\ WakeR
  /\ UNCHANGED <<buf, sent, got, rHolds>>

KillWriter ==
  /\ w /= "ended"
  /\ w' = "ended" /\ wHolds' = FALSE /\ WakeR
  /\ UNCHANGED <<buf, sent, got, rHolds>>

\* The reader reads a byte, or waits while the pipe is empty and the writer holds its end, or reads end of file.
Read ==
  /\ r = "run"
  /\ IF buf > 0 THEN buf' = buf - 1 /\ got' = got + 1 /\ WakeW /\ UNCHANGED r
     ELSE IF wHolds THEN r' = "wait" /\ UNCHANGED <<buf, got, w>>
     ELSE r' = "eof" /\ UNCHANGED <<buf, got, w>>
  /\ UNCHANGED <<sent, wHolds, rHolds>>

\* After end of file the reader exits.
ReaderExits ==
  /\ r = "eof"
  /\ r' = "ended" /\ rHolds' = FALSE /\ WakeW
  /\ UNCHANGED <<buf, sent, got, wHolds>>

KillReader ==
  /\ r \notin {"ended"}
  /\ r' = "ended" /\ rHolds' = FALSE /\ WakeW
  /\ UNCHANGED <<buf, sent, got, wHolds>>

Next == Write \/ WriterExits \/ KillWriter \/ Read \/ ReaderExits \/ KillReader

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ buf \in Nat /\ sent \in 0..Total /\ got \in 0..Total
  /\ w \in {"run", "wait", "ended"} /\ r \in {"run", "wait", "eof", "ended"}
  /\ wHolds \in BOOLEAN /\ rHolds \in BOOLEAN

\* No byte is lost or made up.
Conserved == sent = got + buf
WithinCap == buf <= Cap
\* Nobody waits for what has already happened: a reader waits only on an empty pipe whose writer
\* holds its end, a writer only on a full pipe whose reader holds its end.
NoLostWakeup ==
  /\ (r = "wait" => buf = 0 /\ wHolds)
  /\ (w = "wait" => buf = Cap /\ rHolds)
\* A process that ended holds no end.
EndedHoldsNothing == (w = "ended" => ~wHolds) /\ (r = "ended" => ~rHolds)
\* End of file comes only after the writer let go and everything written was read.
EofAtEnd == r = "eof" => ~wHolds /\ buf = 0 /\ got = sent
====
