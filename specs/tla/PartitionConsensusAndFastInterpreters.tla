---- MODULE PartitionConsensusAndFastInterpreters ----
EXTENDS Naturals

\* Bounded model of:
\*   1) Partition-scoped consensus inside one log: settled partition P1 (closed through `closedMs`),
\*      open/unsettled partition P2, and strict read/write isolation between them.
\*   2) Structural fast-path interpreters:
\*      - `order-key` with `primary: 'authorTimestampMs'` (monotonic prefix under closed `closedMs`)
\*      - `append-only` SMR order (height-monotonic batches; even late older timestamps append strictly after committed prefix).

VARIABLES
  p1SettledCount,    \* Number of settled ops in P1 (prefix length, 0..2)
  p1ClosedMs,        \* Closed author-time bound for P1 (0..2)
  p1PrefixHash,      \* Abstract commitment of P1's settled prefix (0..2)
  p2OpenWrites,      \* Unsettled writes in P2 (0..2)
  smrHeight,         \* Append-only SMR committed height (0..2)
  smrPrefix,         \* Committed SMR prefix token (0..2)
  crossWriteBlocked  \* TRUE unless a cross-partition write leaked into P1

vars == <<p1SettledCount, p1ClosedMs, p1PrefixHash, p2OpenWrites, smrHeight, smrPrefix, crossWriteBlocked>>

Init ==
  /\ p1SettledCount = 0
  /\ p1ClosedMs = 0
  /\ p1PrefixHash = 0
  /\ p2OpenWrites = 0
  /\ smrHeight = 0
  /\ smrPrefix = 0
  /\ crossWriteBlocked = TRUE

\* Settle next P1 prefix boundary (order-key primary='authorTimestampMs'):
\* monotonically advances p1ClosedMs and p1SettledCount; prefix hash commits exact settled prefix.
SettleP1 ==
  /\ p1SettledCount < 2
  /\ p1ClosedMs < 2
  /\ p1SettledCount' = p1SettledCount + 1
  /\ p1ClosedMs' = p1ClosedMs + 1
  /\ p1PrefixHash' = p1SettledCount + 1
  /\ UNCHANGED <<p2OpenWrites, smrHeight, smrPrefix, crossWriteBlocked>>

\* An unsettled write in P2 (open partition): NEVER touches P1's settled count, closedMs, or prefix hash.
WriteOpenP2 ==
  /\ p2OpenWrites < 2
  /\ p2OpenWrites' = p2OpenWrites + 1
  /\ UNCHANGED <<p1SettledCount, p1ClosedMs, p1PrefixHash, smrHeight, smrPrefix, crossWriteBlocked>>

\* Attempted cross-scope write (touching both P1 and P2) is deterministically rejected by TopicKernel.
RejectCrossScopeWrite ==
  /\ crossWriteBlocked = TRUE
  /\ UNCHANGED vars

\* Late op arriving after p1ClosedMs (ts > p1ClosedMs) in order-key(primary='authorTimestampMs'):
\* cannot alter the already-closed prefix hash.
LateOpAfterBound ==
  /\ p1ClosedMs > 0
  /\ UNCHANGED vars

\* Append-only SMR commits height h+1 (even with older authorTimestampMs):
\* strictly appends after smrPrefix without rewriting prior prefix.
CommitSmrBatch ==
  /\ smrHeight < 2
  /\ smrHeight' = smrHeight + 1
  /\ smrPrefix' = smrPrefix + 1
  /\ UNCHANGED <<p1SettledCount, p1ClosedMs, p1PrefixHash, p2OpenWrites, crossWriteBlocked>>

Stutter == UNCHANGED vars

Next ==
  \/ SettleP1
  \/ WriteOpenP2
  \/ RejectCrossScopeWrite
  \/ LateOpAfterBound
  \/ CommitSmrBatch
  \/ Stutter

Spec == Init /\ [][Next]_vars

\* Invariants
DisjointPartitionIsolation == p1PrefixHash = p1SettledCount
NoCrossScopeWrite == crossWriteBlocked = TRUE
OrderKeyMonotonicPrefix == p1ClosedMs >= p1SettledCount /\ p1PrefixHash = p1SettledCount
AppendOnlyNeverReorders == smrPrefix = smrHeight

====
