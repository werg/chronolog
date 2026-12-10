---- MODULE InterruptWork ----
EXTENDS Naturals, Sequences
CONSTANTS Slice, Limit, MaxDepth
VARIABLES work, debt, reserved, stack, issued, returned, paused
vars == <<work, debt, reserved, stack, issued, returned, paused>>

Init ==
  /\ work = 0 /\ debt = 0 /\ reserved = 0
  /\ stack = <<>> /\ issued = 0 /\ returned = 0 /\ paused = FALSE

UserDebit ==
  /\ ~paused /\ work < Limit /\ debt < Slice
  /\ work' = work + 1 /\ debt' = debt + 1
  /\ UNCHANGED <<reserved, stack, issued, returned, paused>>

Enter ==
  /\ ~paused /\ debt >= Slice /\ Len(stack) < MaxDepth
  /\ issued' = issued + 1 /\ stack' = Append(stack, issued + 1)
  /\ reserved' = reserved + debt /\ debt' = 0
  /\ UNCHANGED <<work, returned, paused>>

Return ==
  /\ ~paused /\ Len(stack) > 0
  /\ stack' = SubSeq(stack, 1, Len(stack) - 1)
  /\ returned' = returned + 1 /\ debt' = debt
  /\ UNCHANGED <<work, reserved, issued, paused>>

Checkpoint ==
  /\ paused' = ~paused /\ stack' = stack
  /\ UNCHANGED <<work, debt, reserved, issued, returned>>

Next == UserDebit \/ Enter \/ Return \/ Checkpoint

TypeOK ==
  /\ work \in 0..Limit /\ debt \in 0..Slice /\ reserved \in 0..Limit
  /\ issued \in 0..Limit /\ returned \in 0..Limit
  /\ Len(stack) <= MaxDepth /\ paused \in BOOLEAN
NoLostCallbackWork == work = reserved + debt
RealReturnsOnly == issued = returned + Len(stack)
PaidSlicesOnly == reserved = issued * Slice
====
