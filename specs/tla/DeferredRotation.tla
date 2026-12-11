---- MODULE DeferredRotation ----
EXTENDS Naturals
\* Encode writes as epoch + 1. A write at epoch zero differs from no write.
VARIABLES admitted, epoch, floor, written
vars == <<admitted, epoch, floor, written>>
Init == /\ admitted = TRUE /\ epoch = 0 /\ floor = 0 /\ written = 0
Remove == /\ admitted /\ admitted' = FALSE /\ floor' = epoch + 1
          /\ UNCHANGED <<epoch, written>>
Repair == /\ epoch < floor /\ epoch' = floor /\ UNCHANGED <<admitted, floor, written>>
Write == /\ ~admitted /\ epoch >= floor /\ written' = epoch + 1
         /\ UNCHANGED <<admitted, epoch, floor>>
RotateAndRemove == /\ admitted /\ admitted' = FALSE /\ epoch' = epoch + 1
                   /\ floor' = epoch + 1 /\ UNCHANGED written
RotateBeforeRemoval == /\ admitted /\ epoch < 2 /\ epoch' = epoch + 1
                       /\ UNCHANGED <<admitted, floor, written>>
Next == Remove \/ Repair \/ Write \/ RotateAndRemove \/ RotateBeforeRemoval
Safe == written = 0 \/ (~admitted /\ written > floor)
====
