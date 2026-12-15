---- MODULE AnchorChainHeads ----
\* A reader that started a domain from a checkpoint through the floor Fl holds each signer's chain
\* from the head the checkpoint names (docs/FINALITY.md "Statements from a checkpoint",
\* log-anchors.ts `anchorHeadsAt`): the signer's last statement dated at or before Fl, with the
\* first listings of earlier statements that the checkpoint does not settle carried into it (a
\* fact dated past Fl, whatever time the listing shows). It never holds a statement before the head.
\*
\* One signer appends up to N statements, never back in time, each listing each fact or not, under
\* its real author time, a hidden one or a wrong one (any signer may list anything). Fact 1 is
\* dated at or before Fl (the checkpoint settled it: the reader never holds it); fact 2 past it,
\* listed early under a time at or before Fl when mistimed. VerifierFinality.tla's replica holds a
\* prefix of each whole chain; this model checks that the head-started chain stands in for it:
\* - HeadVotesAgree: on every fact past Fl the signer's vote (accept when listed, with a matching
\*   or hidden time, no later than its first statement dated `t + Slack`; veto when that statement
\*   exists and it had not) is the whole chain's, at every length of the chain;
\* - HiddenBoundAgrees: the time through which the signer vetoes a fact whatever time it carries
\*   (`vetoesThrough`, what a hidden listing of a fact nobody holds blocks the cut at), lifted to the
\*   reader's floor as the reader lifts it, is the whole chain's lifted alike;
\* - LatestAgrees: the signer's last statement time (what seals the cut) is the same;
\* - SettledTailCovers: an honest signer (each fact listed once, under its real or a hidden time,
\*   only while its last statement is dated before `t + Slack`) lists the settled fact in the
\*   reader's chain in a way that would hold the reader's cut (hidden, or shown past Fl) only if
\*   the checkpoint names it (`settledTailAt`: listed by the head, or dated past the head's time
\*   less Slack and not listed by then), and a named fact is held as decided, as by a replica
\*   holding it. A signer listing a fact twice or under a wrong time is outside it (FINALITY.md).
EXTENDS Naturals

CONSTANTS N, T, Fl, Slack

Facts == {1, 2}
AT == [f \in Facts |-> IF f = 1 THEN 1 ELSE Fl + 1]
\* The time a mistimed listing shows: past Fl for the settled fact, at or before it for the other
Wrong == [f \in Facts |-> IF f = 1 THEN T ELSE 1]
Kinds == {"none", "real", "hidden", "wrong"}
Neg == 0

VARIABLES n, at, cov

vars == <<n, at, cov>>

Init ==
  /\ n = 0
  /\ at = [k \in 1..N |-> 0]
  /\ cov = [k \in 1..N |-> [f \in Facts |-> "none"]]

Last == IF n = 0 THEN 0 ELSE at[n]

Sign(t, c) ==
  /\ n < N
  /\ t >= Last
  /\ n' = n + 1
  /\ at' = [at EXCEPT ![n + 1] = t]
  /\ cov' = [cov EXCEPT ![n + 1] = c]

Next == \E t \in 1..T, c \in [Facts -> Kinds] : Sign(t, c)

\* The time listing k shows for f (0: hidden), and whether it matches the fact's own
Shown(f, k) == IF cov[k][f] = "real" THEN AT[f] ELSE IF cov[k][f] = "wrong" THEN Wrong[f] ELSE 0
Matches(f, k) == Shown(f, k) = 0 \/ Shown(f, k) = AT[f]

FirstIn(f, lo, hi) == IF \E k \in lo..hi : cov[k][f] # "none" THEN CHOOSE k \in lo..hi : cov[k][f] # "none" /\ \A j \in lo..(k - 1) : cov[j][f] = "none" ELSE 0
Deadline(f, lo) == IF \E k \in lo..n : at[k] >= AT[f] + Slack THEN CHOOSE k \in lo..n : at[k] >= AT[f] + Slack /\ \A j \in lo..(k - 1) : at[j] < AT[f] + Slack ELSE 0
VoteFrom(cover, dl) == IF dl = 0 THEN (IF cover # 0 THEN "accept" ELSE "none") ELSE IF cover # 0 /\ cover <= dl THEN "accept" ELSE "veto"

\* The whole chain
FullFirst(f) == FirstIn(f, 1, n)
FullVote(f) == LET k == FullFirst(f) IN VoteFrom(IF k # 0 /\ Matches(f, k) THEN k ELSE 0, Deadline(f, 1))
FullThrough(f) == LET k == FullFirst(f) IN IF k = 0 THEN at[n] - Slack ELSE IF k > 1 THEN at[k - 1] - Slack ELSE Neg

\* The head the checkpoint names, and what it carries: first listings before it of facts it does not settle
BeforeFloor(k) == at[k] <= Fl
Head == IF \E k \in 1..n : BeforeFloor(k) THEN CHOOSE k \in 1..n : BeforeFloor(k) /\ \A j \in (k + 1)..n : ~BeforeFloor(j) ELSE 0
Settled(f) == AT[f] <= Fl
Carried(f) == IF Settled(f) THEN 0 ELSE FirstIn(f, 1, Head - 1)
\* The reader's chain: the head and what follows; a carried listing counts as the head's, at the time it shows
HeadFirst(f) == IF Carried(f) # 0 THEN Head ELSE FirstIn(f, Head, n)
HeadShownMatches(f) == IF Carried(f) # 0 THEN Matches(f, Carried(f)) ELSE Matches(f, HeadFirst(f))
HeadVote(f) == LET k == HeadFirst(f) IN VoteFrom(IF k # 0 /\ HeadShownMatches(f) THEN k ELSE 0, Deadline(f, Head))
HeadThrough(f) == LET k == HeadFirst(f) IN IF k = 0 THEN at[n] - Slack ELSE IF k > Head THEN at[k - 1] - Slack ELSE Neg

Max(a, b) == IF a > b THEN a ELSE b

\* The facts the checkpoint names settled past the head, and an honest chain
InTail(f) == Head # 0 /\ (cov[Head][f] # "none" \/ (AT[f] + Slack > at[Head] /\ FirstIn(f, 1, Head) = 0))
Honest == \A k \in 1..n, f \in Facts : cov[k][f] # "none" =>
  /\ cov[k][f] \in {"real", "hidden"}
  /\ FirstIn(f, 1, n) = k
  /\ (k = 1 \/ at[k - 1] < AT[f] + Slack)
\* A listing in the reader's chain that holds its cut (the reader does not hold a settled fact)
ReaderBlocks(f) == \E k \in Head..n : cov[k][f] = "hidden" \/ (cov[k][f] # "none" /\ Shown(f, k) > Fl)

TypeOK ==
  /\ n \in 0..N
  /\ \A k \in 1..N : at[k] \in 0..T /\ cov[k] \in [Facts -> Kinds]
  /\ \A k \in 2..n : at[k] >= at[k - 1]

HeadVotesAgree == Head # 0 => \A f \in Facts : ~Settled(f) => HeadVote(f) = FullVote(f)
HiddenBoundAgrees == Head # 0 => \A f \in Facts : ~Settled(f) => Max(HeadThrough(f), Fl) = Max(FullThrough(f), Fl)
LatestAgrees == Head # 0 => at[n] = Last
SettledTailCovers == Head # 0 /\ Honest => \A f \in Facts : Settled(f) /\ ReaderBlocks(f) => InTail(f)
====
