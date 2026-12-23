# Removing a signer that does not sign any more

Status: proposal, not built. It comes after 0.4.0, and a TLA+ model comes before any code.

## The problem

Finality needs the signers' statements. Each time is decided by those who held a signer's role just
before it ([policies](FINALITY.md#policies)), so the time up to a removal, and the removal itself, need
the one who is removed. If that signer never signs again and the others can't reach the quorum without
it, nothing from its last statement on ever turns final. Writes and reads go on, marked as not final.
Without finality there is no new checkpoint either.

0.4.0 leaves two cases:

| Case | Why |
| --- | --- |
| Two people share a log with no service in its policy, and one is removed and never comes back | Both had to sign |
| A person's only device is lost, and their guardians let a new one in (`recover`) | The lost device was the only signer. The request, the guardians' answers and the recovery itself wait for it |

Both are measured. In the second, the new device writes and holds the owner's role, and no final cut
moves again. It is the most ordinary misfortune, and a service in the policy doesn't cover it: next
to a single owner the service can't decide alone, on purpose.

A service in the policy covers the first. A removed device that is still online covers it too: it
closes the time it signed for.

A removed person with a program of their own can also do harm. With two signers one alone refuses, so
they can sign a statement that leaves out their removal. The removal then counts as late, and so do the
other's writes they had not signed.

## The rule

**A removal says how far the removed one signed.** The fact that removes, demotes or replaces a signer names, for each
domain, the last statement of the removed signer that its author holds: its position in the chain and
its hash, or that there is none.

1. Statements of that signer up to the one named count for good. Later ones, and others at the same
   positions, count on no device.
2. What that signer voted on by then stays as it voted.
3. For everything else from before the removal, and for the removal itself, the signer is left out: the
   remaining signers decide by a quorum of their own weight.
4. This holds only where the remaining signers can't reach the quorum of the full set. Where they can,
   the removal is decided as today, and a majority can't be bypassed by naming an old statement.
5. The service refuses a removal that names an older statement than it holds. So a removal can't leave
   out a vote that reached the service.

Who may remove whom stays as it is ([authority](AUTHORITY_MODEL.md)): only the creator removes the
creator. Two others who remove each other at once are ordered by admission: the removal by the one who
was admitted first counts, and the other one's is refused. The answer is the same on every device
because the admissions are final before both.

**A recovery** is signed by the key that the guardians' shares rebuild. It names the lost device and its
last statements in the same way. The new device takes its place as a signer from there on, also for the
time between that statement and the recovery. Its first statement comes long after those windows
closed, so a plain vote would refuse everything in between. That first statement lists every fact the
device holds from that time, and what it lists counts as accepted, once: only for the time named, and
only where no remaining signers can decide. The guardians' delay is the time in which a device that
isn't lost can object.

## What stays final

With two signers of equal weight, an accepted fact has the votes of both. The one who stays has voted
for everything that was accepted, so leaving the other one out changes none of it. A refused fact is
refused because one of them closed its window without it. If that statement is among those named, the
refusal stays.

**One exception, unless refusals are acknowledged.** A refusal can reach one device and not the one who
removes its signer. That device holds the fact as refused for good. Everywhere else the statement
comes after the one named and doesn't count, so the fact is accepted. Nobody has to be at fault: the
signer's own device is such a device, when it was offline and is demoted before its statement got out.

A signer that hides its statements on purpose is outside what the default policy tolerates already
([equivocating signers](FINALITY.md#equivocating-signers)): today the same signer can split two devices in the
same way, alone. It signs two statements at one position: one lists a fact, and with the other
administrator's vote that accepts it; one leaves it out past the window, and that refuses it.

## Acknowledged refusals

A refusal that rests on fewer signers than the quorum turns final only once it is **acknowledged**:
statements of other signers name that statement, or a later one of the same chain. Accepting stays as it
is, since it has the votes of a quorum. A refusal that never got out is then final nowhere, and a
removal takes nothing back.

- **A field for it.** Statements don't name other signers' heads yet. They would carry the hashes of the
  other signers' last statements, 32 bytes each.
- **Cuts wait too.** A cut at `F` says that nothing else dated up to `F` comes, which refuses everything
  not listed. It rests on the same signers as a refusal, so it needs the acknowledgement too. Where two
  sign one after the other, the second statement is the acknowledgement. Where both sign at once, it
  takes one statement more.
- **How many.** Every quorum that could remove the signer must contain one who acknowledged, and who
  acknowledged a statement doesn't vote for a removal that names an older one. With two or three signers
  one acknowledgement is enough. With four it isn't: `B` and `C` refuse and `C` has acknowledged `B`, but
  `A` and `D` can still remove `B` and name an older statement.
- **Which count.** For a removal: those in its author's chain up to the statement that lists it, and the
  removal names no older head than they do. Every device can check that. Later ones of the removed
  signer's statements don't count. Otherwise the author could make a refusal final on one device after
  the removal.
- **A sole signer** has nobody to acknowledge it, so there it is the service's admission. That rests on
  the service: it can show the admission to one device and keep it from the guardians. Rule 5 stays for
  the recovery.

## What it doesn't solve

If the creator disappears and nobody else may remove them, a log of two without a service can't go on
to finality. Two parties can't prove to a third who of them is gone. The one who stays copies the log
into a new one.

## What it touches

- `revoke_device`, `revoke_grant` and `recover` facts: the chain heads of the removed signer per domain.
- `LogAuthorityView.signerSegments`: the segments before a removal, without the removed signer from its
  named head on. The pinned verifier takes segments and statements as they are now, so it doesn't change.
- `AnchorBook`: a chain that ends at a named statement.
- The service's check on admission of a removal.
- Checkpoints: the named heads belong to the registers at the cut.

## Before it is built

1. The model: a new one beside `VerifierFinality.tla`, with a removal that names heads, two, three and four signers, and
   acknowledged refusals. Its cases: a refusal hidden on purpose; an honest signer whose last statement
   is stranded; two removals at once; a removal whose author is removed before it is final; a recovery;
   two recoveries at once by different guardians; the lost device turning up during the guardians' delay,
   and after the recovery. Invariants: two devices never differ, except where a signer signs twice at
   one position; a device never changes what it called final. It also counts how often a cut takes a
   statement more when two people are online: if that is nearly every cut, the design is looked at again.
2. Tests: the cases of `signer-removal.test.ts` without a service, the lost only device, and a property
   test against a full replay.

## Also decided

- Before they answer, guardians see how many writes aren't final and since when: a number and a date, no
  contents.
- A person with two devices who loses one removes the lost one by the same rule.

## Open question

Which signers count as remaining when two are removed one after the other, both before either removal is
final? The rule has to be applied in log order, and the model must show it.
