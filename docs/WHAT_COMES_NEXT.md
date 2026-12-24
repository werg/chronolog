# What comes next in a topic

Status: the rules and the reasons for them, as they were found. The code is `topic-histories.ts`, `place-histories.ts` and `place-voter.ts` in `packages/peer-session/src`. How it works now is in
[FINALITY.md](FINALITY.md#histories-by-topic), which holds where the two differ: closings follow a calendar since, and all topics have one agreement.

Signers vote on what comes next in each topic (chronolog-ledger, `docs/specs/10-MEMBER-CONSENSUS.md` §3). This is the list of the rules by which a signer names an
entry, or doesn't yet, each with its reason, the model or search behind it, and the test that belongs to it. Spec 10 §3 and `17-LAWS.md` §2 say what they are for.

**One distinction runs through all of it.** Some answers are the same for all who can give them, since they follow from what is final. These also decide what may be
*proposed* when the signers did not agree. Others depend on what a signer happens to have seen, or on its clock. **These decide when it names something, and not what
may be proposed.** Otherwise an entry that is final by votes already could be turned down, and there would be two results. *The one exception is a date too far
ahead* (rule 17), and it stops where an entry could be final already (rule 16).

## In what order an entry is decided

| | Rule | Why | Shown by | Test |
| --: | --- | --- | --- | --- |
| 1 | **The topics of all who signed come first,** with their purses and passes. Then the contracts, by their ids, then all rows together | An entry that can't go through gets no place in others' topics | `TakeRow.tla` | a take without the money is named nowhere but in its signer's topic |
| 2 | **A signer that doesn't know yet how one of those before was decided can't judge the entry** (`null`). If one passed it over, it can't come (`false`) | The same for all who can say | `TopicPlaces.tla`, `Places-day` | a proposal waits while one voter doesn't know, and goes on when it does |
| 3 | **The rows of one entry are voted on at the same time** | One by one, an entry over 100 rows makes each wait for the 99 others | `purchase.py`, `tworows.py` | an entry over five rows is final after as many exchanges as one over a single row |
| 4 | **After an entry over several rows, nobody can judge the next one in these rows until it is in or out** | Whether the row is still there depends on it | reasoned | the next buyer is named once the entry is out, by all |

## What a signer names

| | Rule | Why | Shown by | Test |
| --: | --- | --- | --- | --- |
| 5 | **A change of who may write goes first,** the stronger one before the weaker. It may be dated ahead, by one's own clock | Whoever has a stolen device could hold up the entry that takes it away | `TopicPlaces.tla`, `Places-change`, `-bydate`, `-noclock` | there |
| 6 | **Then, at a row or lane: once an entry over several had a place there without effect, whoever wants this one alone goes first,** until the next closing. An entry whose lanes each count by themselves is one of these | Each such entry costs others a second, and the next comes from another account | `tworows.py` | five such entries from five accounts hold up an owner once |
| 7 | **Then the earliest date,** then the id. Dates rise in every history | One order fits all topics, and nothing waits in a circle | `TopicPlaces.tla` | there |
| 8 | **Nobody names an entry over several rows of which one is gone.** *Only for naming:* in a proposal the entry counts, since others may not have seen it | One missing row would do for any number of entries | `tworows.py` | a voter that knows names nothing, and still accepts a proposal of it |

## When a signer names it

| | Rule | Why | Shown by | Test |
| --: | --- | --- | --- | --- |
| 9 | **At once:** what the topic's own devices signed; whatever takes from one whole row or one lane; the same over several lanes that each count by themselves (rule 21); a purse | Whoever is first ends the row, so there is nothing to sort | `purchase.py`, `lanes.py` | a purchase is final after three messages, without a wait |
| 10 | **After the wait, by the entry's date:** entries over several rows or lanes that count as a whole, and contracts. Never counted from its arrival | Dates sort the entries. Counted from arrival, one small entry a second stops a topic for good | `HeldUp.tla` | there |
| 11 | **It waits for an earlier dated entry that it has named in its signer's topic and that isn't decided there yet:** 0.3 s at a whole row or lane, one wait elsewhere. Once for all of them, from the arrival of the one that could be named and has been here longest | Somebody who watches a buyer could buy in the same lane each time, and keep them out for 11 parts in 15 s | `lanes2.py`, `HeldUp.tla` | the watched buyer gets through at the first try, against one who dates back in the next place. An entry a second, each dated earlier, costs one wait |
| 12 | **For what it can't judge at all, it waits nowhere but where dates decide,** once | Anybody can make such entries | `HeldUp.tla`, `Places-unjudged` | there |
| 13 | **What somebody may do only from a day on** can be judged once the closing that covers that day is final (`null` before) | A payment in the last second is still being decided in its signer's topic when 1.1 s are over | `Places-day` | borrower and lender, one second before and after the day, one hostile signer, slow lines |

**Rule 11 protects a lane, and not a single thing.** Whoever watches a buyer can also date their own purchase back. In a lane that costs the buyer nothing, since
the later date gets the next part. Of a thing there is only one, and a rival beside the members gets it either way: 94 times of 100 without the wait, always if
they date back by 0.5 s with it, and nearly always if members waited only for what they had first (`back/single.py`). So whoever sells one thing that many want
holds an auction. For rule 13 dating back means that somebody can still pay for about a second after the day has ended.

## Closings

| | Rule | Why | Shown by | Test |
| --: | --- | --- | --- | --- |
| 14 | **A signer leaves a topic out of its closing while it holds an entry for it, dated up to then, that it has named in its signer's topic and that isn't decided there.** It votes there once it is | The closing would overtake the payment | `Places-day`; without the rule `-overtaken` finds it | the payment is in after the closing, however the votes arrive |
| 15 | **Never for an entry that it can't judge** | Somebody could stop all closings | `Places-day-never`; with it `-heldup` stands still | closings go on under a stream of such entries |

## Where the signers did not agree

| | Rule | Why | Shown by | Test |
| --: | --- | --- | --- | --- |
| 16 | **An entry with more than half of the votes shown is the one,** also if others among them can't be judged, and without asking a clock or rules 6 to 13 | It may be final by votes already | `TopicPlaces.tla`, `Places-halfasks` | there; add each of these rules |
| 17 | **Otherwise it is the first of those named, in the order of 5 to 7.** With one that can't be judged there is no proposal. **A change dated too far ahead by the signer's own clock doesn't count.** It asks its clock before it accepts a proposal, and again in the next round | With a choice, one liar could put others out. With a change dated a year ahead, it could put out everything that waits | `Places-unfit`, `-blind`, `-unjudged`, `-noclock`. If rule 16 asked a clock too, there would be two results: `-halfasks` | there |
| 18 | **The first turn to propose moves on with every place** | A hostile signer would be first in each | `rules_in_place.py` | there |
| 19 | **How long a voter waits for a proposal is its own matter:** three times what the voter's first vote took to come, half as long after each silence, and never more than twice the wait that the middle voter gets | Just in time each time, a liar would cost 6 s a place | `pace.py` | always just in time; silent every other time; quick votes and silent only as proposer; all lines ten times slower at once |

Twice the middle voter's wait is three times what a proposal of that voter takes, as Spec 10 has it: a proposal goes there and back, a first vote only one way.

Two costs stay with rule 19. The first contested place after a start may take 3 s, as nothing has been measured then. And a proposer that sends to some only
costs the wait for votes, 1 s at most. A test each names the figure.

## What an entry counts as

| | Rule | Why | Shown by | Test |
| --: | --- | --- | --- | --- |
| 20 | **It counts against its sender's limit as many times as it names topics** | Two entries over the same 100 lanes, sent so that the votes split, cost 100 agreements | `take_back.py` | the limit is reached after as many topics, not entries |
| 21 | **An entry over several lanes of one row says which it means:** "up to so much, whatever these lanes still have", where each lane counts by itself, or "all or nothing". Taking back is the first kind, by the owner | As a whole, a take of a cent in one of the lanes puts out a large purchase, again and again. And one sale would spoil taking back, so a busy shop could never change a price | `take_back.py`; for purchases reasoned | sales meanwhile cost their own parts and nothing else. What comes in or back is what the lanes say |
| 22 | **What an entry adds to other topics shows once it is in** | Somebody would pay for an entry that is out in the end | `Places-onetopic`, `-cutonetopic` | there |
| 23 | **A row in lanes is as many rows:** laying it adds a topic for each, with its share and the terms, and none stands above them. A lane at 0 isn't kept. It is judged by its own history alone | Whether something in another topic is still there is decided there. Who looks may find it when the lane was taken back already, and sells it twice (`Lanes.tla`) | `LaneRows.tla` | a take, taking back and the last piece in one lane, in any order, by date before or after |
| 24 | **A lane that is missing is empty if a complete closing covers the date of its laying. After that date nobody can say (`null`) before they know what became of the laying entry.** So a lane's name holds that date beside the entry's id. | Else a lane that isn't laid *yet* is taken for one that is empty for good. One member refuses the take, another names it | `LaneRows.tla`, `-refused`, `-whole`, `-once` | a take over two lanes reaches a member before the laying does. Also one that starts from a checkpoint |
| 25 | **When a signer names something, an entry that may be much work counts as not here yet** until 1 s past its date for each 4 × 10^8 instructions, 20 s for the most there is (2^33). How much shows from its bytes (`bound`). Smaller ones go past it meanwhile. Only then does its own wait begin. A voter works on it in an instance of its own, after all smaller ones it holds | One such entry keeps a slow phone busy for some 20 s, whoever pays for it. Everybody else's payments would stand behind it | reckoned from the benchmark in `BATCH_PROGRAMS.md` | beside one of 2^33, a stream of payments is as quick as without it, in other topics and in the same |

*What rule 25 costs:* in a busy topic smaller entries dated later get through first, or a closing does, and the big one has to be dated anew. The rule hangs on a
clock, so it never decides what may be *proposed*: there the entry counts like any other. Whoever has to do much in one entry
does it where others aren't writing, or in parts. The price grows with it: **a ledger's fee is at least in proportion to `bound`,** and is paid in the signer's
topic before anything is judged elsewhere. That is for the ledger's rules to say. The host tells them `bound` before it runs anything. It puts nothing in order
by itself: it runs a batch as given, and any cut comes out the same.

### After a recovery

A recovery goes back to a common state and keeps some of the entries that were decided since. Each history is then worked out anew. Two rules make that safe,
also with several recoveries in a row (`LaneRows.tla`, `-recovers`, `-whole-recovers`):

- **What it gave up never comes back.** Its sender dates it anew, so it is another entry, and lanes that it lays are other lanes. A take that was kept and names
  the old ones finds them empty.
- **An entry that counts as a whole and isn't in everywhere it names is given up.** Such an entry has done nothing so far. If it were kept in one lane, and what had kept it
  out of the other were gone, it could still come in there. Then it would take a part that somebody behind it already has (`-whole-half`).

### Up to so much

- **The entry names the most it takes from each lane,** so no lane has to know what another one gave. In the signer's topic it has one place, and there it pays
  the most that all of them together can cost.
- **Each lane gives back what it didn't use,** in the same step in which it decides the entry: all of its share if it has nothing left or has passed the entry
  over. *The latest is the next closing that covers the entry's date.* By then every lane has decided. A ledger in which nothing happens closes when a device
  asks, and the buyer's does.
- **It never costs more than it says.** Prices are rounded up once for each lane, for the most it may give and for what it gave. The entry says the total. If the
  rounded shares come to more, it is refused in the signer's topic, before any lane sees it.
- **Taking back is the same, by the owner, and names all lanes that aren't at 0.** After the row's end anybody may do it, and what is left goes to the owner.
- A device asks for "up to" when somebody exchanges money, and for "all or nothing" when they buy what belongs together.

| Test | What must come out |
| --- | --- |
| one lane gives all, one a part, one nothing | what was paid is the sum of what they gave, each rounded once |
| one lane passes the entry over | its share is back with the next entry of that lane |
| one lane gets no more votes until a closing | its share is back with the closing, and the others' long before |
| ten shares of "up to 500" at a price that doesn't divide | at most 500 paid, and refused if the rounded shares come to 501 |
| the same under any cut and order of the lanes | the same balances |

## A signer that starts again

A signer enters each vote in its journal before it sends it. If the journal is lost, or an old copy is put back, it could vote a second time on the same question
and say something else, and its first vote may still be on its way. Then it counts like a liar.

| | Rule | Why | Shown by | Test |
| --: | --- | --- | --- | --- |
| 26 | **A signer that knows its journal is lost says nothing more on any question that could have been open.** It first writes an entry of its own with a new random number, and votes again only on what has this entry in its past: after a batch that holds it, or after a complete closing that covers it | What has that number in its past was made after the start, so it can't have voted on it before. Not by a date: a liar can date as it likes, or show an old batch as a new one | `Forgets.tla`, `-silent1`, `-silent3` | a signer without a journal is shown an old batch as if it were new, and stays silent |
| 27 | **At every start it asks for its own votes, and everybody who has the log may answer,** ordinary devices and the service too: a vote is signed, so nobody has to be trusted for it. It goes on once more than two thirds of the weight have answered, itself among them. Only where the quorum needs everybody, more than half are enough for first votes after 30 s | A second result there takes a second vote from every signer, so one intact journal rules it out. Elsewhere, with more than half, two who forgot are enough beside two liars of seven, and one could vouch for the other | `Forgets.tla`, `-asks1`, `-asks2` | both cases below |
| 28 | **If it is shown one of its votes that isn't in its journal, the journal is an old copy,** and rule 26 holds. It never takes the vote over and goes on | Every vote is in the journal before it is sent. One that is missing says that others may be missing, and those may not have arrived anywhere | `Forgets.tla`, `-stops1`, `-asks1-late` | it is shown its first vote of a round, and its second is still on its way |

**What this withstands.** With L liars among 3 L + 1 signers, searched for four signers, one liar and two rounds, and reasoned for more:

- *Signers who know of their loss:* any number. The open question stands still if fewer than 2 L + 1 others are left to vote, and then only a
  recovery helps, which people decide.
- *An old copy that nobody recognises,* if each vote sent before the loss has reached all honest signers: up to L of them beside L liars. One more breaks it.
- *The same while votes are still on their way:* only as many as there are fewer liars than L. **One such signer beside L liars can bring two results, whatever it
  asks** (`-asks1-late`, `-sure1-late`, `-stops1-late`): nobody can show a vote that nobody has. So an old copy counts as a liar in the reckoning, and
  asking only makes the accident rarer.

**A copy of a device leaves its journal out.** So whoever puts a backup back has none, knows it, and follows rule 26. An old copy that nobody
recognises then only comes from copying a whole running machine.

*Not taken: to ask the others how far their logs go, and to be silent for two batches past the highest answer.* That is right only with answers from 2 L + 1 signers
*besides itself*. If its own counts among them, the others may be L liars and those who settled nothing. It also fails with one signer who lost its log too
(`silence.py`). Rule 26 counts nobody, and works with any number of lost logs.

*Not taken: to treat every start like a lost journal.* After a power cut for all, nobody would be left to settle the batch that has their entries.

*Not taken: to count only answers of signers who are sure of themselves, unless all answer.* It withstands no more (`-sure2`): one of two who forgot learns its own votes
again, is sure from then on, and still knows none of the other's. And after a power cut nobody is sure, so one dead machine would hold up the log for good.

*Not taken: to take over the newest value that enough first votes back, and go on two rounds later.* Without a promise it has two results (`-takes1`). It is
safe if whoever answers also votes no more in the rounds before. That is by reasoning: the search with it did not come to an end. And it needs answers from
more than two thirds *without itself*, all sure. Those are enough to settle the question alone. So it helps in no case in which silence does not.

**The smallest case against "more than two thirds, whoever answers"** takes four signers, one of them a liar, and two old copies. h1 and h2 vote `a` in both
votes of round 1, h3 votes `b` in the first. With the liar's, `a` is settled for whoever holds these. h1 and h2 lose their journals. h1 asks: h2 knows nothing, the
liar shows nothing, and these are three. h1 votes `b` twice in round 1, h3 gives its second vote for `b`, and with the liar's `b` is settled too. **Against "more than
half after 30 s"** seven signers with two liars and two old copies are enough: each of the two hears from the other and from the liars.

## Not for the votes

These hold as well, and the program of the row or thing keeps them. A lane knows only how much is left in it, so nobody buys a certain part. An auction's end moves
on with each late bid (`auction.py`), and each bid is higher by a set step.

*The times above* are reckoned with 100 ms a message, or simulated with 30 to 170 ms. None is measured on devices.
