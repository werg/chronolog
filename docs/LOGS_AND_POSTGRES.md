# Between a log and Namlu's Postgres

Status: design, 2026-12-22; on Chronolog's side §2 is built. Part of [What one log can believe about another](PROVEN_LOGS.md). The receiving side
exists on Namlu's branch `answers`: `namlu.log_ask` says what an app accepts, `namlu.log_answer` saves evidence as
pending, a worker checks it outside the transaction, and `namlu.log_use` uses it inside one. Nothing here
replaces that. It adds questions and a second, smaller form of evidence.

## 1. What a log can show Namlu

"Now" is branch `answers`. "Path" is a signed header and paths in the [state tree](STATE_TREE.md); no proof
system. "Hidden" needs a proof that hides. Path sizes are estimates for one to three signers.

| Question | Now | Path | Hidden |
|---|---|---|---|
| This entry was made by someone allowed to, and the program took it | Certificate and one member's word. Up to 1 MiB | Header, path into `history`, chosen fields of the outcome. 7 to 18 KB | Not needed |
| The value at this path is V | Only as a result signed by k members | Header and path. 7 to 18 KB | Not needed |
| This key holds role R, or may do X | Not offered | Signed root, three paths (§2), and the key's own signature over the question. Under 1.5 KB of paths | §3: without the key |
| V is at least N | A result signed by k members | Only if the page publishes that yes or no as a value of its own | V stays hidden |
| A total by the asker's own program | k members run it and sign | **The same: k members sign** | No plan for JavaScript |

| | Now | Path | Hidden |
|---|---|---|---|
| To make it | A device with the whole history | Any reader's device, also one that started from a checkpoint. Milliseconds | Membership: 0.35 s in WebAssembly, not reviewed (§3). Values: 1 to 11 s natively, by measured stand-ins (below) |
| To check it | 0.23 s for 1.0 MB | A few ms | 0.06 to 0.2 s |
| Namlu learns | The entry, ids of all others, the member list | The one value, the log, its signers, the time, how large the maps on the path are | The log, its signers, the time, the yes, a tag |

The stand-ins are Namlu's own measurements (its design N, N5.2): hiding proofs of 5 to 80 Keccak hashes took 1.2 to 11 s,
660 to 690 KB, on a busy laptop. A path is some 30 to 50 hashes. Nobody has measured it with this tree's hash,
or in a browser. The fastest proof system of the parallel study hides nothing, so it does not help here.

**A copied answer.** A path is only bytes. Whoever sees it can hand it in again. So a role needs the key's
signature over the question, the purpose and Namlu's database, and an entry or value is used once (`p_once`)
or names its purpose in itself, as now.

**Where only members' signatures do it.** A header says that the log's signers name this root. In a page with JavaScript
reducers nothing else shows that the root is right: the signers ran the program, or k members did. A path is
then exactly as good as those signatures. The asker chooses whose count (`p_members`, `p_k`), as now. What a page
author has today stays: `entry`, `result` with a program of one's own, `log_sign`, the member lists. An app
that asks for k members still gets k members.

```sql
select namlu.log_ask('member', 'permission', 'authority', $log, p_can => 'write', p_on => 'topic:payments', p_max_age => '1 hour');
select namlu.log_ask('paid', 'value', 'app', $log, p_path => array['topic', 'payments'], p_all => true);   -- a list of keys, never one string
select namlu.log_answer($question, $log, $evidence);        -- checked outside your transaction
begin;
insert into bookings (id, by) values ('b1', namlu.log_use($answer, $question, $log, p_for => 'b1')->'proof'->>'key');
commit;
```

## 2. Permissions as paths

Built. The authority's state holds an answer for each question that others may ask: a numbered seat for each person, and a row for each audience, "who holds all of these
capabilities on this target?" ([Rights that others can check](AUTHORITY_MODEL.md#210-rights-that-others-can-check)). A page declares what it wants to be asked with `declareAudience`,
a device shows its right with `session.showRight`, and Namlu's worker checks it with `checkNamedRight`.

- **What it takes:** a signed root, three paths (two slots of the seat and the audience's row), and the key's own signature over the question. The paths are under 1.5 KB.
- **What Namlu learns:** the device, the number of its seat, and the one cohort that gives the right. No other member, group or grant.
- **An answer can't say more than the kernel allows:** the fold works out the rows with its own `can`. Cuts, bans, definitions of roles and rights from other logs are in it already.
- **Until when.** The seat and the row carry their ends as whole minutes. Namlu compares them at the time of *use*, so a right runs out without anybody writing.
- **From when.** The answer is "at the time of this root", never "last week": for that, ask for an older root.
- **Without looking again.** The row's `lost` says when anybody last lost this right. Whoever Namlu let in under an earlier root stays in as long as `lost` lies before the closed cut that this
  root names (`passStands`). So after somebody is removed the others show nothing new, except those who hold the same right.
- **The authority domain is not secret from the log's own service**, which needs it to check writes. So its blinds protect against Namlu and other readers, and the service gets the
  state key. In a private log the app's domains stay closed to the service, as now.

## 3. Hiding who

These are two levels, and an app should say which one it needs.

**(a) One value and nothing else.** Paths in a private state.

**(b) Some member with right R, unnamed.** The obvious way is a signature inside a hiding proof: 76 to 93 s and about 1.4 MB for one ML-DSA signature, measured. The cheaper way is a secret
that the person's devices share, and whose digest stands in their seat ([The two secrets of a seat](AUTHORITY_MODEL.md#the-two-secrets-of-a-seat)). They prove: "I know the secret of a seat in this
list, and one of its cohorts is in this row". Inside are the path in the list and a few hashes, and no signature. The log's signers sign the root in the open, as always.

**The seats, their secrets and their lockboxes are built. The proof isn't.** A study measured a circuit of this kind (2026-12-22; **neither the circuit nor its hiding has been reviewed**): 32 levels take
347 ms in one WebAssembly thread in Node, the proof is 426 KB, checking takes 5 ms. A browser has not been measured. So it is an option for **joining, or for proving a right once**. The app then
gives a short-lived pass. It is too large to send with every request.

**Once, without a name.** The same proof shows a tag, a hash of the secret, the log and the purpose. `namlu.log_uses` already refuses the same subject twice; the tag takes that place. Tags for two
purposes cannot be linked. The tag cannot come from a signature, because one key can make many valid signatures of the same words.

| What remains | Why, and what to do |
|---|---|
| **Namlu knows who handed it in** | A signed-in person's answer carries their name in Postgres. The app's worker or a guest has to hand it in. Address and time can still give someone away |
| A small group | One of three is a guess of one in three. Show the number of members to the person first |
| A new seat is a second vote | A question takes only secrets from before it was asked (`secretCounts`). A person who gets a new seat counts as one more in questions asked later |
| Nobody can be held to account | That is the purpose. Do not use it where someone must be |
| Whoever has the secret can work out every tag that person ever used | So no person types or sees it, and it travels only between keys of that person |

## 4. Freshness

Someone removed yesterday can still show yesterday's root. **No proof can say that nothing newer exists.** These rules
close the gap to a time the app chooses.

**How old.** `p_max_age` is required for permissions, as it is for results. It is compared with the time the log's signers signed.
An hour is a sensible start; for money, minutes. In a quiet log the signers sign the same root again with a new time. If none
is online, answers grow too old, and the app sees "too old", not a wrong yes.

**How new.** A header dated more than 60 seconds after the reader's own clock is refused and not kept, whoever signed it. The log's
service already does this with batches and votes (`maxFutureSkewMs`). Namlu's clock is that of its checking worker. In a
log the clock is the time of the fact that carries the answer. So a signer with a fast clock, or a bad one, can put others off
by a minute at most.

**Two lines, held apart.** Final and early headers do not form one sequence, so Namlu never compares them by time alone.

| | Final | Early |
|---|---|---|
| Signed by | The log's own signers, enough of them | A key with the role the question names (say `owner`), shown by paths in the last final authority state, which must not be older than `p_max_age` |
| Kept | The newest for each log. An older one is refused, so Namlu never goes back. Two for one place in the log stop it ([attacks](PROVEN_LOGS_REVIEW.md)) | The newest for each key. It replaces only that key's own, and never moves the final line |
| May something start from it? | Yes: links to new signers, claims | No. It may never become final |
| Ends | When a newer final one comes | When a final one comes whose time is not before its own: by then the log has decided every fact up to there. At `p_max_age` in any case |

**An early header may take a right away and never give one.** Final state is about a second behind while the log's voters are there, and stands still while too few of them are. A removal can't wait for that.
1. The device of whoever removes a member hands Namlu the early header *and the path that shows the right gone* for that key. About
   7 KB. A header alone does nothing.
2. Namlu notes it for that key only. From then on a final root that still shows the right does not help. Nobody else has to
   show anything new.
3. When the final line passes that time, the note ends, and the final state counts again. If the log refused the removal, the right
   is back. That is correct: the log decides, not the one who signed early.

So the worst an owner's key can do with a wrong early header is a wrong *no* for people it points at, for as long as it goes on
signing. Removing that device in the log ends it, once the removal is final: the role is looked up, not the key. It can never make
a wrong *yes*. **Only an app that asks for `early` outright** takes a right from one, and then one key's word is enough, in both
directions. Tendriller's Homes work like that now, with the creator's key.

An answer without a name (§3b) shows no key, so a note about a key cannot stop it. There the removal counts from the next final header,
or the app fixes an early root for everybody.

What remains: signers who help the removed person, and a removal nobody told Namlu about, for at most `p_max_age`. If a
right must end on the second, the log itself has to decide the action, not Postgres.

## 5. From Postgres to a log

Postgres commits to nothing. A log can only take **Namlu's word** for a row, signed: this Space, this row, this value, this time,
for this purpose. The reader's source then says `early` or `signed` by Namlu's key, and the value says so.

| | One signed statement | Tables committed to a tree |
|---|---|---|
| What it rests on | Namlu's word | Namlu's word. Nobody can check that Postgres followed its rules |
| Many rows | One signature each | One signature for all |
| "This is all", "there is none" | Must be said in the statement | A path shows it, for that root |
| Two stories to two readers | Hard to notice | Two roots for one time are evidence |
| Cost | Nothing until asked | Every write to such a table updates the tree, one after another. A root must fit one snapshot |
| Reveals | The row | The row; sizes |

**Recommendation: single signed statements.** A tree over tables does not make a row more true. It mainly helps against
Namlu telling two stories, at a price on every write. Where a log has to rely on data that lives with Namlu,
there is a better tool: **a log ordered by Namlu** (its design N, N3). Its entry commits in the same transaction as the
rows, and it has a header, a root and paths like any other log. Rules written as a reducer can then be re-run by
others. So: put the few rows that others must believe into such a log, and leave the tables alone.

## 6. What to build, in order

1. Outcomes in `history` as small maps, so that one field can be shown alone. (Seats and audiences are built, §2.)
2. In Namlu: evidence of a header and paths beside today's form; the questions `value` and `permission`; the newest final
   header per log, and early removals.
3. Signed statements by Namlu, when the first log needs one.
4. The proof without a name and its tags, once the circuit has been reviewed (§3).
