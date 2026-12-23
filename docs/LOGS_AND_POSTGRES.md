# Between a log and Namlu's Postgres

Status: design, 2026-12-22. Part of [What one log can believe about another](PROVEN_LOGS.md). The receiving side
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
| This key holds role R, or may do X | Not offered | Header, three to five paths (§2), and the key's own signature over the question. 14 to 26 KB | §3: without the key |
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

Today's authority registers fit the tree, with two changes.

| Registers | In the tree |
|---|---|
| `devices`, `accounts`, `roleDefs`, `capabilities`, `bindings`, `wrapKeys`, `invites`, `groups`, `imports` and most others: maps by a text key | Maps, as they are. An import's grants are a map inside |
| `revoked`, `banned`, `withdrawn`, `seals`, `cuts`: sets | Maps to `true` |
| `domainLane`, `domainFinality`, `domainPrivacy`, `registry`, `authorityRules`: segments, oldest first | Lists |
| `grants` (`subject, role, target` in one key), `groupMembers` | **Change:** maps in maps, so "all grants of this subject" is one whole map |
| `proposals`, `joinRequests`, `recoveryRequests`: maps in order of arrival, where the oldest gives way | **Change:** each entry gets a number, because a map has no order |

**But a permission is not one register.** The kernel works it out from many: the device's account, keyring and
groups, each one's grants, delegations from other logs and their age, role definitions, removals, bans and expiry. And
it *climbs*: a right on the page counts for its domains and topics, except below a cut (`inherit: false`).
Showing the raw rows would take a dozen paths and reveal much of the group. So the kernel writes two maps next to them:

| Map | Holds |
|---|---|
| `held/<subject>` | What this key, account or group has through itself, its account, `@signed-in`, groups and keyring, *where it was granted*: target → capability → the ways, each with its end. And `gone`: `true`, with nothing else, for a removed or banned key or a banned account, `false` for all others |
| `target/<target>` | Each topic and domain: the `domain` it is in (null if in none), whether it is `cut`, whether it is `private` |

`role/<key id>` holds the page role for display. It is a map of its own, so no target can be mistaken for it.

- **The checker climbs, never the reader.** It is the kernel's own `can` (packages/authority). It gets its rows from paths
  in place of registers. If it needs a row that nobody showed, the answer is an error that names the row, neither yes nor no. A
  topic without grants of its own is no special case, and a cut cannot be overlooked: `target/<topic>` always has to be shown.
- Three to five paths, some 3 to 5 KB in all. They share a header. A right that sits on the page is found last, so the empty
  places below it are shown too.
- `held/@anyone` has what everybody may do. The checker asks there first. If that is enough, it needs only `gone` from the key's own row, because a ban would take the right away.
- **"Missing" is a usual answer here, and shows a neighbour's place** ([State tree §1](STATE_TREE.md#1-two-shapes)). For a key with a row, the neighbours are other
  targets that it or `@anyone` has rights on. `gone`, `cut`, `private` and `domain` are always written, as `false` or null where they don't apply, so asking for them shows no neighbour,
  and every key and account the page knows has a row. So whoever gets in by a right that `@anyone` has right there shows none at all.
  A true stranger has no row, and that has to be shown, because a ban would stand there. So Namlu then sees the place of some other key in `held`, and knows that it
  belongs to the page if it has met that key before.
- The rows are made by the same rules that admit facts, so an answer can never say more than the kernel allows.
- `held` has an entry for every known key, also those a delegation brings, so up to 100,000. Only keys whose rights changed are
  written again, and a cut changes one row. What that costs has to be measured.
- **Until when.** Each way has its own end: the earliest of the expiries along it (a group membership, then the
  group's grant). The right holds at the time of *use* if any way does, so an entry runs out without anyone writing.
- **From when.** A root for time T holds only facts dated up to T. A grant dated later is not in it, and a grant has no start
  of its own today. A changed role definition counts from the root whose T includes it, and the kernel then rewrites every
  entry of that role. If grants ever get a start, each way gets a `from` beside its end, and a reader that does not know it
  must refuse the entry. So the answer is "at the time of this root", never "last week": ask for an older root.
- **Rights that come from another log** end when that log's last word grows too old (`maxStalenessMs`). Written into every
  entry, that end would have to be rewritten up to 100,000 times whenever the source speaks. So such a way names its
  delegation, and the end stands once, in `word/<alias>`. It takes two paths, and it also runs out by itself. A delegation
  without `maxStalenessMs` never does. A reader can ask for a limit of its own on `word/<alias>`.
- **The authority domain is not secret from the log's own service**, which needs it to check writes. So its blinds protect
  against Namlu and other readers, and the service gets the state key. In a private log the app's domains
  stay closed to the service, as now.

## 3. Hiding who

These are two levels, and an app should say which one it needs.

**(a) One value and nothing else.** Paths in a private state. Works as soon as the tree exists.

**(b) Some member with role R, unnamed.** The obvious way is a signature inside a hiding proof: 76 to 93 s and about 1.4 MB
for one ML-DSA signature, measured. There is a much cheaper way:

1. Each person's device makes a secret, once: 32 random bytes. A fact signed by the device puts a hash of it into the authority
   state, into the list `unnamed/<role>`. The kernel keeps one per account and sets the item to `null` when the role ends.
2. To answer, they prove: "I know a secret whose hash is an item of this list". Inside are the path in that list and three more
   hashes, no signature. The path from the state's root down to the list is shown in the open, like any other.
3. The log's signers sign the header in the open, as always.

**Measured** (proof study, 2026-12-22, `ZK-FACTS.md`; **neither the circuit nor its hiding has been reviewed**): 32 levels take 347 ms in one WebAssembly
thread in Node, the proof is 426 KB, checking takes 5 ms. A browser has not been measured. So it is an option for **joining, or for proving a right once**. The app then gives a
short-lived pass. It is too large to send with every request.

*Why a numbered list and not a map:* every member's path has the same length, so a proof's shape gives nothing away and the circuit has one form. No hash of a key has to be
shortened. Up to 29 levels (537 million places) the proof takes half the time of the measured one. A place can be used again, because the tag comes from the secret.

**Once, without a name.** The same proof shows a tag, `hash(secret, log, purpose)`. `namlu.log_uses` already refuses the same subject
twice; the tag takes that place. Tags for two purposes cannot be linked. The tag must come from a secret like this one.
It cannot come from a signature, because one key can make many valid signatures of the same words.

**The secret must be random and long.** Its hash is open to all members and the service. A secret that somebody chose, or that
follows from a name, a password or a public key, can be guessed and compared with the hash. Whoever has it can also work out
*every tag that person ever used*. So no person types or sees it, and the interface takes none from outside.

**A second or restored device.** The secret travels in the person's keyring, like their other keys. All their devices then have
the same one and make the same tag, so nobody votes twice. A person restored from the keyring gets the old secret back.
If it is lost for good, they register a new one, which replaces the old hash. Then:
- In questions already open they have no vote any more, even if they had not voted. Their new hash is not under the root the
  question fixed, and it must not be, because nobody can tell whether they had voted.
- They take part in every question that fixes a later root.
- After a theft the same step shuts the thief out of later questions, not of open ones.

| What remains | Why, and what to do |
|---|---|
| **Namlu knows who handed it in** | A signed-in person's answer carries their name in Postgres. The app's worker or a guest has to hand it in. Address and time can still give someone away |
| A small group | One of three is a guess of one in three. Show the number of members to the person first |
| A second secret would be a second vote | The question fixes one point for everybody, before it opens. Secrets added later are not under that root |
| Nobody can be held to account | That is the purpose. Do not use it where someone must be |
| The other members and the service see who registered a secret | But not which tag is whose |

## 4. Freshness

Someone removed yesterday can still show yesterday's root. **No proof can say that nothing newer exists.** These rules
close the gap to a time the app chooses.

**How old.** `p_max_age` is required for permissions, as it is for results. It is compared with the time the log's signers signed.
An hour is a sensible start; for money, minutes. In a quiet log the signers sign the same root again with a new time. If none
is online, answers grow too old, and the app sees "too old", not a wrong yes.

**How new.** A header dated more than 60 seconds after the reader's own clock is refused and not kept, whoever signed it. The log's
service already does this with batches and statements (`maxFutureSkewMs`). Namlu's clock is that of its checking worker. In a
log the clock is the time of the fact that carries the answer. So a signer with a fast clock, or a bad one, can put others off
by a minute at most.

**Two lines, held apart.** Final and early headers do not form one sequence, so Namlu never compares them by time alone.

| | Final | Early |
|---|---|---|
| Signed by | The log's own signers, enough of them | A key with the role the question names (say `owner`), shown by paths in the last final authority state, which must not be older than `p_max_age` |
| Kept | The newest for each log. An older one is refused, so Namlu never goes back. Two for one place in the log stop it ([attacks](PROVEN_LOGS_REVIEW.md)) | The newest for each key. It replaces only that key's own, and never moves the final line |
| May something start from it? | Yes: links to new signers, claims | No. It may never become final |
| Ends | When a newer final one comes | When a final one comes whose time is not before its own: by then the log has decided every fact up to there. At `p_max_age` in any case |

**An early header may take a right away and never give one.** Final state is about ten minutes behind, which is too slow for a removal.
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

1. With the tree: `held` and `target`, and outcomes in `history` as small maps, so that one field can be shown alone.
2. In Namlu: evidence of a header and paths beside today's form; the questions `value` and `permission`; the newest final
   header per log, and early removals.
3. Signed statements by Namlu, when the first log needs one.
4. `unnamed` and tags, when the hiding proof has been reviewed. The entry in the authority state is cheap, but nobody should be asked for
   a secret that has no use yet.
