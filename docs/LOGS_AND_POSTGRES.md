# Between a log and Namlu's Postgres

Status: design, 2026-12-22. Part of [What one log can believe about another](PROVEN_LOGS.md). The receiving side
exists on Namlu's branch `answers`: `namlu.log_ask` says what an app accepts, `namlu.log_answer` saves evidence as
pending, a worker checks it outside the transaction, and `namlu.log_use` uses it inside one. Nothing here
replaces that. It adds questions and a second, smaller form of evidence.

## 1. What a log can show Namlu

"Now" is branch `answers`. "Path" is a signed header and salted paths in the [state tree](STATE_TREE.md); no proof
system. "Hidden" needs a proof that hides. Path sizes are estimates for one to three signers.

| Question | Now | Path | Hidden |
|---|---|---|---|
| This entry was made by someone allowed to, and the program took it | Certificate and one member's word. Up to 1 MiB | Header, path into `history`, chosen fields of the outcome. 7 to 18 KB | Not needed |
| The value at this path is V | Only as a result signed by k members | Header and path. 7 to 18 KB | Not needed |
| This key holds role R, or may do X | Not offered | Header, path into `can` (§2), and the key's own signature over the question. 12 to 23 KB | §3: without the key |
| V is at least N | A result signed by k members | Only if the page publishes that yes or no as a value of its own | V stays hidden |
| A total by the asker's own program | k members run it and sign | **The same: k members sign** | No plan for JavaScript |

| | Now | Path | Hidden |
|---|---|---|---|
| To make it | A device with the whole history | Any reader's device, also one that started from a checkpoint. Milliseconds | 1 to 11 s natively, by measured stand-ins (below) |
| To check it | 0.23 s for 1.0 MB | A few ms | 0.06 to 0.2 s |
| Namlu learns | The entry, ids of all others, the member list | The one value, the log, its signers, the time, how large the maps on the path are | The log, its signers, the time, the yes, a tag |

The stand-ins are Namlu's own measurements (its design N, N5.2): hiding proofs of 5 to 80 Keccak hashes took 1.2 to 11 s,
660 to 690 KB, on a busy laptop. A path is some 30 to 50 hashes. Nobody has measured it with this tree's hash,
or in a browser. The fast proof system of the parallel study hides nothing, so it does not help here.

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
groups, each one's grants, delegations from other logs and their age, role definitions, cut inheritance, removals,
bans and expiry. Showing all that would take a dozen paths and reveal much of the group. So the kernel writes the outcome
as a map of its own, next to the registers:

`can/<key id>/<target>/<capability>` → until when. `can/<key id>/role` → the page role.

- One permission is one path. A removed key has no entry. `can/@anyone` holds what everybody may do.
- It is computed by the same rules that admit facts, so it can never say more than the kernel allows.
- It has an entry for every known key, also those a delegation brings, so up to 100,000. Only keys whose rights changed are
  written again. What that costs has to be measured.
- An expiry shows as the time in the entry. It is compared with the time of the *use*, not of the header.
- **The authority domain is not secret from the log's own service**, which needs it to check writes. So its salts protect
  against Namlu and other readers, and the service gets the salt key. In a private log the app's domains
  stay closed to the service, as now.

## 3. Hiding who

These are two levels, and an app should say which one it needs.

**(a) One value and nothing else.** Salted paths. Works as soon as the tree exists.

**(b) Some member with role R, unnamed.** The obvious way is a signature inside a hiding proof: 76 to 93 s and about 1.4 MB
for one ML-DSA signature, measured. There is a cheaper way:

1. Each person picks a secret, once. A fact signed by their device puts its hash into the authority state, under
   `unnamed/<role>`. The kernel keeps one per account and removes it when the role ends.
2. To answer, they prove: "I know a secret whose hash is in this map under this root". That is a path and one
   more hash, so no signature is inside. It falls in the class of 1 to 11 s above.
3. The log's signers sign the header in the open, as always.

**Once, without a name.** The same proof shows a tag, `hash(secret, log, purpose)`. `namlu.log_uses` already refuses the same subject
twice; the tag takes that place. Tags for two purposes cannot be linked. The tag must come from a secret like this one.
It cannot come from a signature, because one key can make many valid signatures of the same words.

| What remains | Why, and what to do |
|---|---|
| **Namlu knows who handed it in** | A signed-in person's answer carries their name in Postgres. The app's worker or a guest has to hand it in. Address and time can still give someone away |
| A small group | One of three is a guess of one in three. Show the size of the map to the person first |
| A second secret means a second vote | The question fixes one point for everybody. Secrets added later are not under that root |
| Nobody can be held to account | That is the purpose. Do not use it where someone must be |
| The other members and the service see who registered a secret | But not which tag is whose |

## 4. Freshness

Someone removed yesterday can still show yesterday's root. **No proof can say that nothing newer exists.** Four
things together close the gap to a time the app chooses:

1. **`p_max_age` is required for permissions**, as it is for results. It is compared with the time the log's
   signers signed, not the time of the evidence. An hour is a sensible start; for money, minutes.
2. **The signers restate.** In a quiet log they sign the same root with a new time (a batch without facts, or a close).
   Without a signer online, answers grow too old, and the app sees "too old" and not a wrong yes.
3. **Early headers for removals.** Final state is about ten minutes behind. A question about permissions may
   accept a header by the log's owners about state that is not final yet.
4. **Namlu never goes back.** It keeps the newest header it has seen of each log and refuses older ones for permissions.
   Whoever removes a member has their device hand Namlu the new header at once, about 5 KB. From then on
   the old root is dead there, whatever its age.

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

1. With the tree: `can`, and outcomes in `history` as small maps, so that one field can be shown alone.
2. In Namlu: evidence of a header and paths beside today's form; the questions `value` and `permission`; the newest header per log.
3. Signed statements by Namlu, when the first log needs one.
4. `unnamed` and tags, when there is a hiding proof for this tree's hash. The entry in the authority state is cheap and could
   be made earlier, but nobody should be asked for a secret that has no use yet.
