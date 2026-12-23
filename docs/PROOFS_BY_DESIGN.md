# Proofs by design: state that is cheap to show

Status: **first version, 2026-12-23, for the formats of 0.4.0.** Nothing here is built. The prototypes (§8) and the build plan (§9) follow. *Open* marks what is not settled.
It builds on [PROVEN_LOGS.md](PROVEN_LOGS.md), [STATE_TREE.md](STATE_TREE.md) and [LOGS_AND_POSTGRES.md](LOGS_AND_POSTGRES.md), and changes parts of them (§3).

There is no general prover here. A proof is fast if it consists of a few BLAKE3 steps and comparisons. So whatever people need to show each other has to lie in the state in
that shape **before** anybody asks. This page says which shape, for which exchange, and what it costs those who never prove anything.

**How numbers are marked:** (m) measured, (c) computed from measured figures or from the layout, (a) assumed.

## 1. In short

1. **Two ways to show something, over the same rows.** *Open*: a path, checked in about 0.01 ms (m). *Hidden*: a proof that such a path exists, about 0.2 to 0.35 s in a tab (m, in Node), about 0.4 MB. Nearly every exchange is an open path. Hidden is for "somebody who…" and "at least…".
2. **What is shown is a record of 64 bytes in a numbered list.** That is one hash step for the record, and one step a level for the path. No CBOR, no text and no map inside a proof.
3. **Rights: one row a member (`seats`), one row a question (`audience`).** A member's row says which *circles* they are in. The question's row says which circles are enough. So granting a right to a group of 100,000, or taking it away, writes one row and not 100,000.
4. **Who somebody is, is shown by a secret and never by a signature.** Each member's row has the hash of a secret. A signature inside a proof takes 76 s (m); the secret takes one hash step.
5. **Messages and totals are records too**, with amount, time and running total at fixed places.
6. **No everyday case needs a committee.** An ordinary page answers with the host's word about rights and an owner's word about content (§4).
7. **Certificates stay outside every proof** and are checked once for each point, not for each question.
8. **Namlu uses the same rows.** A right shown once becomes a *pass*, an ordinary row in Postgres. A value is checked in the proxy, inside the same request.
9. **Ids stay SHA-256.** No exchange in §2 has to open one.

## 2. Who asks what of whom

*Point*: a header with its signatures: about 5.4 KB for one signer, 15 to 16 KB for three (c), once for each point held, not for each answer. *Path*: 0.7 to 1.3 KB (c).
"Hidden" gives the hash steps in the proof, then the time in a tab: 32 steps 181 ms, 64 steps 347 ms, 256 steps 1.45 s (m: WebAssembly in Node on a desktop; not in a browser, not on a phone).

### 2.1 Rights and people

| Exchange | Today | Afterwards | Hidden, and what leaks |
|---|---|---|---|
| **May this key do X?** Namlu, a shop or another log asks | Not offered; every asker would need the whole roster | Two paths (key → seat, seat) and the audience row, about 3 KB, and the key's own signature | Not hidden. Shows key, seat number, circle numbers; no names of groups or roles |
| **Is this somebody who may do X?** No name | Not offered. By signature in a proof: 76 s (m) | One hidden proof, once; then a pass | 21 steps for 100,000 members, one 32-step proof up to 268 million: **0.18 s**. Leaks: how many seats there are, which point, the time, the network address |
| **Member for at least 30 days**, or **right holds until T** | Not offered | The same path, one comparison more | The same proof, no further step |
| **Role in Home or a team's roster**, for a page | View of all grants (up to 100,000), cuts, import | One path under a point of Home, brought by whoever uses the right. A removal is pushed: early header and path, about 7 KB for a page (c) | Possible, 0.18 s. A page normally wants the name |
| **One vote a person** | Votes with names, or a program that trusts its members | Hidden proof with a mark for this question. Later votes in one season: a pass | 0.18 s. Votes of one season can be linked with each other, not with a person |
| **Poll result, count, any value** | Page observation; 7.5 KB and 10 to 16 ms a fact (m) | One path to the value | Not needed |
| **Namlu's word about a person** (key belongs to account, active, person or agent) | `namlu-key+jwt`, ES256, an hour; other tokens 5 minutes | The same `seats` in a log ordered by Namlu | 0.18 s. The mark for a site is the person's id there: the same each time, and different for each site. Namlu does not learn which site |
| **Release and its signers** | Release observation: view, cut, quorum | A point signed by the quorum, one path to the record of the release | Not needed |

### 2.2 Messages, money, totals

| Exchange | Today | Afterwards | Hidden, and what leaks |
|---|---|---|---|
| **A message from another log** | Import with its own certificate, over 2/3 of a committee each time | Path to the message's place, about 1.6 KB (c); the point once | 16 steps, about 0.1 s (c). Hides which of up to 1,024 messages. Leaks destination and block |
| **Payment received, receipt** | JSON with intent, keys, committee signatures and Prolly proof | Path to the record under a held point | 16 to 32 steps, 0.1 to 0.18 s |
| **Balance at least N** | A result signed by k members | Path (shows the balance) | Account record: 21 steps for 100,000 accounts, 0.18 s. Shows asset, N, time |
| **Paid or received at least N since a date** | k members compute it and sign | Two paths in a list with running totals | 46 steps with 20 levels, **0.35 s**. Leaks N, date, length of the list |
| **Exit from a vault** | 12 paths, 13 to 14 KB (c) | The same | Not hidden: home has to see payee and amount |

### 2.3 Namlu's Postgres (user, 2026-12-23)

| | Within a transaction | Pass | Whole table |
|---|---|---|---|
| For | A value, a payment, a receipt, a named right used once | A right used again and again, with or without a name | Lists an app joins and searches |
| Bytes | 0.7 to 1.3 KB a value | Named 3 KB once. Unnamed about 415 KB once (m) | About 0.8 KB for one row changed among 100,000; less for each row when many change (c) |
| Proxy or follower | 0.005 to 0.011 ms a path (m), one HMAC | Unnamed 4 to 5 ms once (m), then an index lookup | A path a changed row; then writing the rows |
| Tab | Nothing noticeable | 0.18 s once, in a worker | Nothing. The device that makes a change sends the piece with it |
| Namlu sees | Log, value, time, sizes on the path | Named: key and seat. Unnamed: a mark that means nothing elsewhere. **It still sees the signed-in account that hands it in, unless a guest or the app's worker does** | The published rows, nothing else of the log |
| Ends | With the transaction | §6.3 | When the publication ends |

### 2.4 Also found in the code

| Exchange | Today | Afterwards |
|---|---|---|
| Join attestation, from the host to a page | Signed text with account and **all** organization groups, up to 64, open to every reader of the authority | Names only the groups that this page has an audience for |
| Hidden author in a private group | The admin makes each member's seed and can tell who is who | A hidden proof once an epoch in place of the seed, where a page asks for it: then not even the admin can. 0.4 MB a member and epoch, so not by default |
| Poll with secret ballots (`verified-poll`) | Members see who chose what | Hidden proof with a mark; one vote a person as before |
| Vote in the OS (sudo), quorum, recovery helpers, treasury | Signed by name | The same. Names are the purpose |
| Invites, links, codes | Key or hash of a secret, used up | The same: one hash already |
| Allowances (`SpendCap`) | Row with what is left | The same row by a path. Hidden "at least N left" needs a 64-byte record; no use known |
| Dispute evidence | A whole step, 8.4 KB for a payment | The same |

## 3. What must change in which format

**Order of urgency.** 1 to 4 change what 0.4.0 fixes. All numbers in records are little-endian, as in the tree. Times are whole minutes since 1970 in 32 bits; an end is rounded down, a beginning up. Where an order decides something (`lost`), it is a place and not a time.

### 3.1 `seats` and `audience` in the authority state — `a11b`, ecosystem session

Replaces `held`, `target`, `role/…`, `word/…` and `unnamed/<role>` of LOGS_AND_POSTGRES §2 and §3, and `people` of ANSWERS_PLAN. None of them is built.

**`seats`**, a list. One record for each account, and for each key that has none:

| Bytes | Field |
|---|---|
| 0–31 | `commitment(secret)`, or 32 zeros if none was given |
| 32–39 | circles without an end, 64 bits |
| 40–47 | circles that end |
| 48–51 | the earliest end among those |
| 52–55 | since when this secret counts |
| 56–59 | member since |
| 60–63 | zeros |

- A seat number is never given to somebody else. Whoever comes back gets their old one. A removed or banned member's record is 64 zeros.
- **`device`**, a map: key id → seat number, or null once removed.
- A **circle** is a group, or "granted directly" for one audience. Bit 0: has an account. Bit 1: is an agent. A circle gets a bit when an audience first needs it, and no bit is used twice. After 64 a second list `seats/1` with the same numbers begins.

**`audience/<name>`**, one row for each question others may ask. Always there: one for each role on the page. An owner adds others with a fact `audience { name, cap, target }`:

```text
{ cap, target, anyone: bool, circles: [[bit, until]], lost: place }
```

- The kernel works out `circles` with its own `can`: climbing, cuts, nested groups and the ends of grants are all in here. The asker drops circles whose end has passed. No reader climbs.
- `lost` is the place (height, or cut in ms) of the last act by which anybody lost this right: removed, banned, taken out of a circle, a grant or role taken back, or a new secret because a device was removed. An end that passes is none, since every proof and pass has its own end. Passes rest on it (§6.3).
- **The statement:** the member's circles and the audience's have one in common; if it is one with an end, that end is not before the time asked for.
- Something nobody declared cannot be asked (`AUDIENCE_UNKNOWN`). That is the moment when people choose what outsiders may learn.

**Two rules of the authority change with it** (decided by main, 2026-12-23), because a circle has to be enough by itself:
1. A grant above a cut counts below it only if the **same** group or role also gives `govern`. Today the two may come from different grants.
2. Organization groups from a join attestation belong to the account. Today they belong to the one device that brought them.

| Cost when nobody proves | |
|---|---|
| Somebody joins, leaves, changes groups | One record and its path: 0.0023 ms native in a list of a million (m) |
| A role is given to or taken from a group of any size; a group is put in another | **The audience rows it touches. No member's row** |
| First audience that needs a group of 100,000 | All their records once: at most 80 ms native (c, from 7.8 ms for 10,000) |
| Space | 64 bytes a member and as much for nodes: 13 MB for 100,000 (c) |

If several circles end at different times, the earliest counts for all of them, until some fact makes the kernel write the row anew. Anybody may write `refresh` for that.

### 3.2 The member's secret — `a11b`, `ade5`

- The account's key group (0.4.0, account groups) holds **one random secret of 32 bytes for the person**, the same one Spec 13 §10 needs for repeatable command ids. Each use derives its own: `BLAKE3 derive_key("chronolog/proof-secret/v1", secret ‖ log id)`. So rows in two logs cannot be compared.
- The join fact, and a fact `seat_secret { commitment }`, carry 32 bytes. Devices do it unasked.
- **Several devices:** they share it, so they make the same mark. **Removed device:** the group makes a new secret, and each log gets a new commitment.
- **A new secret must not be a second vote.** A question names a time `T`. It takes only proofs under a point whose own time is **not before** `T`, and only secrets that count since **before** `T`; at equal minutes the answer is no. A point from `T` on already has every renewal before `T`, so the old secret is not under it any more. Whoever renewed later takes part by name, or in the next question.
- **Mark** = `tag(secret ‖ H(log, purpose))`, as the tree has it now. The same purpose gives the same mark, two purposes cannot be linked. Whoever gets hold of the secret can work out all marks made with it.

### 3.3 Messages between logs — ecosystem session

`out` stays *destination ‖ block* → list of up to 1,024. **Each item is a record `salt ‖ record(head)`**, not a plain value: one step less, and no new kind of leaf. The head:

| Bytes | Field |
|---|---|
| 0–31 | digest of the body, as a value of the tree, so one field can be shown alone |
| 32–43 | amount, 96 bits, 0 if none |
| 44–47 | minute of the batch |
| 48–51 | kind |
| 52–55 | asset or topic number |
| 56–59, 60–63 | number of the sender, of the receiver (seat or account; 0 if none) |

Ordinary cost: one hash step a message more than a bare hash, under 0.001 ms (c).

### 3.4 Lists with running totals (`tally`) — ecosystem session, `afcb`

A list that only grows, declared as an export (`{ from, tally: 'amount', by? }`) or, in the ledger, switched on for an account:

| Bytes | Field |
|---|---|
| 0–31 | digest of what it is about |
| 32–43 | amount |
| 44–47 | minute, never less than in the record before |
| 48–59 | total with this one, 96 bits |
| 60–63 | number of the other side |

"At least N since T" is two records: `total(b) − total(a) + amount(a) ≥ N` and `minute(a) ≥ T`, with a not after b. A count is a difference of places.
**Not for every account by default.** It would add two list changes to each payment, some 4 to 5 µs to 18 to 20 (c), and 128 bytes for each that nobody ever deletes. Whoever wants to show totals (a shop, a fund) switches it on.
A balance alone needs nothing new, only the numbered 64-byte account record that step (c) plans, with the balance in at most 128 bits.

### 3.5 The plain payment as a record — `ade5`, `afcb`

The measured batch proof (2.4 ms a payment) signs a payment of fixed form. Spec 13 signs `SHA-256` over a CBOR body, whose reading would have to be part of the circuit. **So an ordinary payment by a daily key needs a fixed form of its own**: payer number, payee
number, asset, amount, key number, last minute, 32 bytes of memo or claim. Two BLAKE3 steps. All else stays CBOR and SHA-256. Without it the batch figures do not hold for real payments. *Open: exact bytes, with both.*

### 3.6 Header and points — `a11b`

- The header stays as designed: one chain, all domain roots at one height. Not in any proof, so SHA-256 and CBOR do no harm there.
- `seats`, `device`, `audience`, `out`, `in` and `export` stand directly under the domain's root, by these names. A reader checks that way once for each point and keeps those roots; an answer is then one path.
- **The time of a header has to be renewed in a quiet log** without changing a root. Otherwise every right grows too old.

### 3.7 What stays, and why

- **Transaction, object, resource and person ids stay SHA-256.** Moving them touches contracts and Lean, and gains nothing in §2, where rows name each other by number.
- **The tree's format stays.** All of this is records, lists and maps it has already.
- **Maps for what is looked up by name in the open.** Never inside a hidden proof: their depth differs from key to key and can reach 256.

### 3.8 Rejected, because everyday use would pay

| Idea | Why not |
|---|---|
| Rights worked out for each member and target | A group's change writes every member; the reason for circles |
| Running totals on every account | §3.4 |
| A tree over Postgres tables | Every write would wait for one tree. §6.5 instead |
| BLAKE3 in Postgres itself | An extension, or milliseconds a path in SQL (a). The proxy takes 0.01 ms |
| A hidden proof with each request, or kept with each vote in the log | 415 KB each. The log keeps a hash of the proof; the proof goes once the batch is final, as signatures do |

## 4. Points, for each kind of log

**No case in §2 needs a committee.** A path is checked against a root, and it is the same path whoever signed that root. What differs is whose word the root is, and how soon it comes. An app shows that word.

| Kind of log | Who closes entries | Who signs the root | What the app shows | How soon | Signatures a point |
|---|---|---|---|---|---|
| **Ordinary page: rights** | The host | **The host.** It has to read the authority anyway, to check writes | "The host's word" | 5 minutes (today's window for pages); a removal at once | 1, about 5.5 KB |
| **Ordinary page: content**, private | The host, without reading | A device of an owner or admin | "Ada's word, she is an owner. Closed by the host at 14:05" | 5 minutes and until such a device is open; early at once | 2, about 11 KB |
| The same with `k: 2` | The host | Devices of two people | "The word of Ada and Ben" | when both were open | 3, about 16 KB |
| Page without the host in it (`owners`) | Owners' devices | The same devices | "Ada's word" | when one is open | 1 |
| **Home, roster, release log** | Its keyring; on a paranoid Home the owner's devices; for releases their quorum | The same key, as it can read | "Your Home's word" | **5 seconds**, see below | 1; releases their quorum |
| **One orderer**, such as Namlu | The orderer | The orderer | "Namlu's word" | about a second | 1 |
| **Committee** | More than 2/3 | The same | "The word of 5 of 7" | when agreed | up to 2/3 |

Sizes are a key and a signature (5,261 bytes each) and about 0.3 KB (c).

**What each word is worth**

| If this one lies | It can | It cannot |
|---|---|---|
| The host, about rights | say yes or no wrongly, and leave entries out. **It can do so today**, since it issues the attestations people join with. A member's device can notice a right that no entry gives, by computing the authority itself; an outsider cannot. A source can therefore ask for an owner's signature beside the host's, and on a page that keeps its host out an owner signs alone | name content it cannot read |
| The owner's device, about content | name any value. Only somebody who reads the log can notice. Two roots for one place are proof against them | pass as a second person, or go on after their removal is known |
| Host and owner together | the same, and show two histories | |
| The orderer, a committee | as in PROVEN_LOGS §7 | |

**One key and a committee are the same to every rule here.** An ordered log with one key, such as ku at first, has the same headers, points, paths, seats, messages, totals, passes and tables. Only the number of signatures in the header differs, and the word an app shows. The same exchanges, by who signs:

| Exchange | Ordinary page | Home, roster | Ordered, one key | Ordered, committee |
|---|---|---|---|---|
| Right, by name or not; vote | host's word; 5 min, early if asked | 5 s | about 1 s | when agreed |
| Right taken away | seconds | seconds | about 1 s | when agreed; early by an owner |
| Value, balance, total, poll result | owner's word; early at once, closed in 5 min | - | about 1 s | when agreed |
| Message out and in | closed, 5 min | - | about 1 s | when agreed |
| Receipt used once | closed, 5 min | - | about 1 s | when agreed, plus the span of a recovery for large sums |
| Vault: exit | owner's word is too little by itself; a claim that stood, or `k` people | - | the same | the same |
| Table in Namlu | early or closed, the app says | roster: 5 s | about 1 s | when agreed |

A value that lets money out for good should ask for more than one owner's word: `k` people, or a claim that stood. That is the reader's choice for each source, not a property of the log.

### 4.1 Entries that come late

- **A root counts up to a cut and says nothing about later.** Up to there the host has closed: whatever is dated earlier and was not listed is refused as late. So the accepted entries, their order and the state are fixed, and the root for a cut never changes.
- **It waits for the window**: 5 minutes on Tendriller's pages, 10 by default, 5 seconds in release logs (in the code).
- **Two things come sooner.** *Early*: an owner signs the state as it is now, and the app shows "not closed yet". *Taken in*: once the host has listed an entry it will never be refused as late; that takes about 5 seconds. It shows that the entry counts, not what the program made of it, since an earlier one may still arrive.
- **Home and rosters need no such window for people who write offline.** With 5 seconds, a change made offline is dated anew by the device and enters then, as Chronolog does today. So a role is final in seconds, given or taken away.

| Everyday case on an ordinary page | Waits |
|---|---|
| Is this key an editor; some editor, unnamed; one vote each | No: the right is long final. A new one: 5 minutes, or early if the asker allows it |
| Right taken away | Seconds (early, the host's word) |
| Number from a friend's page | No: early, marked |
| "They paid", booking in Namlu | Early at once, or 5 minutes for closed. The app chooses |
| Message to another log | 5 minutes: messages are numbered when the cut passes them |

### 4.2 What has to be in the format — `a11b`

He found seven obstacles; with them the requirements are:

1. **One form of point for all logs:** `{ log, recovery, atMs, authority: { place, root }, domains: { name: { place, root } }, decided }`. `place` is a height where there are batches, else the cut in ms. `decided` names each anchor signer's last statement by number and **hash**, so a signer who shows two histories is caught. A batch header is this form with the batch's own fields.
2. **The root is the tree's root and nothing else.** Entry counts, anchor heads and guest counts stand beside it.
3. **The state at a cut follows from the cut of the domain and that of the authority**, always both. One function makes it, also for `stateBefore`.
4. **An anchor statement signs the root of its list, not the list.** Today a reader outside needs all of up to 4,096 entry ids to check one signature, some 170 KB at 42 bytes each (c), and sees every id. With the list as a list of the tree it is 0.3 KB, and one entry in it is a path of 12 steps. Devices still get the whole list beside it; a statement whose list is missing counts as missing, never as a verdict.
5. **A domain with `out` knows no `withdraw`**, only `hide`, which names a cut or a height. Elsewhere a withdrawal is an act of the authority; since the point names the authority's cut, the root before it and the root after it do not contradict each other.
6. **The state key in a private domain without batches:** each entry is written under the *highest* epoch of any accepted entry up to and including it. The epoch is the one signed in the entry (`fact.epoch`), not the envelope's, and counts only if the group had it at the entry's place in the authority; otherwise a writer could name a key nobody holds. That follows from the order alone, so all devices agree wherever they cut, and nobody writes under an old key again. Entries in a row under one key are one edit, so the cost is one more edit for each change of key.
7. **The host signs no root of a private domain.** That one entry may lie in two envelopes does no harm then.
8. **Who may sign roots is an audience** (`roots`; by default owners and admins). **The reader looks the signer up in the point it already holds, never in the one being signed**, or anybody could name themselves. The first point comes from whoever makes the connection, or from genesis.

### 4.3 What it costs, and what stays

- For the signing device: finding what changed and making the root, about 40 ms for 100,000 objects (m), and one signature. Only when a cut has moved **and** somebody outside follows the log, or with a checkpoint.
- For the host: a root of the authority after each change there. Its table of seats changes in one row.
- **What stays: a private page whose owners never open it gives no new answers about its content.** Rights go on, by the host's word. Whoever needs content answered at any hour lets a helper read it: a device of their own that stays on, or a service they admit. That service then reads the domain, and the page says so.
- To lessen it, `roots` can include all writers. Then the device that just wrote also signs, and the app shows "the word of Cem, a writer".

## 5. A role from Home, without copying Home

A page holds a point of Home and rows only for people who have come to it. With their first write a person brings one path to their seat in Home; the page gives them a seat with the circle "from Home". When Home removes somebody, Home's early header and the path to the emptied seat go to the
pages, removals first, and the page empties its own. Home's `lost` tells a page that missed the push that something is gone; it then asks for its own people's seats.

A page of a Home with 100,000 people then holds as many rows as it has visitors.

**A private page seals its key once, to a group of Home** (main's proposal, 2026-12-23; the ecosystem session is asked). Each key group has a public key for sealing (ML-KEM-768, 1,184 bytes) whose secret part follows from the group's present key. It stands beside the group's key in Home's authority state. So everybody in the group opens the page, also on
a first visit with nobody else there. For each new key of the page that is one box of 1,136 bytes, whatever the size of the group.

| | |
|---|---|
| Somebody is removed from Home | Home's group gets a new key, as today. The page needs a new one too |
| Who makes it, if no device of the page is open? | **Nobody has to.** Only what is written later needs it, and whoever writes makes it first: any writer may start a new key of a group today (`group_epoch`). The host refuses entries under the old key once it knows the removal |
| What does the removed person read? | What was there while they belonged, as today; and what a writer sealed who had not heard yet, if somebody hands it to them, for the host no longer serves them |
| A newcomer to Home | Opens boxes made for older keys of Home, since newcomers get those keys too |
| Only some of Home may read the page | Home needs a key group for them. A page for one person outside seals to that person, as today |

### 5.1 The group's secret never gets into a page

Pages run other people's code, each on an origin of its own. The secret part of a group's key opens **every** page that sealed to it. So, as today, only Home or the host's own frame has it, and a page gets the key of that one page:

1. The box is sealed with **what it is for** as its associated data: Home's log, group and key number, the *page's log*, the page's key number and the hash of the page's key. Moved into another page's place it does not open.
2. The frame does not take the log's id from the page that asks. **It knows the asker by its origin** (the browser says it), and looks the origin up in the list of pages in Home's own state, which only Home's members write. The host is not asked which page belongs where.
3. It opens only the box that lies in *that* log, checks the hash of the key, and posts the key to exactly that origin.
4. A page may ask for its own older keys by number. That is all it can choose.

| A bad page of the same Home tries | What happens |
|---|---|
| To hand in another page's box | It is not taken from the asker. Copied into its own log, it does not open: the associated data names another log |
| To say it is another log | Its origin decides |
| To name another log in its own genesis or settings | Home's list counts, not the page's word |
| To frame Home or the host's frame and read its memory | Another origin; the browser forbids it |

### 5.2 Which keys stay around Home

Proposal; the ecosystem session has not read it yet.

| Key today | Afterwards | Who does its work |
|---|---|---|
| Extra signature on Home's list (`publishHomeDelegation`) | **Goes** | Home's root covers `seats` |
| `creator` key that signs a roster's view and its rotation | **Goes** | The same |
| Signer of Home's state | **No key of Home's own.** Home and rosters are closed and signed by the host's key for that log, which every page has already. A paranoid Home: the owner's devices | Automatic |
| `keyring:home` on each page, and its sealed secret at the host | **Goes** | The page's box for a group of Home |
| Home's inbox key | **Goes** | The group's public key |
| Passkey keyrings on single pages (`keyring:account`, `keyring:page`) | **Go**, if every account has a Home. *Open: pages of people who never open theirs* | Passkey opens Home, Home opens the page |
| `keyring:central` on each page | **Goes, both parts.** It gave keys to new devices of the owner, to invited people and to open joiners | Owner and team: the group's box. A person let in by name: a box for the key group of their account (0.4.0), so each new device of theirs opens it too. Invited by link: the link carries the key, as today |
| Secret for helping others recover (`guardian`) | **Goes as a stored entry** | Derived from the person's secret (§3.2) |
| `keyring:recovery` of Home: code, passkey, contacts | **Stays** | |
| Link keyring (`keyring:invite`) | **Stays**, ends with the link | |

So a person sets up one thing, as today: how they get back into Home. The host then holds no key that opens a private page, unless the owner leaves Home's recovery with the account. Today it holds one for each page by default.

**What is lost with `keyring:central`:** somebody who joins a private page through an open role, with neither link nor invitation by name, waits until a member is there. Hosted assistants that read a page (hosted MCP) need to be let in as a reader of their own, which the page then shows.

## 6. Namlu

### 6.1 What a developer writes

One line in the app's description, and one function:

```json
"logs": { "editors": { "log": "club", "audience": "editors", "max_age": "1 hour", "unnamed": true },
          "paid":    { "log": "shop", "path": ["export", "payments", "$1"], "once": true },
          "prices":  { "log": "shop", "table": "export/prices" } }
```
```sql
create policy edit on articles for update using (namlu.log_can('editors'));
insert into bookings (id, paid) values ('b1', namlu.log_value('paid', 'b1') ->> 'amount');
select * from logs.prices;
```

### 6.2 A value within the transaction

The draft holds, with three additions. The page sends the evidence with its query; the proxy finds the point, checks the path, and signs for this connection.
1. The signature covers **connection, signed-in account, question, log, point, value and an end**, not the connection alone: a pooled connection has the same number for the next person.
2. `once` stays a unique row (`log_uses`), written by `log_value` in the same transaction.
3. A point the proxy lacks comes along (5 to 16 KB, a few signatures to check) and is checked before the query, not in the transaction.

### 6.3 When a pass ends

A pass is `(question, holder, until, point)`. For each newer point the follower reads the audience's row, one path:

| | |
|---|---|
| `lost` is before the pass's point (compared as places, exactly) | Nobody lost this right since. **The follower extends the pass by itself; no page has to be open** |
| Named, `lost` is at the pass's point or after it | The follower asks for that seat's path and ends or keeps the pass |
| Unnamed, the same | Nobody can say whose it was. All unnamed passes of this question end after a time the app chooses (0 to 1 hour, default 1 hour), and open pages prove anew in the background: 0.18 s in a tab, 5 ms at Namlu |
| No newer point within `max_age` | The pass ends |
| The pass was made under an early point | It is checked against the next closed one: named by the seat's path, unnamed by a new proof |

So a right taken away by name ends in seconds. Unnamed, it is a choice: at once, and everybody proves again, or within the hour. **A group that removes people every few minutes should not use unnamed passes.**

**While something is only known early** (§4.1), up to 5 minutes on an ordinary page, about a second with one orderer:

| | `log_can` answers |
|---|---|
| A right was taken away | No, at once. Always |
| A right was given | No, until it is closed. Yes, if the app's description says `"early": true` |
| Both, in this order | As the last one says, by the two lines above |

`log_can_why('editors')` gives the reason, so that an app can say "You will be let in at 14:05" instead of "No".

### 6.4 Whole tables

The follower holds a point and the root of the export. It gets the changed rows with one shared path that leads from the old root to the new one, so nothing can be left out. The service of a private log cannot read, so the device that made the change sends the piece; if it drops out, the next
device to open the page does. Until then the table is behind and says since when.

### 6.5 From a Space to a log

What a Space publishes is an export of a **log ordered by Namlu** (design N, N3). The write puts a row into that log's queue in the same transaction; the root follows about a second later (a). So a log holds points of a Space as of any other log, and Postgres keeps no tree.

### 6.6 What goes, and what does each ability then

| Today | Afterwards |
|---|---|
| `log_questions` | The app's description, as a row `log_sources` |
| `log_answers`, `log_evidence`, `pending`, the queue, `log_answer`, `log_forget`, `log_evidence_of` | Gone. Checked before the query, nothing to keep. Who wants the evidence keeps it in a column of their own |
| `entry`: was this made | Path to the entry's outcome in `history`. It now also says that the program accepted it |
| `result`, k members' word | **Stays.** k members sign the *root* of a point, so one round covers every question about it. For a program the log does not run they sign `(program, point, result)`; the proxy checks up to 64 signatures before the query |
| `log_sign`, gathering at Namlu | Gathering happens in the log. The page brings all k at once |
| `log_uses` | Stays |
| `max_age`, "is there a newer one" | Stays, against the held points |

## 7. What cannot be made cheap this way

- **That a JavaScript program computed the right state.** A path rests on whoever signed the root, or on k members.
- **Totals and orders nobody declared beforehand.** They need k members, or the whole map.
- **Hiding which log it is.** Its signatures would have to be inside: 76 s for one (m).
- **"Nothing newer exists."** Only `max_age` limits that.
- **"At least three of these people agree", without names.** Each shows it alone and gives a mark; the proofs add up.
- **Hidden proofs of absence in a map**, and anything in a hidden map of more than about 28 levels at this speed.
- **Small hidden proofs.** 300 KB is the least measured, at three times the time.
- **Hidden payments.** The parts are here (record, secret, mark, sum), the rules around them are not. Not planned.

**What rests on nobody's review yet:** the circuits, and the hiding of the prover. Open paths need neither.

## 8. Prototypes

To come: a permission without a name, a role from another log with freshness, a message in a stretch, a total of at least N; native, WebAssembly, tamper tests.

## 9. Build plan

To come.
