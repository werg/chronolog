# Proofs by design: state that is cheap to show

Status: **2026-12-23, for the formats of 0.4.0.** Prototypes: §8. Build plan: §9. *Open* marks what is not settled.
It builds on [PROVEN_LOGS.md](PROVEN_LOGS.md), [STATE_TREE.md](STATE_TREE.md) and [LOGS_AND_POSTGRES.md](LOGS_AND_POSTGRES.md), and changes parts of them (§3).

There is no general prover here. A proof is fast if it consists of a few BLAKE3 steps and comparisons. So whatever people need to show each other has to lie in the state in
that shape **before** anybody asks. This page says which shape, for which exchange, and what it costs those who never prove anything.

**Where something is built, its own page counts and not this one:** rights that others check in AUTHORITY_MODEL §2.10, going by another log in SHOWN.md, bytes and vectors in STATE_TREE.md, points and votes in FINALITY.md (branch `joined`). §3.1, §3.3, §5.3 and §6.3 here were brought up to that on 2026-12-24 for rights and one-time rows. *Points and votes (§4) were not compared again.*

**How numbers are marked:** (m) measured, (c) computed from measured figures or from the layout, (a) assumed.

## 1. In short

1. **Two ways to show something, over the same rows.** *Open*: a path, checked in about 0.01 ms (m). *Hidden*: a proof that such a path exists, about 0.1 to 0.35 s in a tab on a desktop (m), about 0.33 MB. Nearly every exchange is an open path. Hidden is for "somebody who…" and "at least…".
2. **What is shown is a record of 64 bytes in a numbered list.** That is one hash step for the record, and one step a level for the path. No CBOR, no text and no map inside a proof.
3. **Rights: one row a member (`seats`), one row a question (`audience`).** A member's row says which *cohorts* they are in. The question's row says which cohorts are enough. So granting a right to a group of 100,000, or taking it away, writes one row and not 100,000.
4. **Who somebody is, is shown by a secret and never by a signature.** Each member's row has the hash of a secret. A signature inside a proof takes 76 s (m); the secret takes one hash step.
5. **Messages are records too**, and so is a balance, with amount and time at fixed places.
6. **No everyday case needs a committee.** An ordinary page answers with the word of its owner's devices, about rights as about content (§4).
7. **Certificates stay outside every proof** and are checked once for each point, not for each question.
8. **Namlu uses the same rows.** A right shown once becomes a *pass*, an ordinary row in Postgres. A value is checked in the proxy, inside the same request.
9. **No new kinds of things.** A signed root is an ordinary entry (a *vote*, §4.2), a seat's slots, an entry's parts and the genesis share one construction, and a page sealed from its host runs on the log service as it is (§5.4). §3.9 lists what each thing here replaces.

## 2. Who asks what of whom

*Point*: a signed root somebody holds. That is one vote (§4.2) with one of its parts, 5.6 KB for one signer (c), or a batch header with its votes. Needed once for each point held, not for each answer; 3.6 KB for each further one, when the reader has the signer's key (c). *Path*: 0.7 to 1.3 KB (c).
"Hidden" gives the hash steps in the proof, then the time in a tab (m: Chromium on a desktop, §8.1; no phone was measured): up to 16 steps 87 ms, 32 steps 170 ms, 64 steps 336 ms. **16 steps are the least:** a smaller proof has too few random values to hide what it opens, and the library refuses to make it (§8.3). A right in a list of up to 2,048 people fits into 16, a larger list takes 32.

### 2.1 Rights and people

| Exchange | Today | Afterwards | Hidden, and what leaks |
|---|---|---|---|
| **May this key do X?** Namlu, a shop or another log asks | Not offered; every asker would need the whole roster | One path to the seat and two opened slots, 0.8 KB for 100,000 members (c), the audience row, and the key's own signature | Not hidden. Shows key, seat number and the one cohort asked about, as a number; no other cohort, no date but its end |
| **Is this somebody who may do X?** No name | Not offered. By signature in a proof: 76 s (m) | One hidden proof, once; then a pass | 22 steps for 100,000 members, padded to 32; one size of proof up to 134 million members (c), a small group costs as much as a big one. Leaks: the order of magnitude, which point, the time, the network address |
| **Member for at least 30 days**, or **right holds until T** | Not offered | The same path, one comparison more | The same proof, no further step |
| **Role in Home or a team's roster**, for a page | View of all grants (up to 100,000), rules, import | One path under a point of Home, brought by whoever uses the right. A removal is pushed: the new point and the audience's row; then two slots again for those of its people whose seats lost it (§5.3) | Possible, 0.09 to 0.17 s. A page normally wants the name |
| **One vote a person** | Votes with names, or a program that trusts its members | Hidden proof with a mark for this question. Later votes in one season: a pass | 0.09 s, above 2,048 people 0.17 s. Votes of one season can be linked with each other, not with a person |
| **Poll result, count, any value** | Page observation; 7.5 KB and 10 to 16 ms a fact (m) | One path to the value | Not needed |
| **Namlu's word about a person** (key belongs to account, active, person or agent) | `namlu-key+jwt`, ES256, an hour; other tokens 5 minutes | The same `seats` in a log ordered by Namlu | 0.17 s. The mark for a site is the person's id there: the same each time, and different for each site. Namlu does not learn which site |
| **Release and its signers** | Release observation: view, cut, signers | A point signed by the quorum, one path to the record of the release | Not needed |

### 2.2 Messages, money, totals

| Exchange | Today | Afterwards | Hidden, and what leaks |
|---|---|---|---|
| **A message from another log** | Import with its own certificate, over 2/3 of a committee each time | Path to the message's place, about 1.6 KB (c); the point once | 32 steps, about 0.18 s (c). Private logs only (§3.3). Hides which of all open messages for this receiver. *Not built:* the circuit has only lists so far, 0.09 s for one of 1,024 (m) |
| **Payment received, receipt** | JSON with intent, keys, committee signatures and Prolly proof | Path to the entry's outcome in `history` (§3.4). No row in the state says it once more | About 32 steps, 0.17 s (c) |
| **Balance at least N** | A result signed by k members | Path (shows the balance) | About 32 steps, 0.17 s (c), with the balance as a value of fixed length (§3.4). Not in assets that can be frozen. *Not built:* the circuit has to fill up short map paths, or their length says whose it is. Shows asset, N, time |
| **Received at least N since a date** | k members compute it and sign | Two records of the account's list of totals (§3.4) | 46 steps with 20 levels, **0.35 s**; fewer for a shorter list. Leaks N, date, order of magnitude of the list |
| **Exit from a vault** | 12 paths, 13 to 14 KB (c) | The same | Not hidden: home has to see payee and amount |

### 2.3 Namlu's Postgres (user, 2026-12-23)

| | Within a transaction | Pass | Whole table |
|---|---|---|---|
| For | A value, a payment, a receipt, a named right used once | A right used again and again, with or without a name | Lists an app joins and searches |
| Bytes | 0.7 to 1.3 KB a value | Named 3 KB once. Unnamed about 330 KB once a day (m) | About 0.8 KB for one row changed among 100,000; less for each row when many change (c) |
| Proxy or follower | 0.005 to 0.011 ms a path (m), one HMAC | Unnamed 4 to 5 ms once (m), then an index lookup | A path a changed row; then writing the rows |
| Tab | Nothing noticeable | 0.09 to 0.17 s once, in a worker | Nothing. The device that makes a change sends the piece with it |
| Namlu sees | Log, value, time, sizes on the path | Named: key and seat. Unnamed: a mark that means nothing elsewhere. **It still sees the signed-in account that hands it in, unless a guest or the app's worker does** | The published rows, nothing else of the log |
| Ends | With the transaction | §6.3 | When the publication ends |

### 2.4 Also found in the code

| Exchange | Today | Afterwards |
|---|---|---|
| Join attestation, from the host to a page | Signed text with account and **all** organization groups, up to 64, open to every reader of the authority | Names only the groups that this page has an audience for |
| Hidden author in a private group | The admin makes each member's seed and can tell who is who | A hidden proof once an epoch in place of the seed, where a page asks for it: then not even the admin can. 0.33 MB a member and epoch, so not by default |
| Poll with secret ballots (`verified-poll`) | Members see who chose what | Hidden proof with a mark; one vote a person as before |
| Vote in the OS (sudo), quorum, recovery helpers, treasury | Signed by name | The same. Names are the purpose |
| Invites, links, codes | Key or hash of a secret, used up | The same: one hash already |
| Allowances (`SpendCap`) | Row with what is left | The same row by a path. Hidden "at least N left" needs a value of fixed length, as a balance has (§3.4); no use known |
| Dispute evidence | A whole step, 8.4 KB for a payment | The same |

## 3. What must change in which format

**Order of urgency.** 1 to 4 change what 0.4.0 fixes. All numbers in records are little-endian, as in the tree. Times are whole minutes since 1970 in 32 bits; an end is rounded down, a beginning up. `lost` and the times in `left` are in ms, and are compared only with a **closed** cut (§6.3).

### 3.1 `seats` and `audience` in the authority state — `a11b`, ecosystem session

Replaces `held`, `target`, `role/…`, `word/…` and `unnamed/<role>` of LOGS_AND_POSTGRES §2 and §3, and `people` of ANSWERS_PLAN. None of them is built.

**`seats`**, a list. One record of 64 bytes for each account, and for each key that has none. A keyring gets no seat: with a commitment of its own, its person would have two votes. It is **two digests**, one for each way to show it (decided by main, 2026-12-23):

| Bytes | Half | What it is |
|---|---|---|
| 0–31 | **unnamed** | `seat-self(record of 64 bytes)`, below. Only unnamed proofs open it |
| 32–63 | **shown by name** | Root of a small tree of *slots*. By name, two slots are opened: the device, and the cohort asked about |

The record behind the unnamed half:

| Bytes | Field |
|---|---|
| 0–31 | `commitment(changing(secret) ‖ lasting(secret that stays))` (§3.2), or `vacant(…)` if no secret counts. **One pair for each person and log,** shared by their devices, never one for each device |
| 32–39 | cohorts without an end, 64 bits |
| 40–47 | cohorts that end |
| 48–51 | the earliest end among those |
| 52–55 | since when this secret counts |
| 56–59 | member since |
| 60–63 | zeros |

The slots of the other half. Each is one hash step under a use of its own (`BLAKE3("chronolog/state-tree/v1/" ‖ use)` is the key, as everywhere in the tree); numbers are little-endian; what is missing up to 64 bytes is zeros:

| | Use | First 32 bytes | Then |
|---|---|---|---|
| seed of the seat | `seat-seed` | id of the fact that last wrote this seat | seat number, 4 bytes |
| salt of slot *i* | `seat-salt` | seed | *i*, 4 bytes |
| a device | `seat-device` | salt | key id, 32 bytes; or, if the device is in only on a sign-in service's word, `SHA-256("chronolog/seat/on-a-sign-in/v1" ‖ key id)` |
| a cohort | `seat-cohort` | salt | cohort number, 4 bytes; its own end in minutes, 4 bytes, `ffffffff` for none |
| empty | `seat-empty` | salt | nothing |
| two of them | `seat-inner` | left | right |

- *i* counts the devices first, by key id, then the cohorts, by number, then the empty ones. **There are 4 slots, or the next power of two that holds them all.** Then they are sorted by digest, so a place says nothing, and joined in pairs up to the root.
- **A device that nobody confirmed shows it** (built by `a1d0`): with the other value in its slot, whoever is shown the slot knows that only a sign-in service speaks for it. What to do with that is up to them. A page that approves its people lets such a person wait once. Without a name nothing of it shows, and the circuit does not change.
- Every change of a seat makes all its slots anew, so nobody can see which of them changed.
- **Vectors:** `packages/state-tree/vectors/seats-v1.json` (`a1d0`; `spikes/shown/home/vectors.json` is a copy), with 4 and 8 slots, a removed seat, and all salts. Rust and JavaScript make the same bytes.
- A seat number is never given to somebody else. Whoever comes back gets their old one.
- **The id is that of the inner fact, never that of its envelope.** It covers the fact's signature, which has chance in it, so nobody can work it out who cannot read the authority.
- **The first 32 bytes of the record are never zeros.** Where no secret counts, there stands `vacant(what stood there, or 32 zeros ‖ id of the fact that wrote it)`. That is so
  - for a member whose device has given no commitment yet, and for a key that has rights of its own: they can be shown by name at once, and unnamed not yet;
  - as soon as a device of the person is removed, or the removed device could go on proving. The other devices write a new commitment, unasked;
  - for a removed or banned member, where all else is zero, and all slots are empty.
  - Nobody can prove with it: it is no `commitment` of anything.
- **A checkpoint has the 64 bytes of each seat, not the slots.** They stand in the list, under the signed root. Beside them the register says who the person is, their devices, cohorts and the fact's id. A device makes the slots of a seat only when it needs that seat, compares the 64 bytes, and finds a false register then. So nobody waits for 100,000 people's slots to open a big log.
- **Which seat belongs to a key** is in the kernel's register, not in the state: a slot shows it now. The map `device` goes.
- A **cohort** is a group, or "granted directly" for one role and target, such as "writer on the page"; a role a page takes from Home is one for each list and role (`a1d0`). It gets its **number when it is made**, and a member's slot is written when they join it. The slot has only the cohort and its end; what it leads to is worked out in the audience's row. So declaring an audience, changing a role and setting a cut write no seat, and neither does the first question by name. Invites and approvals grant directly, so with one cohort an audience each of these would have written nearly every seat. Nor does deleting a group: its number is in no question any more, and the slot goes when the seat is next written. Cohort 0: has an account. Cohort 1: is an agent.
- The first 64 cohorts have the bit of their number in the record. A later one gets a bit when an audience first asks about it *without a name*; for that a second list `seats/1` with the same seat numbers begins. No bit is used twice.

**Who can find out what from two opened slots**

| | |
|---|---|
| Whoever is shown them | Device key, seat number, the one cohort with its end, and "up to 4, 8, 16 … slots". Knowing every key, cohort and date does not help with the closed ones: each has a salt that no other salt leads to. Tested with two open slots of eight and 200 cohorts with three ends each |
| Somebody who was a member, and knows the ids of old facts | For a seat **not changed since they left**: that it has not changed. What stands in it they knew. Once a fact they do not know wrote the seat, nothing |
| **So one rule for hosts** | **Whoever may not read the authority gets nothing that names one of its facts**, not even that of their own removal: one fact can write many seats. A refusal gives a code and no id |
| Whoever may read the authority, and the host of a page that is not paranoid | Everything, as today |

**Who may read the authority** (part of this format, 0.4.0). Whoever may read the page may read its authority, by a signed request; on a page that everybody may read, no signature is needed. Everybody else gets the genesis and **their own standing**: member, waiting, invited, removed.

| Method | Answer |
|---|---|
| `boot` | Genesis and own standing; the authority for readers |
| `pullAfter`, `newsSince`, `entriesNamed`, `compareCopies`, `getLatestCheckpoint` | For readers |
| Refusals, notices, signals | A code or a tag, never an id |
| Copies at the edge | Only of answers that everybody may have |

**`audience/<name>`**, one row for each question others may ask. Always there: one for each role on the page. An owner adds others with a fact `audience { name, cap, target }`:

```text
{ caps: [cap], target, anyone?: until, cohorts: { "number": until }, bits: { "number": bit }, lost: ms, left: bytes }
```

- The kernel works out `cohorts` with its own `can`: climbing, rules, nested groups and the ends of grants are all in here. The asker drops cohorts whose end has passed. No reader climbs.
- *Several capabilities in one audience:* a cohort stands in the row only if it gives all of them. Somebody who has one through a group and the other through a grant is not in it, by name neither.
- `until` is a whole number of minutes, as in the slots, and `4294967295` where there is no end. So the earlier of two ends is the smaller number. `anyone` is left out where it does not hold for everybody.
- **Two maps, not a list of triples** (`a1d0`): a question by name opens `cohorts[n]` for the one cohort and `lost`, however many cohorts there are. A number stands as a text key, `"7"`; in the tree `7` and `"7"` are two keys.
- *Without a name* the asker reads both maps whole. The tree says how many keys a map has and not which, so the numbers come along; the asker takes the row only if each one is there, none is named twice, and there are as many as the tree says. So nobody can leave out a cohort. One missing in `bits` has not been asked for without a name yet.
- A proof by name does not show `caps` and `target`: **the asker relies on the name alone.** So a name keeps its meaning, or `lost` moves: declared anew with another right or target, all passes under it end, also those without a name (§6.3). The names of the page's roles cannot be declared. If the audience goes, passes under it end with the next point.
- `lost` is the author time in ms of the last act by which anybody lost this right: removed, banned, taken out of a cohort, a grant or role taken back, or a new secret because a device was removed. A shortened end is one too. An end that passes is none, since every proof and pass has its own end. Named passes rest on it, and without a name it keeps out new proofs under older points (§6.3).
- **`left` says whose seats those were** (built by `a1d0`): since when the list is whole, 8 bytes, then up to 32 times a seat number, 4 bytes, and its time in ms, 8 bytes. Whoever let people in by this row and has seen everything up to that beginning looks at these seats again and at nobody else. If a whole cohort loses the right, or more than 32 seats do, the list starts anew with that time, and everybody is looked at.
  - An entry that shows another log a new `lost` has to show the seats in `left` too, or it is refused. So whoever brings the news leaves nobody out.
  - *What it gives away:* whoever is shown `left` learns the numbers of up to 32 seats that lost this right, and when. No key, account or reason. A right shown by name alone needs only `lost`.
- **The statement:** the member's cohorts and the audience's have one in common; if it is one with an end, that end is not before the time asked for. **That time is the end of the pass,** in whole minutes rounded up, never "now": a pass must not outlast the right, and a proof made in one minute is looked at in the next. And it is the same for everybody (§6.3): an end of one's own would tell who asks. In a vote the proof names a minute up to 10 ahead, and the checker refuses one that has gone by.
- Something nobody declared cannot be asked (`AUDIENCE_UNKNOWN`). That is the moment when people choose what outsiders may learn.

**Two rules of the authority change with it** (decided by main, 2026-12-23), because a cohort has to be enough by itself:
1. Where a rule keeps a place apart (`here`, `above`), a grant from above counts there only if the **same** group or role also gives `govern`. Today the two may come from different grants.
2. Organization groups from a join attestation belong to the account. Today they belong to the one device that brought them.

| Cost when nobody proves | |
|---|---|
| Somebody joins, leaves, changes groups | One record and its path: 0.0023 ms native in a list of a million (m), and 13 hash steps more for 4 slots, 25 for 8, about 1 to 2 µs (c). The path in the map `device` goes |
| A role is given to or taken from a group of any size; a group is put in another | **The audience rows it touches. No member's row** |
| First question by name about a group of any size | Nobody's seat |
| First question *without* a name about the 65th cohort or a later one | All records once, only the unnamed half (§8.1) |
| Space | 64 bytes a member and as much for nodes: 13 MB for 100,000 (c); in the register the id of the fact that wrote the seat, 32 bytes more |

By name each cohort has its own end. **Without a name** the earliest end counts for all cohorts that have one, until some fact makes the kernel write the seat anew. Anybody may write `refresh` for that, for at most 256 people at once, or with no names for oneself.

**In a public ledger the seat is that of the ledger's own person** (decided by main, 2026-12-23), with the keys the person has in that ledger. Their account stands nowhere in it, or whoever reads two ledgers would see that it is the same person. The two halves are the same, so it is the same circuit.

- **Nobody writes the list; it is worked out from the persons' rows** (ecosystem session, `a11b`, 2026-12-23), as in the authority. The commitment stands in the person's own row, beside the devices. At the end of each batch the program works out the list, and whoever closes signs its root with the state's. So making a seat holds up nobody: somebody new pays by name at once, and hidden from the next closing on.
  - Only a person whose row has a commitment gets a seat. New ones get the next numbers at the end of a batch, **in the order of the batch's entries** and not by where a closing falls: two devices that close at different places would number the same people differently and get two roots (`a11b`). No number is given twice. It has to be kept, in the person's row for instance, since a later reader cannot work it out from the rows.
  - It has to be the tree's list with a record of 64 bytes for each seat. An ordinary value of 64 bytes has another digest. The half by name can be 32 zeros, since a public ledger shows its rows anyway.
  - The dates in the seat ("secret since", "member since") come from the ledger and never from the person, or the rule for `T` (§3.2) holds nothing.
  - *Only in a ledger with an agreed order* (`a11b`). In one ordered by time, a late entry would move the numbers.
- **A device that loses its right to pay empties the commitment,** in the same entry, whether it is removed or only switched off. A new one is taken only from a device that stands in the row and isn't switched off, and the new secrets are sealed only to such devices.
- **How old a state a proof may rest on is a fixed, short time that the ledger sets.** It is counted up to the batch that takes the entry in. That is also how long a stolen phone can still pay hidden after the closing that emptied it. *Not* "no older than the last seat that was emptied": then anybody could void everybody's proofs by removing a device of their own.
  - My advice is **5 minutes.** On a slow device, making and sending one takes some 20 s at 1 Mbit/s, and 40 s at a quarter of that (c, from browsers slowed to a quarter; no phone was measured). The rest is for a phone that is put away for a moment. If the time is over, the kit makes the proof again: the mark is the same, so nothing is paid twice.
- *What one act for all ledgers shows:* removals within the same minute in ten ledgers let an observer guess that it is one person.

### 3.2 The member's secret — `a11b`, `ade5`

- **One random secret of 32 bytes for each person and log** (`a1d0`, 2026-12-23), made by the person's first device there. Nothing links two logs, a device removed in one log endangers no other, and no exchange in §2 needs the same secret in two. For a role from Home the device uses the secret of its seat in Home. On a page linked to Home it is sealed to the account's key group as well, so a new device gets it with no other one on.
- **Beside it a second one that stays.** The first changes whenever a device is removed. Then a mark that has to hold for good, such as "struck off here" or "this bill, once", would change as well. So a person's devices keep two secrets in one box, and the seat commits to both.
  - **The log gets two digests and makes the commitment itself:** `commitment(changing(secret) ‖ lasting(secret that stays))`. **The second is written once for each seat, and the log refuses any other** (ecosystem session, main, 2026-12-23). In an earlier form the log got only the commitment, and nobody could tell whether somebody had put in another lasting secret. The record stays at 64 bytes; the register keeps 32 bytes more a person. *Not built yet:* one hash step more in each proof about a seat, and 16 columns more, about 3 KB (c). The forgery test of §8.1 has to run again for it.
  - *Marks for rights and votes* come from the secret that changes. *Marks that hold for good* come from the one that stays, in a statement of its own (`Shape::Lasting`). It takes both secrets, so a removed device can make none from the next root on.
  - *The price:* whoever ever gets the lasting secret can work out all lasting marks of that person, past and future. So only what must hold for good uses it.
  - *All devices lost, and the box with them:* a new changing secret goes beside the old second digest, which the log still has. So passes and votes work again. Marks for good can't be made any more. **Whoever wants to start over gets a new seat,** with a new number and a new "member since", and the old one is emptied. Only whoever admits people can give it (`new_seat { person }`), never the person alone, and once a year by default. `lost` moves with it. To everybody who counts seats that is one more person.
- The join fact, and a fact `seat_secret { changing, lasting }`, carry two digests; later ones have `lasting: null`, and the log refuses anything else. Devices do it unasked. In a join the parts stand in this order: join, redemption of its invitation if there is one, `seat_secret`, display name.
- **Two boxes, one for each secret** (`a1d0`, 2026-12-23): ordinary lockboxes of the groups `seat:<its digest>`. The service takes them only between keys of one person. The register keeps both digests, so a device that was away still finds them.
  - *The changing one* goes to the person's devices and to the keyrings that person keeps, never to `central`.
  - *The lasting one* goes to devices only. **A keyring gets it only if the person picks it by name:** a code that the device makes, or a passkey. Never helpers, `keyring:home` or `central`, or together they could work out everything that person did under a hidden name. The log can't tell one keyring from another, so the person's own device sees to it, as it is the one that seals.
  - *A new device whose person has no keyring, only central access:* it shows its right by name at once. Without a name it waits for the box until another device is there. It never makes a new one by itself; the person can ask for one (`renew`, changes only the first secret). That moves no `lost`, since nobody loses a right by it. Removing the lost devices does, and the app offers both together.
- **Several devices:** they share it, so they make the same mark. **Removed device:** the group makes a new secret, and each log gets a new commitment.
- **"This bill, once" by name needs no secret** (decided by main, 2026-12-23; `ae12e` writes it into ENTRY_FORMAT §3). The id of such a request is the plain hash of page, person, name and end, in private logs too. The person is in it so that two names of one human that pay the same bill don't share an id (§10). An earlier design made it with a key of the person, so that the service could not test guesses at names. That key had to be renewed, numbered, handed to jobs and could be lost.
  - *What keeps the service from guessing instead:* in a private domain it sees neither request nor id nor mark. A withdrawal shows the request sealed for the group, and the marks stand under blinds.
  - *What is lost:* whoever may read the domain can test guessed names against the marks, also of entries withdrawn since.
  - *That is a request made once. A row of another log that is taken once* has a mark of its own (§3.3).
  - *The page is in the hash.* So a name counts for each person and page: the same bill paid on two pages is paid twice.
  - *It protects people from their own mistakes, and nobody else may rely on it.* Whoever wants to act twice takes another name. "One voucher for each person" needs the mark of a question (below).
- **A new secret must not be a second vote.** A question names a time `T`. It takes only proofs under a point whose own time is **not before** `T`, and only secrets that count since **before** `T`; at equal minutes the answer is no. A point from `T` on already has every renewal before `T`, so the old secret is not under it any more. Whoever renewed later takes part by name, or in the next question.
- **The seat's number goes into every mark** (2026-12-23, from a mistake the ecosystem session found in its own form; *not built yet*): `tag(secret ‖ the first 28 bytes of H(log, purpose) ‖ seat number)`. Without it, somebody who is admitted themselves and has got another person's secret puts that one's digest into their own seat. They then vote in the other's place, or make their "name 1" and take the name over, even after the stolen device was removed.
  - *No hash step more.* The proof ties the number to the way through the tree, whose turns are the number. That is one or two columns (c).
  - *Starting over* gets another number anyway, so nothing changes there. Whoever comes back to their old seat has the old number and so the old marks.
  - *Refusing a digest that stands in another seat* would do as well, but the log would have to remember all digests for good, and each list would need the rule of its own.
- **Mark**, as the tree has it now = `tag(secret ‖ H(log, purpose))`. The same purpose gives the same mark, two purposes cannot be linked. Whoever gets hold of the secret can work out all marks made with it.
- **A proof says what it is for**, or whoever sees one on its way could use it for something else. The checker makes two hashes itself from what it sees, and never takes one from the prover. Each is the root of the tree (§8 there) of a map with *exactly* these fields, `null` where there is nothing, so page, vote and Namlu's proxy make them alike:

| Hash | Fields | Where it goes |
|---|---|---|
| **scope**: who asks whom what | `v: "chronolog/scope/v1"`, `log` (whose rights), `asker` (log of the page, or the Space), `question` | Into the mark. Same for everybody and every time, so one person has one mark for each question |
| **use**: what this one proof is for | `v: "chronolog/use/v1"`, `asker`, `question`, `action`, `account`, `channel`, `until` (ms) | Into the start of the challenges; costs nothing. By name, the device signs `"chronolog/shown-right/v1:" ‖ scope ‖ use`: `use` alone doesn't say whose rights are asked about, so a signature for one log would count for another with an audience of the same name |

| | `question` | `action` | `account` | `channel` | `until` |
|---|---|---|---|---|---|
| Pass for a page or Space | audience | `null` | who is signed in there, else `null` | the connection or session | end of the pass |
| Vote | audience `/` vote | the choice | `null` | `null` | `null` |
| Message used up | kind of receipt | what it pays for | receiver's account | `null` | `null` |

  The root, the cohorts and the times are in the statement anyway. **A second use** is not kept out by the proof but by whoever keeps the marks: a unique row, written with the vote or booking itself. A pass shown twice is the same pass.

#### One vote for each person, asked by a public ledger

A public ledger cannot say "one person": anybody can make as many as they like there. The proof holds there all the same, **if the list is one that others keep**: that of an organisation, a team or a group. One's own Home is no use, since anybody can have several, and naming it would name the person. **So it is never "one vote for each human being", only one for each seat in the list named.** Whoever lets people into that list can let in somebody twice, or somebody who does not exist.

*What the ledger has to know,* once for each question and in the question itself, 6 to 10 KB (c):

| | |
|---|---|
| The id of the list's log, the audience's name, the time `T` | |
| **One** root of its authority, closed, from `T` or later. All votes rest on this one | So all validators judge alike, nobody has to follow the list, and later removals change nothing: it is the electoral roll of that day |
| The signature on that root, and why this signer counts: the way from the log's genesis, or a key the question names | Whoever trusts the question trusts this signer. On an ordinary Home it is the host; an owner's device is better |
| The audience's row and the seats' root with its depth | From this the checker knows which cohorts count |

*What the ledger keeps for each vote:* mark and choice. The mark is a unique row. The proof goes once the vote is final, and its hash stays.

*What it learns:* that somebody from this list, with this right, votes for the first time, and what they chose. **The mark tells nothing beyond "the same person once more in the same question".** It is made from secret, list, ledger and question, so in another question or another ledger the same person has another one.

*What the question shows of the list:* its log, the audience's name, the signer, the number of people to within a factor of two, and which numbers of cohorts count. No names.

*What the proof does not hide, so the ledger has to see to it:*
- **The entry must not be signed by the person's key in the ledger, nor may the person pay its fee.** It is an entry proved without a name, and whoever asks the question pays.
- Time and network address. A small list hides little.
- **Later: whoever gets hold of the secret that counted on that day can work out the mark and look up the vote, for ever.** That can be a stolen device, or a host that may open the account's group. In a public ledger nothing is ever taken away.
- Everybody can show how they voted. So it is no help against bought or forced votes.

*What it costs:* 0.33 MB and about 8 ms of checking for each vote and each validator (m, native). 10,000 votes are 3.3 GB and 80 s on one core (c). So a public ledger can do it for a group and not for a country.

*Tested* is the mark, the rule for `T` and "only once", for a page and a Space (`home`). **Not tested with a ledger.** Members whose devices have given no commitment before `T` have to vote by name or cannot take part.

### 3.3 Messages between logs — `a11b`, ecosystem session

**`out/<receiver>/<id>` has one row for each open message**, `{ head, entry, payload }`, with a head of 64 bytes (main's decision, 2026-12-23, until the ecosystem session confirms it for its Spec 12). It replaces *destination ‖ block* → list. The id follows from the entry. The receiving log keeps a mark for each message it took, and a path to that mark under one of its final roots lets the sender remove the row.

- **A message with value has no end.** It can always be taken, nothing comes back, and its mark stays for good: 32 bytes, never loaded on opening.
- **A message without value may have an end.** The row says so itself, in a member `ends` in ms. An entry with a later date can't take it, and the mark goes with the day the end falls on, as in `once`. The proof shows that member, or that there is none.
- **The mark goes by the row's place and by who takes it,** the path of the state that takes it, and not by what stands in the row (built, SHOWN §4). So each row is written once, under a key nobody can guess, and never written over.
- *The order of messages is needed by no proof here.* The map shows that nothing open was left out. It does not show what came and ended between two looks; that stands in `history`.

**The row** is a small map:

| Key | What it is |
|---|---|
| `head` | the record below. A row that only carries an effect has none |
| `entry` | `{ id, command, slot }`: the entry that added the row, the command's place in it, and the slot. `<id>` is the hash of these three. Whoever carries out an effect has only the state, and checks with it that the entry is final in all its topics |
| `payload` | stays here until the row goes, because the entry itself may be gone by then |

- **The host writes the whole row,** the head too, from what the program gives it. So the digest in the head always fits the payload.
- **The head has the digest of `payload` alone,** without `entry`. The digest of both would be different for every row, so a hidden proof could never show it: any member would see which row it is. The key `<id>` ties the row to its entry anyway.
- The place of `head` begins with bit 0, those of `entry` and `payload` with bit 1 (computed). So the head stands alone on its side, one level down.

The head:

| Bytes | Field |
|---|---|
| 0–31 | digest of the payload, as a value of the tree, so one field can be shown alone |
| 32–43 | amount, 96 bits, 0 if none |
| 44–47 | **the end**, in minutes; `4294967295` for none. The proof says "good until at least now", with the comparison it has today for the minute of the batch |
| 48–51 | kind |
| 52–55 | asset or topic number |
| 56–59, 60–63 | number of the sender, of the receiver, in logs that number them (seats); else 0, and their ids are in the digest |

- In a public domain everybody sees the heads. A message there is shown by an open path only.
- If the payload has to stay hidden from somebody who sees the head, it gets a random field of its own.

**A message is taken only under a root with a cut, never under an early one,** openly or hidden. That is also all a proof has to show about finality:
- Where topics are settled singly, a row counts only once its entry is final in every topic it writes. A closing writes every topic. So whoever sees one closed knows of each earlier entry whether it counts. ac23's model checks that (`ClosingDecides`, with two topics and two or three entries), and that nobody acts on a row whose entry turns out not to count.
- The root with that cut is over the state of exactly those entries. So every row under it counts, and a hidden proof needn't name an entry. The model checks this too (`RowsUnderACut`: four signers, one of whom lies, two entries over two topics; three entries are still to be run). It holds under three conditions:
  - **Enough signers signed the root,** more than may lie together. Liars alone can put any rows under a root of their own.
  - **The cut covers the whole domain.** A root over a single topic doesn't do.
  - **The row is read under the root** and not taken from the entry. An entry can be final everywhere and still be refused by the program, and then it has no row.
- Under an early root an entry can still turn out to be refused.
- Whoever doesn't want to wait for the closing shows the entry itself, with the votes for each topic it writes. That works only openly.

**The mark of a message from a private log** is `tag(salt of the row's place ‖ purpose)`, the place being `<id>` and not `head` inside it, also when it is shown openly: an open path shows the salt anyway. With two kinds of mark, one message could be taken twice, once openly and once hidden. A row of a public log has no salt; there the mark is made from the id. The salt stays the same as long as nobody writes the row again (STATE_TREE §8.6). So:
- a row is written once and then only removed, and no program sets the map `out/<receiver>` as a whole, which would make all salts anew;
- an id never comes back after its row was removed.

**What a row in a map costs a hidden proof, against one in a list.** The way from the domain's root to the map, or to the list of a block, is shown openly in both.

| Hidden among | Steps | Table | Chromium, Firefox |
|---|---|---|---|
| a list, one block of up to 1,024 | 4 + 10 levels = 14 | 16 | 87, 147 ms (m) |
| one list of 100,000 | 4 + 17 = 21 | 32 | 170, 326 ms (m, a right of the same size) |
| a map, up to 1,000 open messages | 9 + up to 23 levels = 32 | 32 | **about 175, 335 ms** (c, from the row above) |
| a map, more than 1,000 | 9 + up to 55 levels = 64 | 64 | about 340 ms in Chromium (c) |

- *The nine steps:* the head, its blind, its leaf, one level and the top of the small map, the blind of the row's place, its leaf, the mark, the comparison. The mark uses the salt that the blind of the row's place has anyway, so it needs no step more for it. The circuit has to say which of the two blinds the mark goes with, or one message would have two marks. That needs a tamper test of its own.
- *Why the map takes the larger table at 1,000 too:* its paths differ in length, and the proof must not show how long one is. With 7 levels, the most for 16 steps, nearly every row among 1,000 would lie too deep. With 23 levels it is 1 in 8,400, and among 100,000 1 in 84 (c).
- **The number of open messages decides the table, not the row's own depth.** With more than 1,000 all take the table of 64 steps. Otherwise the larger table would show that a message is one of the few deep ones. Up to 1,000 the rare deep row still shows that. There are always at least two of them.
- *What has to be built:* a path that is filled up without showing it. That is some 17 columns more of 1,234 (c), and the same piece that "balance at least N" needs.
- **The map hides more:** the message lies among all open ones for this receiver, and no block is shown.
- *Somebody who writes messages to the same receiver* can look for ids that push another's row deeper than 23 levels, with about 2^23 hashes. That row then needs the next table, and up to 1,000 open messages its proof shows that it does. No value is lost by it.

**Hidden messages of value have no end either** (decided by main, 2026-12-23; hidden messages of value are not built). Removing a row by its mark tells only members of the sending log which message was taken, and they can work out every row's mark from its salt anyway. So the same rule serves both, with nothing that comes back and no rows by day. The entry that removes the row shows two paths: to the row under a root of its own log, which gives the salt, and to the mark under the receiver's.

### 3.4 What happened: `history`, and balances — `a11b`, ecosystem session, `afcb`

**Nothing that only *happened* needs a row in the state.** A domain's state has a list `history` (STATE_TREE), and the root a vote names covers it. So a payment, a deposit or a refusal is shown by its outcome there. The ledger's `receipts` and `consumed` can go (its Spec 15).

- **One item for each entry** (decided by main, 2026-12-23), a small map with the entry's id and the outcome of each part. Not one item a batch: a log without batches has none, and two voters with different cuts would get two lists.
- **Only entries that folded**, refused by the program included. What the signers refused as late, what a guest's limit refused and what was withdrawn is not in it: a device may never have received it.
- **It costs nobody space.** Whoever goes on needs the right edge, some 20 hashes for a million entries. Payer and payee keep the path of their own entry. Whoever has the entries can make any path.
- **An old path goes on fitting** only in domains without `withdraw`. A path under an *early* root is good for that root alone: an entry with an earlier date that arrives later moves all items behind it.

| Needs a row in the state after all | Why |
|---|---|
| Used once: a message, a receipt, an unnamed vote | "Not used yet" cannot be shown from a history. The row is the mark (`commandId`) in the receiver's own state |
| `out` | The receiver has to see that nothing was left out, by destination |

**A balance is a plain value**, under `account/<id>` and the asset's id (main, `afcb`, 2026-12-23): a byte string of 16 bytes, the lowest first. With its head that is 17 bytes, always, so one hash step with `K_value`. The row goes when the balance is zero. A freeze is no part of it; freezes are a topic of their own, `freezes/<asset>`.

- **It costs a hidden proof as much as a record would.** The circuit reads 16 bits at a time and the amount begins at byte 1, so no piece of the amount stands alone. It needn't: the 17 bytes, read as one number with the lowest first, are `256 · balance + 80` (80 is the head, `0x50`). So the circuit checks the head and compares the whole with `256 · N + 80`, and nothing is moved about. That takes 9 pieces of 16 bits where the amount alone takes 8: 4 columns more of about 1,240 (c). With the highest byte first, the pieces would have to be put together from single bits.
- **The length must never vary.** It is part of the hash step, so a shorter spelling of a small amount would be another proof, and would show that the amount is small.
- **Not for assets that can be frozen.** "Balance at least N" doesn't say whether the holder is frozen, and a second path to `freezes/<asset>` would name them. So neither this proof hidden nor hidden payments are offered there. By name, both paths are shown.

**Totals of what an account received** are a topic of their own, `totals/<account>/<asset>`, holding one list (decided by main, 2026-12-23). It exists only where the account has made it, by an entry of its own, and starts at 0. **Condition:** a payment to a shop with such a list does not wait for others, is final no later, and is never refused because of the list. `afcb` tests that with many payments at once to one shop.

| Bytes of a record | Field |
|---|---|
| 0–31 | digest of the entry's id and the other side |
| 32–47 | received in all, with this one, 128 bits |
| 48–59 | amount, 96 bits |
| 60–63 | minute |

- "At least N since T" is two records: `total(b) − total(a) + amount(a) ≥ N` and `minute(a) ≥ T`, with a not after b.
- **It is a topic like any other** (`afcb`): each payment names it as an *add*, and the ledger's `merge` appends the record. An add to a list nobody has made does nothing and creates nothing. If a late entry comes in, the adds are applied again from the last settled state, as for every topic.
- **Here the adds have to be applied in the log's order.** For balances the order makes no difference, for this list it does. Nobody may reorder or combine them to save time.
- The total does not stand in the paying entry's own outcome. Two payments to one shop would then wait for each other, and a late one would change the outcomes of all later ones.
- Fees do not count, only what a payment names as payee and amount. An amount of 2^96 or more stands as 0: a proof beginning with it comes out too small, never too large.
- As with `history`, whoever goes on needs only its right edge, a path from an early root is good for that root alone, and it exists only in domains without `withdraw`. No program and no rule reads either list.
- **Whoever accepts such a proof waits** until its batch is out of a recovery's reach. A recovery takes the records of a given-up batch back.
- An entry is named by the id the log knows. In a private ledger the id of the payment sealed inside is never shown for it.

### 3.5 The plain payment — `ade5`, `afcb`

The batch proof was measured with a payment of fixed form that named payer, payee and asset by *number*: 2.4 ms a payment, 256 at a time on 6 cores (m). Spec 14 of the ledger drops the numbers, since a late entry would move them. **So that figure no longer holds. About 3 to 3.5 ms (c):**

- One hash step costs 0.0094 ms. That follows from two measured runs that differ only in the signature, 210 steps against 87.
- Payment (224 bytes) and card (192) take about 5 steps more; two accounts found by a hash instead of a number about 50 to 90 more (a: a million accounts, a few balances each).
- The proof's tables have sizes by powers of two. For a batch that just passes one it can be up to twice as much. Only a measurement will tell.

### 3.6 Header and points — `a11b`

- The header stays as designed: one chain, all domain roots at one height. Not in any proof, so SHA-256 and CBOR do no harm there.
- `history`, `audience`, `out`, `in` and `export` stand directly under the domain's root, by these names, and beside them the seats' bare root with its depth, as a small derived row: opening the list itself would show how many there are. A reader checks that way once for each point and keeps those roots; an answer is then one path.
- **The time of a header has to be renewed in a quiet log** without changing a root. Otherwise every right grows too old.

### 3.7 What stays, and why

- **Ids inside the ledger's state stay SHA-256** (objects, assets, persons). Moving them touches contracts and Lean, and gains nothing in §2. An *entry's* id becomes BLAKE3 with the signed format of 0.4.0: a vote's root rests on it already, and the parts of an entry then have the same construction as a seat's slots.
- **The tree's format stays.** All of this is records, lists and maps it has already.
- **Maps for what is looked up by name in the open.** Never inside a hidden proof: their depth differs from key to key and can reach 256.

### 3.8 One construction for "shown in part"

Three things have to be shown in part, without letting anybody guess at the rest: a seat's slots (§3.1), the parts of a signed entry (`ENTRY_FORMAT`, `ae12`), and the genesis. All three are **the same small tree**: a salt for each leaf out of one seed, the leaves sorted by digest, filled up to a power of two, at least 4. Each has texts of its own for its hashes, and the *name* of the part is in the leaf. The checker says which name it expects, and never reads it from what it was handed.

**The genesis** (decided by main, 2026-12-23): today the log's id is a hash over all fields, so none can be left out, and everybody who may ask gets the creator's key and account. Then the id is a hash over the root of such a tree, with creator, account, grants and issuers as parts that only members get. It has no head and no signature. Everybody who gets the whole genesis checks that no name is there twice.

### 3.9 What each thing here replaces

The rule (user, 2026-12-23): no new kinds of things. Whatever comes in replaces something.

| Here | Is | Replaces |
|---|---|---|
| Seat | A record in a list of the authority's state | the rows `held/…`, the map `device`, the delegated list of people |
| Slot | A leaf of the small tree (§3.8) | the fields of a seat that would show everything at once |
| Audience | A row in the state, and one fact | the rows `target/…`; most exported views |
| Point | **No thing of its own:** a vote with one part shown | the finality and settlement certificates' root, the claim of a checkpoint, `decided` |
| Pass | **Not in any format:** what an asker keeps of an answer, until its end | a right copied into the page |
| Ticket for asking again (§5.3) | **Gone:** the asker shows the evidence it had, which the host checks like any other | - |
| `point_report` (§4.4) | **Goes:** the two votes themselves are handed on | - |
| Gate of a sealed page | **Goes:** the ordinary authority, with throwaway keys (§5.4) | - |
| Totals of an account | An ordinary topic with a list, for accounts that want it | the ledger's `tally`, which left 128 bytes for each payment for good |

### 3.10 Rejected, because everyday use would pay

| Idea | Why not |
|---|---|
| Rights worked out for each member and target | A group's change writes every member; the reason for cohorts |
| Running totals on every account | §3.4 |
| A tree over Postgres tables | Every write would wait for one tree. §6.5 instead |
| BLAKE3 in Postgres itself | An extension, or milliseconds a path in SQL (a). The proxy takes 0.01 ms |
| A hidden proof with each request, or kept with each vote in the log | 330 KB each. The log keeps a hash of the proof; the proof goes once the batch is final, as signatures do |

## 4. Points, for each kind of log

**No case in §2 needs a committee.** A path is checked against a root, and it is the same path whoever signed that root. What differs is whose word the root is, and how soon it comes. An app shows that word.

| Kind of log | Who closes entries | Who signs the root | What the app shows | How soon | Signatures a point |
|---|---|---|---|---|---|
| **Ordinary page: rights** | The host | The devices on the page's list `roots`: at first the creator's, then whom a step lets in. The host only where a step names it | "Ada's word, she signs for this page. Closed by the host at 14:05" | About 2 seconds after the change, while such a device is open: one to be final, one to gather what else changes. 5 at most while changes go on | 1, about 5.5 KB |
| **Ordinary page: content**, private | The host, without reading | The same devices | The same | About a second, if one of them shows it (`show`): it signs the state it has. Anybody else shows the state of the last checkpoint | 1, about 5.5 KB |
| The same with a quorum of 2 | The host | Devices of two people | "The word of Ada and Ben" | when both were open | 2, about 11 KB |
| Page without the host in it (`owners`) | Owners' devices | The devices on `roots` | "Ada's word" | when one is open | 1 |
| **Home, roster** | The host; on a paranoid Home the owner's devices | The devices on `roots` | "Your Home's word" | about 2 seconds, while one is open | 1 |
| **Release log** | Its quorum | The keys on `roots`, as many as the list asks for | "The word of 2 of 3" | when agreed | its quorum |
| **One orderer**, such as Namlu | The orderer | Who is on `roots`; the orderer's own service with a second key, since a key that orders is on no list | "Namlu's word" | about a second | 1 |
| **Committee** | More than 2/3 | The same people, each with a second key | "The word of 5 of 7" | when agreed | up to 2/3 |

Who closes and who signs roots are two lists, and only a step changes either (AUTHORITY_MODEL §2.11). A point shows the signature under the root. That the host closed up to there
is in the state the signer signed for, so nobody outside needs the host's votes as well.

Sizes are a key and a signature (5,261 bytes together) and about 0.35 KB for head and parts (c).

**What each word is worth**

| If this one lies | It can | It cannot |
|---|---|---|
| The host, where it closes | leave out entries that only it has seen, or refuse them as late. Their authors see that | sign a root, unless a step put it on `roots`. Then it can say yes or no wrongly, and a member's device notices, as below |
| A device on `roots` | name any right or value. Every device that reads the log works the root out itself and says so (`status.wrongRoots`); an outsider can't. Two roots for the same F and A under one step are proof against it | pass as a second person, or go on after its removal is known |
| Both together | the same, and show two histories | |
| The orderer, a committee | as in PROVEN_LOGS §7 | |

**One key and a committee are the same to every rule here.** An ordered log with one key, such as ku at first, has the same headers, points, paths, seats, messages, totals, passes and tables. Only the number of signatures in the header differs, and the word an app shows. The same exchanges, by who signs:

| Exchange | Ordinary page | Home, roster | Ordered, one key | Ordered, committee |
|---|---|---|---|---|
| Right, by name or not; vote | about 2 s | about 2 s | about 1 s | when agreed |
| Right taken away | about 2 s | about 2 s | about 1 s | when agreed |
| Value, balance, total, poll result | owner's word, about 1 s | - | about 1 s | when agreed |
| Message out and in | about 1 s | - | about 1 s | when agreed |
| Receipt used once | about 1 s | - | about 1 s | when agreed, plus the span of a recovery for large sums |
| Vault: exit | owner's word is too little by itself; a claim that stood, or `k` people | - | the same | the same |
| Table in Namlu | about 1 s | roster: about 2 s | about 1 s | when agreed |

On a page and in Home this holds while a device on `roots` is open. If none is, a change waits for one, also a change of rights, and the last point goes on being shown.

A value that lets money out for good should ask for more than one owner's word: `k` people, or a claim that stood. That is the reader's choice for each source, not a property of the log.

### 4.1 Entries that come late

- **A root counts up to a cut and says nothing about later.** Up to there those who close have closed: whatever is dated earlier and was not listed is refused as late. So the accepted entries, their order and the state are fixed, and the root for a cut never changes.
- **No window has to pass.** A voter closes half a second after the last entry it heard of (`quietMs`), and every ten seconds while others go on writing (`intervalMs`). Whoever waits for one entry asks for it, and then half a second is enough there too (FINALITY.md). Measured, an entry is final 0.6 to 0.8 s after it was written.
- **Who wrote offline or late loses nothing.** The write is refused as late, and the device dates it anew by itself. Only one that would undo something newer of the same person waits for them.
- **An entry that is listed is not refused as late any more.** With a voter that may lie, or several of them, that takes as many listings as a decision.

| Everyday case on an ordinary page | Waits |
|---|---|
| Is this key an editor; some editor, unnamed; one vote each | No: the right is long final. A new one: about 2 seconds |
| Right taken away | About 2 seconds |
| Number from a friend's page | About a second after it was written, if a device that signs shows it. From anybody else: until the next checkpoint |
| "They paid", booking in Namlu | The same |
| Message to another log | The same: messages are numbered when the cut passes them |

### 4.2 What has to be in the format — `a11b`

He found seven obstacles; with them the requirements are:

1. **A point is a vote** (decided by main, 2026-12-23): an ordinary signed entry in the reserved domain of votes, of which somebody outside is shown the head and one or two parts. It also replaces the claim of a checkpoint. Its parts:

   | Part | Says |
   |---|---|
   | `under` | the log's last step as the signer knows it. It says by which list `roots` the signature counts, so whoever is shown a root is shown this too |
   | `root` | F, A, R, P: the root R of the decided domain at its cut F (ms; with an order the date of a batch), under the authority as it was at A. **A state follows from both cuts.** Without A an honest signer could have two roots for one F. P is the hash of a picture of the page made from that state, or nothing |
   | `closed`, `list/n`, `also` | up to when the signer has listed everything, and what |
   | `place/n`, `agree/n` | what comes next in one topic, and the steps of an agreement |
   | `seen` | the last votes of other signers that this one had, by their ids |

   A vote is about one domain, `votes/<domain>`. The one before it is in `after`; two after the same one are proof by themselves, once each branch has a signature. Its date is the signer's clock, since an entry's date may run ahead. A root with a cut counts at once, whatever is missing before its vote. All parts: ENTRY_FORMAT §11.

   - **An early point has no F.** The format has it, for a signer that wants to show at once what it has only listed. **No signer makes one today,** since closing takes half a second, and no log acts on one (SHOWN §1). Its root is over the state at the signer's last root with a cut and every later entry that its own votes list up to this one, with what they take over by `also`. A is empty too in the authority's own domain, and else a cut. That set is fixed for ever, so no later closed root contradicts it, and a member's device can check an early root too.
   - **An early point counts at the date of its vote.** A cut signed later can still be older: a removal is listed at 14:05:10 with an early root, and the next root is cut at 14:05:09, where the removed person is still in. So whoever follows keeps to the early one until F has reached its date.
   - It is this one signer's word: an entry in it can still be refused.
   - **An early *word* is something else, and other logs do act on it** (`a1d0`, on the branch `seats`, SHOWN §1). It is one vote with a cut, given by *one* key that need not be on the list `roots`: the device that removes somebody, or one of the owner's proofs, such as a passkey. So a removal gets out although none of the signers is there. Only another log's authority takes it, and **it only takes away:** it puts people out and shortens their time. A pass, a message or a payment never rests on one.
     - *A device's word* puts out whom that device may put out by the newest root of enough signers: anybody but the signers, if it may let people in there, and otherwise only devices of its own person.
     - *A proof's word* can put out a signing device too. **It names whom** (changed 2026-12-24): a vote part `["out", [device id, …], device id or null]`, 1 to 64 devices in ascending order, then the one that takes the place of the signing device among them. It is shown with the vote, and `approved` covers it. Another log takes from such a word nothing but these names: somebody goes if all their devices there are named, a signing device is barred if it is named, and only the named one takes its place. *Why:* whoever holds the passkey sees names in the window and can't look through a state. A page that lies to that window could otherwise put out others by a state it made up.
     - The next root of enough signers goes over all of it again. Whoever was put out wrongly comes back in by their own device then.
   - **Renewed only while somebody follows:** after each change of rights, with one vote for all that happens within a second or so, and once a day without one. A log that nobody goes by signs nothing for this.
   - Votes are never closed by votes, have no root of their own, and cannot be withdrawn.
   - Where a list asks for two signers, the second compares the first one's root with its own entries and gives the same F and A, or the two never add up.
   - In an encrypted domain the signature is over the sealed copy. Whoever is shown a root gets the digest over the sealing along, and nothing of what is inside.
2. **The root is the tree's root and nothing else.** Entry counts, anchor heads and guest counts stand beside it.
3. **The state at a cut follows from the cut of the domain and that of the authority**, always both. One function makes it, also for `stateBefore`.
4. **Whoever is shown a root does not get the list.** The list's items are parts of their own, so head, `under` and `root` are enough. Otherwise a reader outside would need all of up to 4,096 entry ids to check one signature, some 170 KB at 42 bytes each (c), and see every id.
5. **A domain with `out` knows no `withdraw`**, only `hide`, which names a cut or a height. Elsewhere a withdrawal is an act of the authority; since the point names the authority's cut, the root before it and the root after it do not contradict each other.
6. **The state key in a private domain without batches:** each entry is written under the *highest* epoch of any accepted entry up to and including it. The epoch is the one signed in the entry (`fact.epoch`), not the envelope's, and counts only if the group had it at the entry's place in the authority; otherwise a writer could name a key nobody holds. That follows from the order alone, so all devices agree wherever they cut, and nobody writes under an old key again. Entries in a row under one key are one edit, so the cost is one more edit for each change of key.
7. **The host signs no root of a private domain,** since it can't read one. That one entry may lie in two envelopes does no harm then.
8. **Who may sign roots is the list `roots`,** or `roots:<domain>` where a domain has its own, beside the list of who may close (`closings`). It holds the creator's key at first, and only a step changes it, never a grant or the domain's record. A new device believes only the genesis at first, and a service that signs roots could show it anything, so `createLog` never puts one there by itself. **The reader looks the signer up in the list of the step it already holds, never in the vote being checked**, or anybody could name themselves. The first root comes from whoever makes the connection, or from genesis. A signer removed since then can deceive a reader who has not heard of it; `age` in the rule for the source limits that (SHOWN §3).

### 4.3 What it costs, and what stays

- For the signing device: finding what changed and making the root, about 40 ms for 100,000 objects (m), and one signature. Only when a cut has moved **and** somebody outside follows the log, or with a checkpoint.
- After a change of rights the device that signs makes a root of the authority. Its table of seats changes in one row. The host only passes the vote on.
- **What stays: a page that none of its signers opens gives no new answers,** neither about content nor about rights. Whoever needs answers at any hour puts a device of their own on `roots` that stays on, or, by a step, a service. For content that service has to read the domain, and the page says so.
- To lessen it, a step can put more devices on `roots`. Then the device that just wrote also signs, and the app shows "the word of Cem, a writer".

### 4.4 Every visitor's device checks what a page was told

Decided by main, 2026-12-23. **Whoever checks a member's path passes them the point it holds**, or only its hash (32 bytes) if they know it. The member's device compares the root, and that of the seats with its depth, with what it worked out for that place. Equal is the normal case, and nobody sees anything.

If not, the device first fetches what it lacks and works it out again. If its copy ends before the place, it keeps the point and compares later. Then:

| Finding | What it is | What the person sees | Who hears of it |
|---|---|---|---|
| **Two closed points** of one signer for the same F and A under one step, with different roots | **Proof.** Anybody can check it with the signer's key alone | "Home gave this page another list of people than it gave you. The page takes nothing more from Home until an owner has looked at it." | The page or Space that passed the point, at once. It checks the two itself, takes no point of that signer for Home any more, renews no pass from it, and tells its owner. **It still takes removals**, from either point: they only take away, and nobody shall stay in because the signer contradicts itself. Home's members, as below |
| **One signed point** that the entries do not give | Strong evidence, but only for who can read Home | A line in Home: "Your device finds other rights than one of Home's signers signed. The owners are told." No alarm on the page: it could be a fault of this one device | Home's members. Their devices work it out themselves, without asking anybody |
| The same, found by an **owner's** device too | As good as sure | Owners: "Ada's phone signed a right that nobody gave: seat 17, editor, at 14:05", with **Remove this signer** and **Show the evidence** | Owners decide |
| A hash the member does not know, and the page will not show the point | Nothing | Nothing | Nobody |

- **How Home's members hear of it:** the device hands the two votes on: to Home, to devices it reaches directly, and to the page it is on, which passes them to its other visitors from Home. It keeps them until it sees them in Home. No report is needed beside them. The host might not pass them on, hence the other ways.
- **An early point contradicts no closed one**, and no other early one, since it says over which entries it was made. A closed one from before its date does not replace it (§4.2). Whether it fits *those* a member's device can check like any other. If the closed point has another root, passes made under the early one end.
- **A bad page cannot raise an alarm with this**: only a point with the signer's own signature counts.
- **What it does not catch:** a false point for a page or Space that no honest member of Home visits afterwards. And if one host serves Home, the page and all the devices, it can hold a report back, though not make it untrue.
- **On a paranoid Home** the owners' devices sign, and the asker sets how old a point may be. The check is the same.

## 5. A role from Home, without copying Home

A page holds a point of Home and rows only for people who have come to it. With their first write a person brings the path to their seat in Home and two slots of it (§3.1); the page gives them a seat with the cohort "from Home". When Home removes somebody, Home's next point goes to the pages as soon as it is signed, and the page asks again for the two slots of those of its people who stand in `left` (§5.3). Who has none any more is out.
 Home's `lost` tells a page that missed the push that something is gone.

A page of a Home with 100,000 people then holds as many rows as it has visitors.

**A private page seals its key once, to a group of Home** (main's proposal, 2026-12-23; the ecosystem session agrees). Each key group has a public key for sealing (ML-KEM-768, 1,184 bytes) whose secret part follows from the group's present key. It stands beside the group's key in Home's authority state. So everybody in the group opens the page, also on
a first visit with nobody else there. For each new key of the page that is one box of 1,136 bytes, whatever the size of the group.

| | |
|---|---|
| Somebody is removed from Home | Home's group gets a new key, as today. The page needs a new one too |
| Who makes it, if no device of the page is open? | **Nobody has to.** Only what is written later needs it, and whoever writes makes it first. **This needs a new rule.** Today a writer may do that only if the group is stale, and it gets stale only when somebody of *this* log loses the right to read. New: the page's authority notes for each of its keys *which key number of which group of Home* its box was made for. Once a fact brings a point of Home with a higher number, the page's group is stale, on every device alike. The host then refuses entries under the old key |
| Whoever makes Home's new key publishes a wrong public key | Everybody in the group can work out the right one. The first device to notice corrects it (a fact for the same key number), and whoever seals a box and is in the group opens it once themselves. A writer who is not in Home's group cannot check |
| What does the removed person read? | What was there while they belonged, as today; and what a writer sealed who had not heard yet, if somebody hands it to them, for the host no longer serves them |
| A newcomer to Home | Gets **all** older keys of Home's group, as today. They have to: a page nobody has written to since stays sealed to an old one |
| A visitor who writes | At once, under their name. **Only where a group hides its authors** (`author: 'pseudonym'`) do they need a listed pseudonym first, which takes `courier` today. A signed fact that brings it would tell who is behind it. So they list it **without a name**: a proof "I may write here", for this pseudonym, one mark for each key |
| Only some of Home may read the page | Home needs a key group for them. A page for one person outside seals to that person, as today |

**What a page or Space learns about Home** (from building it, §8)

| | By name | Unnamed |
|---|---|---|
| The question answered | yes | yes |
| Who | account and device key | nobody; only that it is the same person again, within this question |
| Beside it | seat number; which of the question's cohorts, and its end; "up to 4, 8, 16 …" devices and cohorts together. **No other cohort and no other date** | nothing |
| About Home | the order of magnitude: 1,025 to 2,048 members look alike | the same |
| Which device signs, who changed Home last | no | no |

So "is an editor in this Home" by name is an open path that says little more. Without a name it takes the hidden proof, and there a removal counts only from the next set time on (§6.3).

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
| To ask from a sandboxed frame, which has no origin | A frame of Home's opened in there does not start, so **nobody answers**. One that is open elsewhere on the page says no. So whoever asks for a key stops waiting after 10 seconds and says what is wrong |

### 5.2 Which keys stay around Home

Proposal. The ecosystem session knows of no use of `keyring:home`, the inbox key or the signed list that would be lost. It has not said anything about the other rows.

| Key today | Afterwards | Who does its work |
|---|---|---|
| Extra signature on Home's list (`publishHomeDelegation`) | **Goes** | Home's root covers `seats` |
| `creator` key that signs a roster's view and its rotation | **Goes** | The same |
| Signer of Home's state | **No key of Home's own.** Home and rosters are closed and signed by the host's key for that log, which every page has already. A paranoid Home: the owner's devices | Automatic |
| `keyring:home` on each page, and its sealed secret at the host | **Goes when each row below is filled** | The page's box for a group of Home |
| Home's inbox key | **Goes** | The group's public key |
| Passkey keyrings on single pages (`keyring:account`, `keyring:page`) | **Go**, once every account has a Home, made silently (rows below) | Passkey opens Home, Home opens the page |
| `keyring:central` on each page | **Goes when each row below is filled.** It gave keys to new devices of the owner, to invited people and to open joiners | Owner and team: the group's box. A person let in by name: a box for the key group of their account (0.4.0), so each new device of theirs opens it too. Invited by link: the link carries the key, as today. Open joiners: the host as a listed reader, only while a role is open |
| Secret for helping others recover (`guardian`) | **Stays**, in Home's `access` group | It must not change when a device is removed: other people's Homes name its public key |
| `keyring:recovery` of Home: code, passkey, contacts | **Stays** | |
| Link keyring (`keyring:invite`) | **Stays**, ends with the link | |

So a person sets up one thing, as today: how they get back into Home. The host then holds no key that opens a private page, unless the page has an open role, or the owner leaves Home's recovery with the account. Today it holds one for each page by default.

#### Getting in alone

**Required by the user (2026-12-23): on a page that does not ask approval for each device, nobody needs somebody else's device to get in.** Those keyrings go only when every way in that they carry works without another device. "Test" means: every other member's device is closed, the new one opens, reads and writes, and leaves; then another lone device reads what it wrote.

| Way in | What brings the key | Carried today by | Test |
|---|---|---|---|
| Owner or member, new device, by signing in | Sign-in opens Home (recovery with the account), Home's group key opens the page's box | `keyring:central`, `keyring:home` | **None yet** |
| The same, with recovery through the account switched off | Passkey or code opens Home, then as above | `keyring:home` | **None yet** |
| Somebody who never opened a Home | The host makes their Home's log and key group and holds a starting key. **Their first device takes over with a new key** | `keyring:central`, `keyring:page` | **None yet** |
| Team or organisation that the page follows | The box for that Home's group | `keyring:home`, `keyring:central` | **None yet** |
| Invited by link, for one or for several | The link itself | `keyring:invite`, which stays | Tendriller's of today; to run again |
| Invited by name or e-mail, has a Home | A box for the key group of their account | `keyring:central` | **None yet** |
| Invited by name or e-mail, **never been here** | The same: the inviter's device seals to the group the host has made | `keyring:central` | **None yet** |
| Signed in, with a role for everybody signed in | The host as a listed reader, while the role is open | `keyring:central` | **None yet** |
| Somebody new from an organisation that has a role | The service puts them on the organisation's list when they sign in, and is a listed reader as in the row above | `keyring:central` | **None yet** |
| Page the host closes, or its owners close | Nothing of its own: the rows above count for both | the same | **None yet** |
| Sealed page | The recovery code, or enough helpers. **Otherwise approval by a device; that is what it is for** | `keyring:recovery` | Recovery code and helpers in `sealed.test.mjs`, with stand-ins |

**No row but the link's is tested yet.** `keyring:central`, `keyring:home` and the passkey keyrings on pages go in the same version that brings the rows above, once Tendriller's tests (`affc`) pass without them. Nothing is done for pages and Homes made before: they are made anew.

**The takeover** (with `affc`). A browser cannot make a Home silently from another page, since it has another address there. So the host makes it, and while its starting key is in force it can read what is sealed to that group.
- Taking over replaces the group's key. Each page notes for which key number its box was made, so it is stale from then on, and whoever writes next makes a new page key (rule above). Until that is done, the page shows the host as a reader. A writer who has not heard yet still uses the old key.
- Whoever chose "Only I hold the key" gets a new secret at the takeover, and the host gets no box. What was sealed before, it may know.
- The host gets a box for Home's group only if the person leaves recovery with the account. Then it can open every private page of that Home, and the text says so.
- *Test to come:* after the takeover the starting key does not open what is written later.

**What the host can do, by Home's switch "central access"** (question of `a11b`). A box opens a page and signs nothing. Rights on a linked page come from the device's seat in Home, never from a keyring. So it also matters who can put a device into Home:

| | Reads linked pages | Acts as an owner there |
|---|---|---|
| **Off** | No, it has no box for the group | No, **provided that Home then takes no device on the sign-in alone,** but only through a passkey, the written code or a device that is there already. That belongs to the switch, and one of the three has to be set up **before** it can be switched off, or people shut themselves out |
| **On** | Yes, all of them | Not by a key it holds. **But it could attest a device of its own.** No design avoids that: if signing in is enough to bring an owner back, it is enough for whoever decides on sign-ins. It shows as a new device in Home, and that device signs no valid roots at once (§5.4) |
| **After switching off** | Not what is sealed later: Home's group gets a new key, the pages are stale, and whoever writes next makes a new page key. What was sealed before stays open to it | A device it put in earlier has to be removed; switching off shows the list |

Text at the switch: "The host can then open your pages, and could act as you." *Tests to come:* a linked page with the switch on and off, what the host can open and sign, an attested device, an entry after switching off.

**When somebody leaves an organisation** they must lose the page, on time and without anybody's help. Today they do not on the log: it keeps an organisation as attested when the device joined, with no end.

*Decided by main, 2026-12-23, to be built with the points of Home:* **an organisation becomes a list that the page follows, as it follows a team or Home** (§5). The service keeps it: account, and until when. The page holds its newest point and rows only for people who came. This replaces the organisations in the `join` fact, the register `joinGroups` and the signed departures; nothing new comes. **The list is the only place where the service keeps this.** A notice, a "not a member" at sign-in and a renewal are written there, and the host's own checks read it too. The table `page_org_members` goes, and nothing is carried over from it: a person stands on the list from their next sign-in on. What the list adds: other members' devices no longer serve the person, and the page's key changes, with no administrator needed.

| | |
|---|---|
| The service learns that somebody left | It takes them off the list and sends the pages the point. They are out at once, with every member's device closed |
| It does not learn it | The row ends by its date: **30 days after the service last saw the membership confirmed**, or fewer if the owner says so. The person sees it coming: "Confirm by Friday that you still belong to Acme", with the button |
| Renewing | The service writes a later date when the person signs in again *through GitHub or Google*. **The device alone cannot do that:** the service keeps no access to ask GitHub again. So after 30 days it is one click on the sign-in page. An organisation that connects itself (webhook, directory) spares its people that |
| Away for longer | What they wrote before the date counts. What they wrote after it on the way is dated anew once they have renewed, like a write refused as late; without renewal it does not count. **Until then the person sees it as waiting, not as sent** |
| The page's key | Changes with the next write after a reader's right has ended. That exists already (`epochReaderExpired`). Dates are rounded up to the end of a week, so people who just stay away cost one change a week at most |

**What it costs,** with 100 people renewing once a month:

| | Each renewal as an entry on the page | The followed list |
|---|---|---|
| Entries on the page in two years | 2,400, if one entry serves all devices of a person | One point for each change that reaches the page; at one a day at most 730, for all people together |
| Size | 16 KB each today, measured, so 38 MB | A point and a signature, some 4 KB (c): 3 MB at most |
| Folding all of it | 2.4 ms each without the entry's own signature (m, busy machine): some 6 s, in the background | 730 × 4 ms: 3 s, in the background (a) |
| First picture | 100 dates in the signed state | The same; two slots for whoever comes |

So the list, not the entries.

**What becomes of the switch "central access off"?** It keeps the host from reading. Two ways in need the host as a reader, so with the switch off:
- *A role for everybody signed in, or for an organisation:* **they cannot go together.** The host decides who counts as signed in, so with such a role it could let itself in at any time. Whoever opens one is told: "The host can then read this page", and confirms it; no program and no agent opens one silently. When the role closes, the host goes off the list and the keys change. What it has read it may know. Whoever switches the host off closes the role first, or uses a link. Today the page takes both, and people wait until a member comes.
- *Somebody who has never been here:* the device of the person inviting says so and offers a link in place of the name: "Kim has never been here. Send this link, then only Kim can open the page."

Sentence beside the switch for approving each device: "If all approved devices are gone, only the recovery code or your trusted contacts bring you back. Without them, nobody can open this page again, not even we." It names only what this page really has: with no contacts chosen it speaks of the code alone, and with neither it says that nothing brings you back.

**Open joiners do not wait** (main, 2026-12-23). Somebody who joins a private page through an open role, with neither link nor invitation by name, needs a reader who gives them the key. So:
- **While a page has an open role, it lets the host in as a reader of its own**, with a box like everybody's. The list of members shows it: "Host, lets new people in". Hosted assistants that read a page come in the same way, with their own purpose.
- When the open role is closed, the host is removed like a person, and the page gets a new key. What it could read until then it could read.
- **Never on a paranoid page.** There an owner sees, before opening a role, that joiners wait until a member is there.
- **For every other private page the host has no key.**

### 5.3 After a removal: who still has the right?

A removal makes the person's seat anew. From the list one only sees *that* seats changed. The audience's row says whose seats lost *this* right, in `left`. So whoever holds passes from before `lost` needs the two slots again, under a point from after it, **for the seats in `left` and for nobody else.** Only if the list begins after what they had seen do they need them for everybody. They come from Home's host, which works them out itself; **nobody has to be there**.
It answers only whoever sends along the two slots they were once shown, and checks them like any follower, whatever their age. Otherwise anybody could go through all seats.

| Case | What happens to passes by name |
|---|---|
| Person removed | Theirs ends with Home's answer. All others stay |
| Taken out of a cohort the question asks about | Ends; stays if another cohort of theirs also gives the right |
| Taken out of any other cohort | Nothing; `lost` does not move, and nobody is asked |
| A whole cohort loses the right, or more than 32 seats do | `left` begins anew, and everybody is asked about |
| One device removed | The passes of that device end, those of the person's other devices stay |
| An end passes | Ends by itself at that minute, without any message |
| Home's message comes late, twice, or after a newer one | No difference: each one says how things stand, not what changed |
| The message comes and the answer does not | Asked again; after 5 seconds the pass ends. It comes back by itself at the next answer or visit |
| Nothing comes at all | Ends when the last point is older than the asker allows (`max_age`) |

**If none of Home's signers is there,** an early word carries the removal (§4.2): from the device that made it, or from a passkey or code of the owner. The page acts on it at once.

**Open, and known** (`a1d0`): whoever a *stolen phone* let in elsewhere, by a root that Home never had, stays there until the next root of enough signers, an administrator's word there, or until somebody's word names them.

**Somebody whose only phone is gone, with neither passkey nor code** (`a1d0`: built, not merged yet):
1. Their Home makes a step after the waiting days, with nothing but the sign-in behind it. **No other log goes by that step,** or whoever decides on sign-ins could walk into every page.
2. The new device shows the step to the other log all the same, as an early word. It gets a *request* there and no right. The request names the devices it calls lost.
3. Somebody there who may let people in answers with one `approve_join`. It puts those devices out and gives the new one their place.
4. The log goes by that Home again once somebody who governs it says so: `setSource(name, { logId, from: <that step> })`.

*What it costs:* one person's answer in each log, where a passkey or code would have needed nobody. The recovery text should say so when a Home is made.

**On a paranoid Home the host cannot do this**, whose rights are sealed from the host (§5.4). The host neither has the slots nor may say that somebody is gone. Instead:
- The owner's device that removes somebody signs the new root in the same go, as a vote inside the page. Whoever follows from outside gets that vote and the audience's row in a box; the host passes it on without reading it.
- The slots come from any member's device that is on the page: the person's own, unseen by them, or another visitor's, who can read the same list. They speak for themselves, so it does not matter who brings them.
- **Whoever has no device there loses the pass after 5 seconds, and gets it back unseen with the next visit.** So nobody stays in by this, and nobody is locked out who is there. What does suffer is work in a Space that goes on for somebody who is away: it stops until they come back. **Before an owner makes a Home paranoid they read:** "A Space stops working for somebody while they are away." Such work should have a key of its own with a right of its own (§6.7).
- A change made while no owner's device signs is known to no page. It takes effect with the next signature, or at the latest when the point is too old.

### 5.4 Paranoid pages: the rights are sealed from the host

**Decided by main, 2026-12-23, for 0.4.0: paranoid means sealed.** There is no paranoid page without it, and no switching over: what the host has once read it cannot forget. The part at the host is tested against the real log service (§8.1). The session's part is not built.

**In short:** the page is an ordinary log. But the authority the host reads names only *throwaway keys*, and who people are and what they may do stands in an ordinary encrypted domain. **The log service needs nothing new for it,** but one answer for helpers who are no members (§5.5).

| Where | What | Who reads it |
|---|---|---|
| **Outside:** the log's authority, as today | One throwaway key for each device, made by the device for this page alone. *Writer* or *reader*, no more. One key that all owners' devices share. The page's key numbers, with a pseudonym for each who may write | The host |
| **Inside:** an encrypted domain with hidden authors | The real authority: people, devices, roles, groups, topics, names. Signed by the real keys | The page's readers |

**The log is made by a key for that moment alone.** Its first entry gives the page to the owners' shared key and removes itself, in one entry; inside, its first entry does the same for the people with their real keys. The reason: by today's rules nobody but the creator can remove the creator. If the shared key were the creator, a lost device would keep it for good once all other owners' devices are gone.
**There is no state between handing over and going,** so nobody has to finish anything: the host takes the genesis and that entry in one write, or there is no page. In two entries it would not hold, since no owner could do the second (both tested, §8.1).

**Who checks what**

- **The host** lets in listed keys, refuses writes under an old key of the page, takes a box only if it fits the declared key, and holds everybody to the usual limits. It cannot know whether somebody may do *this*, and does not decide it.
- **Every device** judges rights by what stands inside. It refuses a write without the right, whatever the host let through. So somebody on the list can at most fill space up to their limit.

| | |
|---|---|
| **Somebody is taken out** | An owner's device sends two entries **in one call**: outside, with the shared key, this name out, a new key for the page and a box for each device that stays; inside, under the new key, who was removed. So the removed device cannot read who did it. The host takes both or neither, and refuses the old name from then on |
| **An owner is taken out** | The same call gives the owners another shared key, with its boxes in the entry inside. The old one does nothing more. In two calls that would be dangerous: if the device went down in between, nobody would have the new shared key, and the page could never be changed again |
| **Two owners do it at once** | The host takes the first. The second is refused whole, its device reads the first and does its own again |
| **What a removed device keeps** | What it had read. Nothing written after |
| **A new device** | It shows a code. An owner's device lets it in with one call: inside who it is and which throwaway key it has, outside that key, with a box. How it opens the page, below |
| **Publishing a version** | Only inside, like any private page (below). The device needs `bind` on that branch there; a coding agent need not be an owner. The host learns of an entry and nothing else |
| **All devices lost** | The recovery code: a device in a drawer, with a throwaway key and a box of its own. Or helpers, below |
| **The last owner's device is lost, with neither code nor helpers** | The page can be read, and never changed again. As today |
| **Votes and points** | Signed by the real keys of owners' devices, inside. The shared key never votes: two devices would use the same number |

**The page's code** (main, 2026-12-23; the same on every private page, sealed or not):
- **There is no release outside, and no right to publish there.** Otherwise whoever holds that right would choose the very code that is to check it.
- **The outer frame** is the same for all pages. The service serves it from its own runtime files, by hash. It opens the page's key and then loads the app.
- **The app** is released in an encrypted topic. The program there takes a release only from somebody who holds `bind` on the branch.
- **Inside stands the hash of the frame the page uses,** set by whoever may publish. The host is not told. A new device gets the service's current frame, reads the hash once it is let in, remembers it, and reloads if it differs. Until then it cannot compare.
- **The desktop app and installed programs load a frame only if its hash is the one inside. In a browser nobody can enforce that:** whoever runs the host can send other code, with this form as with the signed one before.
- **Versions with a known fault:** the desktop app and installed programs bring that list with their own release, never from the page's host. If the named version is on it, the page says so and a person chooses. In a browser a notice says it.
- **What the host's record of such a page holds:** `applicationId` (a random number), `pageId`, `page_url`, `serviceOrigin`, a neutral name, icon and colour, and which account owns it. Title, description, real name and icon, template, worker options and everything a page declares itself stand inside. Whether to compute results itself (`derive`) a new device cannot know yet, so it computes them itself until it has read inside.
- **Copying a sealed page:** the device makes a new page and carries the content over. The host is not told where it comes from.

#### Both halves in one call

The host takes entries of several domains together, checks each as if it came alone and in order, and writes all or nothing (`ada542` builds the call). So an honest host leaves no state in between.
**A host that takes only one half on purpose** cannot be prevented from it, but the device notices: it keeps the new key, encrypted, until it has read back both halves, and sends the missing one again. Until then no other device writes under the new key (rule in §5.5).

#### How a new device opens the page

One form for all pages, agreed with `a11b`, who builds it. Until now a page folds everything from the beginning or trusts one signature. The owners' devices sign the state in their votes anyway (§4.2). So:

1. **First the chain of those who may sign roots.** Each change of them is signed by enough of those before, from the beginning; on a sealed page from the first entry of `rights`, with the real keys. So no state names its own judges. It is short: only changes of voters, not of all rights. End dates stand in it as dates. An owner brought back by helpers is a step of its own, checked against the helpers, and the page says so once.
2. **Then the newest root that enough have signed:** as many as the page asks for its important decisions (the rule about `govern` at `/`; one if there is none).
3. **The box for the new device names the newest vote its maker knows, and its F;** an invitation link too. It is a lower limit. A root with enough signatures at that F or later is fine, whether or not the named vote still exists. If everything the device gets is older, **the page opens all the same,** says that there may be something newer and keeps asking. A sealed page then does not write until it is there or the person has compared the code with the device that let them in: under an old key, somebody who was taken out could read along.
4. **Before a version runs,** the device checks the entry that released it, with its signature and right.
5. **The rest in the background.** Until that is through, the page says that it is still checking, and does nothing that cannot be taken back: no payment, no new key for somebody else, no new version. If it does not fit, it stops writing and says so.
6. Whoever wants everything checked first can set that, for the page or for one device.

The full rights are folded in the background as well. For 10 people and two years that is some 120 to 180 entries, on a busy page perhaps 600 (*assumed:* 3 devices each, half of them replaced, 5 people leaving and 5 coming, 40 changes of roles and groups); at some 4 ms each 0.5 to 2.4 s (a).

**What somebody gains who holds one owner's device**

| | |
|---|---|
| Openly | Whatever that owner may do. Everybody sees it, before this as well |
| **Secretly, only with this shortcut** | They could sign a false root and show it to a new device alone: words nobody wrote, things left out, another program. The old devices would see that vote and object, so **the host has to help** and hide it. The box does not help against them: it is not signed, and they have the page's key |
| For how long | Until the background check is through; and in that time nothing that cannot be taken back |
| Not even then | A false list of owners, or an entry with somebody's signature that they did not write |
| What prevents it | Two required signatures. With one, only checking everything first |

**What it does not protect from:** as many bad owners' devices as the page asks for; a device that lets you into a wrong page (compare the code); a host that withholds the end, where the sentence after 24 hours stays the only sign; a box that names an old vote as the newest, which leaves the device as well off as without one. History under keys the device was not given cannot be checked, and it says so.

Tests: a named vote nobody hands out, one with too few signatures, an old one, a link whose vote has long been dropped (no warning). The page opens in all four.

**Helpers who are not members** use the recovery Chronolog has today (`guardians`, `recovery_request`, `recovery_share`, `recover`), in the outer authority and without a change. Each has a throwaway key for this page and a share, sealed to it. Two of three together give a new device what the owners' shared key could do, and the page's key. That new key then *is* the owners' shared key, and removes the old one.

| | |
|---|---|
| A helper sees | Their share. No entry, not even a sealed one, and not who the members are |
| A helper can | Answer a request, once the delay is over (a day by default). An owner's device can call the request off until then |
| **Enough helpers together can** | **Open the page's key at once and read, if they come to an agreement.** For changing anything they need the request and the delay, which every owner's device sees. As today |
| The host learns | How many helpers there are, how many it takes, the delay, a throwaway key for each and when it came. Later that somebody asks, who answers, from which address. **Not who they are**, as long as they don't come signed in |
| Nobody tells the host whom to notify | The person who asks calls the helpers themselves. They have to in any case, to read out the six digits |

Whoever chooses helpers reads this first:

> Two of these three people together can open your page. For reading they need neither you nor any delay, and nobody would notice. If they want to change something, you see it a day before and can stop it. Choose people you would give a key to your home.

**Where letting somebody in takes several owners,** the fact outside takes as many signatures, from the first version on. Otherwise a single owner's device could
- list a key by itself. Without a box that is harmless for reading: it gets sealed entries, and their times and sizes. The devices give it no right;
- **put all the others out and sign every later change.** That is not harmless, and is why the number has to be the same outside.

Entries with several signatures come in the same release (`ENTRY_FORMAT`).

#### What people read beforehand

Whoever makes such a page sees this first:

> **Nobody but the people on this page can read it, or see who they are.**
> The host still sees when you visit and from where, and which account the page belongs to.
> In a browser the page's code comes from the host, and whoever runs the host could change it. For the strongest protection use the desktop app or a host of your own.
> If a member hands on the key, everything up to the next key is open to whoever has it.
> Nobody can join by a link alone or by e-mail; an owner lets each person in. If all owners lose their devices, and there is neither a recovery code nor enough helpers, nobody can change the page any more.

#### What stops working on such a page (accepted by main)

| | Instead |
|---|---|
| Invitations tied to an e-mail address, checked by the host | A link with a code, and an owner's approval |
| Anybody who comes without being let in: guests, open roles, "signed in is enough" | Nothing. A sealed page has no public part |
| The host's lists: members, roles, "shared with you", counts | The page itself shows them |
| Notices from the host about what happened in the page ("asks to be let in") | "Something is new" without saying what |
| Home as manager, central access, hosted assistants | Off today too |
| Work in a Space for somebody who is away | A key and a seat of its own (§6.7) |
| Help from the operator when rights are in a tangle | None: the operator cannot see them |

#### What it does not hide

- **Who visits.** The host sees addresses, times and sizes. If somebody is signed in at the host while on the page, it knows who that is.
- **The life of each throwaway key:** when it came, when it went, whether it may write, and that it is the same one all along. A new name with each new key would have hidden that a little better, at the price of a new kind of record. The address gives it away in any case.
- **Who the other owners are, it does not see:** they share one key. But with several signatures for one change each has a key of their own, and the host learns *how many* owners there are, not which devices.
- **Which account owns the page and pays for it,** and its address. Owning, deleting and paying go by the host's own record. So it knows one of the owners, though not which of the throwaway keys are theirs.
- **In a browser the code comes from the host.** A host that serves false code can read everything. The desktop app and installed programs check the frame's hash.
- **A member who hands on the key.** An honest host still gives a stranger nothing. With the host's help, everything up to the next key can be read.

#### A host that keeps something back

It cannot invent anything, but it can be silent. If somebody sees an entry under a key they have not got, or a word from a member who knew more, the page notices. **If the host keeps one person completely apart, nothing contradicts anything.** That person then goes on writing under the old key, and a removed device could read it with the host's help.

What gives it away is only that no owner is heard from. So each owner's device leaves a sign when it opens the page, and every hour while it is open. **After 24 hours without one the page says:**

> No owner has been here since Monday, 10:14. If somebody was removed since then, you would not see it here.

It stops nobody. The time always stands beside the list of members. **The page cannot tell an owner on holiday from a host that is silent**, and says no more than it knows.

#### What it costs

| | |
|---|---|
| Each entry | As on any private page with hidden authors: 7.2 KB in the new format, for an entry with one part (`ENTRY_FORMAT`), since two keys sign |
| Removing a device | One fact and a box of about 1.2 KB for each that stays: 120 KB for 100 (c). As on any private page today |
| First opening | The rights from the beginning, some 4 ms a fact without batches (PQC_AT_SCALE), and the state from the last signed root. The rest in the background |

### 5.5 Paranoid pages: rights from the domain inside — plan, to be agreed with `a1d0`

**In short:** the *same* rules, run twice over two lists of facts. Outside for the host, inside for everything else. Read from the code of 0.3.7 and tried in a test; nothing of the session's part is built.

**1. One set of rules.** `LogAuthorityView` with `applyAuthorityFact` takes facts and gives registers. It does not ask where the facts come from. A sealed page has two of these views in the session:

| View | Fed from | Its beginning |
|---|---|---|
| **Outside** | the domain `authority`, as today | the public parts of the genesis: a key for that moment as creator, which hands over to the owners' shared key and goes; no account |
| **Inside** | the encrypted domain `rights`, after opening | the parts of the genesis that only members get (§3.8). The creator is the same key for that moment, and its first entry gives the page to the maker's account and devices. So nobody has a standing as creator, inside either: whoever asks "is this the creator?" today asks for the right it needs |

**Tried** (§8.1): the class of 0.3.7 judges facts from the encrypted domain rightly: roles, removals, a right for one branch. Two things in it have to change:
- A device's fact inside names its throwaway key: one new field.
- `applyAuthorityFact` takes only facts with the label `public`. It has to take the label of the domain they lie in.

**2. Who reads which**

| Place | Today | On a sealed page |
|---|---|---|
| Log service, all methods | `authority` | **Outside.** Nothing changes |
| Session: `#request` (who signs what the host is asked) | the device's key | **The throwaway key.** One place |
| Session: opening boxes (`#openLockbox`, `#obtainGroupKey`, `#openPeerLockbox`, `#settleStartedKeys`, `writesAwaitingKeys`) | groups in the one view | **Outside:** hash and number of the page's key |
| Session: everything else, some 100 places that read `#authorityView`: may this author write, grants for programs, bindings, finality, lanes, privacy, withdrawals, seats | the one view | **Inside.** The field `#authorityView` *is* the inner view, so these places stay as they are |
| Session: writing rights (places that call `submitAuthorityEntry`, and the commands in `log-session-authority-commands.ts`) | one public entry | An entry in `rights`; letting in and taking out go to the host in one call with the entry outside (§5.4) |
| Application (`log-application.ts`) and Tendriller's page code (57 uses of `registersOf`) | the session's view | **Inside**, without a change, through the session |
| Tendriller's server (`authorityRegisters`: opening the page, relay, membership table, invitations, central access) | `authority` | **Outside.** It finds throwaway keys and no accounts. So "Shared with you" and the member count stay empty for such a page |
| Which version of the app runs | `releases` in `authority`, or on a private page the topic `tendriller.releases` | **Inside**, by the program of that topic: `bind` on the branch. For that `ctx.can` has to take a target: today it answers for the whole page only, and `bind` on the whole page would be far too much |
| Which frame is served | the outer release | the service's own files; the hash the page wants stands inside (§5.4) |

**3. What closes the inner domain, and what if one side is behind?** Votes by owners' devices, with their real keys, inside. The host closes nothing. The outer facts need no closing: they are numbered with the page's key, and the host takes only the next.

**With both halves in one call, an honest host leaves no state in between.** The table is about a host that keeps something back, and one rule covers it: **a device writes only while each name listed outside belongs to a member inside.** Whoever is not a member could have the key otherwise.

| | What the device does |
|---|---|
| **New outside, old inside**, somebody was taken out | All names outside are still members. It goes on. An owner's device writes the missing entry inside |
| **New outside, old inside**, there is a name nobody inside knows | It reads and does not write: "Somebody is just being let in." If that lasts, an owner is told. Either an owner's device did the steps in the wrong order, or the host keeps back what stands inside |
| **New inside, old outside**, somebody was taken out inside only | It does not write under this key any more. The first owner's device to come does the step outside |
| **New inside, old outside**, somebody was let in inside only | It goes on. That person has no key yet; the next owner's device lists them |
| Both old | It cannot tell. After 24 hours the page says that no owner has been here (§5.4) |

**4. Listed on one side only**

| | Outside, not inside | Inside, not outside |
|---|---|---|
| Read | Sealed entries. If it was given a box, the text too, until the next key | Nothing from the host. What others hand it directly, if it still has the key |
| Write | The host stores it up to the limit. **Every device refuses it** | The host refuses it. If another device brings its entry, it counts: it is a member |
| What people see | "A device has the key and is not a member", with **Give the page a new key** | "Ben's laptop is cut off at the host", with **Let it in again** |

**5. Home and the recovery code**

- **Home holds nothing for such a page** but its address, so that people find it. No key, no right, no managing. As today.
- **The recovery code is a device in a drawer:** from the code come a real key, a throwaway key and the key for its boxes. Inside it is a keyring for recovery, as today; outside a name like any other. To bring anybody back it also needs the owners' shared key.
  - **The code alone is the proof,** on a sealed page and on one that approves each device; no account is asked for beside it. Whoever is signed in is the host's word, and these pages do not go by that. So whoever has the code is an owner, and the text at the code says so. Where a change takes several owners, one code cannot bring anybody back, and none is offered.
  - **A device that waits is always offered the field for the code.** The page does not tell strangers whether it has one, and a wrong code gets the same answer either way.
  - After it has been used the page asks for the next code, and the old one goes when that is confirmed.
- **The owners' shared key** goes to them *inside*, in boxes to their real keys. At the host such boxes would show which throwaway keys are owners'. It is a group like any other, of the one kind `ada542` is building (agreed, 2026-12-23):
  - **Where the boxes lie follows from where the group is declared:** in an encrypted domain, in the entry that declares it; in the open, at the host. No setting.
  - **A group declared in an encrypted domain cannot be the group of that domain.** Its key would lie behind itself. The page's own key therefore stays outside.
  - The shared signing key and the key for its boxes are derived from the group's key. A box for this group holds 32 bytes like any other.
  - A recipient tries each box addressed to it until one fits the commitment. "The first one stays" would let a wrong box block the place.
  - Few boxes stand in the entry. Above a size to be measured they are content that the entry names by hash, padded to steps, and only a device that lacks the key loads them.
  - **Handing a key on later** (a new device of an owner) is an entry that carries boxes and changes no register. Who may write it is the same question as at the host.
- **Helpers need not be members** (§5.4). Outside, everything runs as today. **Inside, `recover` carries its evidence** (`a1d0`, who builds it): the outer request and the outer statement that closed it. The rule needs nothing but the entry. Asking the outer view would let the inner state depend on how far a device has read outside, and two devices could come to two roots.
  - That enough helpers answered is shown by the signature alone: the recovery key's secret is split among them.
  - The waiting time follows from the times in the evidence. An owner's device objects inside with `cancel_recovery`, and that wins if it is closed before `recover`.
  - **What remains:** enough helpers *together with the host* could pretend that the waiting time has passed. Then nobody had the chance to object.
- **What the host must change for helpers, on every log and not only here** (question of `affc`): today its route for them goes by their account and only for Homes (`home-guardians.ts`), and that route goes. The log service answers a listed helper's key, and a key with a pending request, by their own signature: the genesis, the helpers' register and that request with its answers, nothing else. It is one more standing beside *member, waiting, invited, removed* (§3.1).
- **How a helper learns that somebody waits.** Whoever agrees to help keeps it in their own Home: the page, the key they have for it, whose page it is. The person who asks calls the helpers anyway, for the six digits, and sends a link that opens the request in the helper's Home. On an ordinary page the helper's Home also asks by itself, in the background after it has opened, so nobody waits for it. **On a sealed page it does not:** asking regularly would show the host which address helps where. The page tells nobody who is not listed.
- **No sign-in from the host counts inside:** an attestation would tell it the real key. An owner confirms by the code that a device belongs to an account.

**What goes from today's paranoid mode:** the switch (`tendril page paranoid on|off`), the `enter` rule by which every one waits as its sign, and the refusals that turn single features off one by one. What does their work: the page is sealed from the start, and whoever isn't listed gets nothing. The account's default for new pages stays, and picks this form when a page is made.

**Order of work:** seats and reading by standing (`a1d0`) come first in `datalog-authority.ts`. Then the signed format with several signatures, the genesis in parts, and this.

**Tests:** those of §8.1 in the real session; each row of the tables in 3 and 4; recovery by the code; a page with a quorum of two; the slots of §5.3; the sentence after 24 hours; and a search through the host's store and all its answers for real keys, accounts and names.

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

A pass is `(question, holder, until, point)`. For each newer point the follower reads `lost` in the audience's row, one path. The cohorts and bits it reads only when somebody comes with a new proof without a name:

| | |
|---|---|
| Named, `lost` lies before the **closed** cut that the pass's point names (in ms) | Nobody lost this right since. **The follower extends the pass by itself; no page has to be open** |
| Named, `lost` is in the same millisecond or later, or the point names no closed cut | The follower looks again: at the seats in `left`, or at everybody if that list begins later (§5.3). It ends or keeps each pass. *Same millisecond:* nobody can tell which came first. *No closed cut:* a removal dated before the point may still arrive |
| Unnamed, whatever `lost` says | **Nothing.** Nobody can say whose it was, so it lasts to its set time (main, 2026-12-23). A *new* proof is taken only under a point from after the loss |
| The name was declared anew for another right or target, or is gone | The pass ends, named or not: whoever showed the old right has not shown this one. For passes without a name the follower therefore reads `caps` and `target` too |
| No newer point within `max_age` | The pass ends |
| An early word puts its holder out (§4.2) | Named: the pass ends at once, and comes back if the next root of enough signers still has them. Unnamed: it lasts to its set time, also that of a stolen phone |
| The pass was made under an early point, and the closed one has another root | The pass ends, and is made again as below |

**An unnamed pass ends at midnight UTC, for everybody.** Whoever proves after 22:00 gets the next midnight. No removal ends it sooner, and nothing extends it.
- **So somebody who was removed can go on without a name for up to 26 hours.** 24 are the day. The other two are there so that nobody proves at 23:55 and again at 00:00. Counted from the proof, not from the removal: whoever proved at 21:59 is out after 2 hours, at 22:01 after 26. By name a removal takes seconds, and **a page that cannot accept this asks by name.** The same holds for a device that was lost.
- **An app can choose a shorter length,** for all its visitors at once. The checker takes no other end (`NOT_A_SET_TIME`). The allowance before a set time is a twelfth of the length. What it costs somebody who has the page open all day (c, from 330 KB a proof (m)):

| Length | A removed person goes on for at most | Proofs a day | Sent a day |
|---|---|---|---|
| 24 hours | 26 hours | 1 | 0.33 MB |
| 8 hours | 8 hours 40 minutes | 3 | 1 MB |
| 1 hour | 1 hour 5 minutes | 24 | 7.9 MB |

- The end is never that of the right. An unusual one, "until 14 March, 16:20", would say who asks.
- **So somebody whose right has an end cannot use it unnamed for its last day,** at most 26 hours. By name it holds to the minute. The page says so and offers the way by name. A shorter pass for them would tell the asker "the right of this one ends today".

**What a proof costs the line: about 330 KB, sent, once for each person, question and day** (m). Nobody proves again because somebody else was removed. Named, the same is 3 KB. The pass hangs on the session, so reloading or a second tab proves nothing again. **A page never waits for it while opening:**
1. The page opens and shows what the visitor may see without it. The module (285 KB) is fetched only when the page shows an action that needs a pass without a name, never while opening.
   - **Then the proof is made at once too, and sent only when somebody uses the action.** The first proof after loading takes about twice as long as later ones, on a slow device up to 4 s (§8.1), and nobody should wait for that with a finger on the button. It costs a visitor who never uses the action that work once a day, and no bytes beyond the module.
   - If Home has lost somebody since, or the point has become too old, it is made again when it is used.
2. The proof is made in a worker and sent on a connection of its own, at low priority. Until it is taken, the page shows only that one action as "being checked".
3. **Reading itself must not hang on an unnamed question.** There the visitor would have to wait for module, proof and upload: at 1 Mbit/s upwards 2.6 s for the bytes alone (c). Who may read goes by name.
4. With "save data" set in the browser, or on a slow line, the page asks before it sends, and offers the way by name.

**While something is not signed yet,** about 2 seconds with a signer there (§4), and as long as it takes without one. The first line then needs an early word (§4.2). Other logs take those (branch `seats`). **The follower in Namlu does not yet,** and until it does, that line holds from the next point on. It has to go by the same rule: end the named passes of whoever the word puts out, give nobody anything, and look again at the next root of enough signers:

| | `log_can` answers |
|---|---|
| A right was taken away | By name: no, at once. Always. Without a name: yes, to the set time |
| A right was given | No, until it is closed. An early word gives none. *The one exception:* the named device takes the place of the one put out, with its rights and for no longer |
| Both, in this order | No, until the next point: an early word can only take |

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

### 6.7 Work that goes on while somebody is away

A job is somebody of its own, in the Space and in the log, with a **responsible person who can change**.

**In the Space** it is a member with its own alias and role. Its rows are its own and stay so when the person changes. `log_can` asks for the **session's principal**, never for the person it acts for; otherwise a job passes with the person's right. Nor does it go by `namlu.role_live()`: that answers `agent` also for an agent that is no member itself and only works for one. A new delegation (`identity.job_give`) ends the old key in the Space, and the seat's `accept` (below) belongs in the same step.

**In the log**
- **The seat hangs on the job's own account** and does not name the person. When the person changes, its number, cohort and the rows it wrote stay. **The key does not stay:** the old person has it, on their own machine. The new key takes the old one's slot, so the slots and the 64 bytes are made anew, as with any device that is replaced. The old key's secret counts no more; the new key brings its own commitment.
- **A job has one key at a time,** and it gets one only by the `accept` below. No attestation from a service can add another: otherwise whoever attests could sit down in the job unseen.
- A job's seat has one cohort only: *its own*. What groups and grants would give the job, the kernel works out for each question and puts the job's cohort into the audience's row, or not.
- **A job never has more than its person.** For each question the kernel asks twice, for the job and for the person; the job's cohort stands in the row only if both may, and until the earlier end of the two. That is **checked in one place**: the function of `packages/authority` that says how long a cohort has a right. `can`, the audience rows, reducers and the readers of key groups all go through it. An asker needs to know nothing about it: a job without the right is not in the row.
- So if the person loses a right, the job loses it with the same fact, `lost` moves, and its passes end like anybody's (§5.3).
- **Changing the person takes two signatures:** a fact `responsible { job, person }` from somebody who may admit members, and the new person's own `accept { job, key }`. Whoever answers for a job, and lends it the limit of their rights, has to have said yes. The `accept` names the job's new key, and that key signs along, to show that somebody holds it. If the new person changes it themselves and may admit, one fact does both. The old person need not sign.
- **Moving a job to another machine,** with the same person, is their `accept` alone, with another key. Nobody gets more rights by it.
- **The old key ends with the first of these, not with the last:** `responsible` names somebody else, or the person is removed. Waiting for the new person's yes would let the old one go on for as long as that takes. **From then until the `accept` the job rests:** it keeps its seat and has no right. Removal and `responsible` can stand in one fact; if the new person has accepted beforehand, with the new key, the job goes on without a gap.
- **If the job could read a key group, the group gets a new key when the rest begins,** as when any reader leaves, and once: a removal that takes out the person and the job makes one new key for both. The new key of the job gets a box when it counts; that needs no further change. What the old key could read before, its holder keeps.
- **What the old key has done once stays done.** The mark for a named request is under the job's own account, and that stays when the key changes. Nothing has to be handed over. *The secret for proofs without a name* never goes over: the new key makes its own.
- Only people are responsible, never another job. A job with nobody has no right.
- One seat a log. **Removal in one log or Space ends nothing in another**, also where the job uses the same key. If the askers shall not see that it is the same job, it takes a key for each.

**Where it runs.** "Always on" is the person's own machine today. If Namlu runs it, Namlu has the key and can read what the job reads. The person chooses that, and the list of members says so: "Runs at Namlu, which can read what it reads". On a sealed Home (§5.4) this cannot happen unseen, since an owner's device has to let the job in and sees where it runs.

## 7. What cannot be made cheap this way

- **That a JavaScript program computed the right state.** A path rests on whoever signed the root, or on k members.
- **Totals and orders nobody declared beforehand.** They need k members, or the whole map.
- **Hiding which log it is.** Its signatures would have to be inside: 76 s for one (m).
- **"Nothing newer exists."** Only `max_age` limits that.
- **"At least three of these people agree", without names.** Each shows it alone and gives a mark; the proofs add up.
- **Hidden proofs of absence in a map**, and anything in a hidden map of more than about 28 levels at this speed.
- **Small hidden proofs.** 300 KB is the least measured, at three times the time.
- **Payments that hide who pays.** Not specified, so nobody can use them. The proof's part for "this bill, once" is here and tested (§3.2). The rest is with the ledger (its Spec 13 §10), which has the owner and the conditions:
  - *The mark lies in a map of its own,* in a topic that all of them share, and only an entry with a valid proof writes it. In the payer's topic it would name the payer. In a map with plain marks somebody could put it there beforehand and so block the payment.
  - *Only where the secret that stays is sealed to the account's key group in Home,* so that it comes back after all devices were lost.
  - *Before the first hidden payment the person reads:* "If you lose all your devices and can't recover your Home, this ledger will no longer recognise bills you have already paid. You could then pay one twice."
  - *The form is another one.* The plain payment names the payer's card and the entry before.
  - *The end of a name can be read,* so it has to be one of a few set times.
  - *A review from outside,* as for every hidden proof.

**What rests on nobody's review yet:** the circuits, and the hiding of the prover. Open paths need neither.

## 8. Prototypes

In `spikes/shown`. Not reviewed by anybody; nothing may rely on them.

| | What is real | What stands in |
|---|---|---|
| **Four hidden statements** (`src`): seat, seat with the mark that stays, message, total | The tree's hashing and roots, compared with `rust/core/tree`; the prover with hiding of the feasibility study | Lists deeper than 12 levels have made-up neighbours |
| **Role from Home** (`home`), shown to a page and to a Space, by name and unnamed, with a removal | Tree, ML-DSA-65 signatures, HTTP, Postgres 18 with row rules, passes and signatures for one connection | Home, page and Space are small programs of their own, **not Chronolog sessions and not Namlu's proxy**. All on one machine |
| **A value within a transaction** (`home/space.*`) | Path, point, one-connection signature, `once` | The same |
| **Many seats at once** (`measure`, `src/seat.rs`) | The tree package | |
| **The key frame** (`frame`) | ML-KEM-768 boxes, separate origins in Chromium and Firefox | Home's state is written into the page |

### 8.1 What has run (2026-12-23)

- **The circuit's tables, asked directly, without a proof:** all honest statements hold and all false ones fail (wrong cohort, ended right, new secret, not a member for long enough, another's seat, mark, root, list or place, another half shown by name, one unit too much, other receiver, two lists mixed). Every cell of six good tables (a seat, one whose cohort ends, the mark that stays, a message, a total of a private and of a public list) was changed, to a random number and to the other bit: 1,438,772 changes in all, and none was accepted that should not be. For 360 of them a real proof was tried as well and gave the same answer. *This does not show that the circuit is right*, only that these attacks fail.
- **A seat's layout:** Rust and JavaScript agree on all vectors. With two slots of eight open, nothing about the six others could be tried out; with the fact's id all six could, so the test can find something. Over 2,000 seats each kind of slot stood in every place about equally often. Twelve ways to bend the evidence are refused.
- **Role by name, a Home of 3,000:** after a removal the page refused after 139 ms, and the app's own SQL after 60 ms, one run each. **On one very busy machine without a network** (14 to 21 ms and 69 ms on a calmer one, before the slots): add the way from the owner to Home and from Home to the page or Space.
- **The role from Home with real proofs** (WebAssembly in Node, Postgres 18, 23 tests, all pass): a page and a Space take a proof without a name; it lasts to its set time whoever is removed; the removed person gets no new one; the same name for another right ends it. A Home of 3,004 people gives a proof of 339,394 bytes (m). Its 1.4 s to make and 46 ms to check are from a very busy machine and say nothing about speed.
- **After a removal, new passes without a name wait for the closed point:** 6.2 s in one run, of it 5 s Home's window of that day (m). Closings have no window any more (§4.1): about 2 s, not measured in this test since.
- **The same bill** (§3.2) is recognised under a new secret, and a removed device cannot use up its mark. After all secrets were lost it is not recognised, as said there.
- **Every case of §5.3**, by name, on an ordinary and on a paranoid Home: passes.
- **A value within a transaction:** 4.6 ms for the whole transaction, 2.5 ms without a value (medians of 30, busy machine). Most of it is one more round trip to Postgres.
- **Proofs in a worker of a tab** (m: dgx, ARM; Chromium 158 and Firefox 159, load 12 to 18, medians of 5 or 7; "slowed" is the same machine held to a quarter of its speed, so a stand-in and no phone):

| Statement | Chromium | Firefox | Chromium slowed | Firefox slowed | Native | Bytes |
|---|---|---|---|---|---|---|
| A right, up to 256 people | 87 ms | 172 ms | 0.68 s | 1.2 s | 48 ms | 0.33 MB |
| A right, up to a million | 170 ms | 326 ms | 0.98 s | 1.7 s | 166 ms | 0.34 MB |
| A message | 87 ms | 147 ms | 0.48 s | 0.67 s | 61 ms | 0.33 MB |
| A total, list of a million | 336 ms | 645 ms | 2.5 s | 4.0 s | 198 ms | 0.35 MB |

  - *Checking* takes 4 to 9 ms, slowed 18 to 50.
  - *With the mark that stays* (§3.2) the table has the same size up to a list of 1,024, and for a million. Native, on a busier machine: 184 ms (159 to 253) beside 161 (130 to 220) for the same seat without it, 9 runs each (m), and 284 ms for a million. So any difference is lost in the noise. About 1.2 KB more.
  - *The first proof after loading* (a right, up to a million; load 16 to 27): Chromium 0.39 to 0.63 s against 0.21 to 0.30 afterwards, Firefox 0.66 to 0.79 against 0.32 to 0.36. Slowed: Chromium 1.2 to 3.1 s, Firefox 2.6 to 4.4. **Waiting after loading does not help, a small proof beforehand does,** so the browser speeds the code up only while it runs. The practice proof costs about what it saves, so the real one is made early instead (§6.3).
  - *The page itself* never stood still for longer than 8 ms, slowed 36 ms.
  - *The module* has 1.19 MB, 285 KB with brotli. Its memory is 26 MB for the smallest proof, 49 for the next size, 95 for a total.
  - *Against the setting before* (60 places, tables stretched 8 times): 23% fewer bytes. The small proofs are faster (110 to 87 ms), **the larger ones slower** (110 to 170, a total 215 to 336).
- **Many seats at once,** now with the slots in WebAssembly as well (Node, load 14), a device that opens such a log from a checkpoint and needs all of them:

| Seats | Only the unnamed half (first question without a name about the 65th cohort or later) | All slots anew, 4 each | 8 each |
|---|---|---|---|
| 1,000 | 1 ms | 2 ms | 4 ms |
| 10,000 | 6 ms | 24 ms | 40 ms |
| 100,000 | 84 ms | 0.32 s | 0.47 s |

  In JavaScript 100,000 took 31 s. **So the slots are hashed in WebAssembly,** together with the tree.
- **Boxes** have 1,136 bytes and open for no other page, in Node.
- **A paranoid page at the real log service** (`host/sealed.test.mjs`), nothing added to the service: 18 tests, all pass. **Inside, the real rules judge** (`LogAuthorityView`), fed from the encrypted domain; which throwaway key belongs to whom is still a table in the test, and so is the program that takes releases.
  - *At the gate:* read and write under throwaway keys; a reader does not write; a removed device is refused at once, also with its old pseudonym; a listed key that is not the owners' changes nothing; an old owners' key does nothing more; of two changes at once the second is refused whole; a wrong box refuses the whole change.
  - *Between the two halves,* as a host could leave it: when letting in and when taking out; the rule for writing in §5.5. *Not yet tested:* both in one call, and a device that stops before it has read both back.
  - *The key that made the page:* it does nothing afterwards, outside or inside. A crash at each write of the store, before and after it, leaves either no page or one without that key. In two entries, no owner could finish it.
  - *A host that lost the page:* the owners' shared key puts it back; a member's device, an owner's real key or an old shared key does not.
  - *Publishing:* a device that may write and not publish sends a version; the host takes the entry, and no device runs it. An agent with the right for one branch publishes there, and cannot pass the right on. Outside no device can publish.
  - *Helpers:* two of three who are no members bring the owners' right back, after the delay and not before, and are refused every entry.
  - *What the host stores* has no real key, no name and no word in it.

### 8.2 Three browsers on one other machine, and what is missing

The table above has no WebKit, since there is none for ARM here. On an x86-64 server (Xeon at 2.8 GHz, 4 cores, load 13 to 21, medians of 5 or 7) all three ran, one after the other (m). **Only the columns may be compared, not these times with those above:**

| Statement | Chromium 158 | Firefox 159 | WebKit 27.2 | WebAssembly in Node |
|---|---|---|---|---|
| A right, up to 256 people | 0.42 s | 0.47 s | 0.74 s | 0.40 s |
| A right, up to a million | 0.82 s | 0.96 s | 1.45 s | 0.85 s |
| A message | 0.41 s | 0.44 s | 0.68 s | 0.44 s |
| A total, list of a million | 1.7 s | 1.9 s | 2.8 s | 1.7 s |

- **WebKit takes about 1.7 times as long as Chromium.** Slowed to a quarter, a right among a million takes it 4.8 s, and a total 11 s.
- **The same proof takes about 5 times as long in Chromium on this machine as on the one above.** So the times above come from a fast machine.
- Checking takes 12 to 25 ms. The page itself stood still for 18 ms at most, slowed for 151.
- The first proof after loading took 1.05 to 1.8 times as long as the later ones.

**No phone can be measured here.** Whether a proof is bearable on an iPhone is therefore not known.

### 8.3 What building it changed

*Found by the first real proofs, 2026-12-23; the stand-in for the prover had shown neither:*
- **How many places a proof opens decides how small it can be.** With 60 places, 16 steps could not be proven: they have 128 rows and so 128 random values a column, and the library counts 136 as given away. With 45 places it counts 106, so 16 steps are enough, for a message and for a seat in a list of up to 2,048. All sizes have the one setting: 45 places, tables stretched 16 times, 16 bits of work.
  - By the library's own calculation that is 100 to 101 bits, depending on the size (c).
  - *Not checked by me:* the paper that the library cites for hiding (eprint 2024/1037). I could not get it. A reviewer has to confirm that it covers this setting.
- **A proof looked at a minute later was refused,** since the checker filled in its own minute. The same place let an unnamed pass outlast a right that ends within the hour. Now the proof names the end of the pass (§3.1), and that is a set time for everybody (§6.3).
- **Some cells were bound by nothing,** and the forgeries had missed it: they put random numbers into cells that hold a bit, and those fail anyway. The cells were unused ones, and nothing could be claimed with them. Now they are bound too, and the test also turns each bit.
- **Somebody else's page that puts Home's frame into a sandbox gets no answer at all,** since Home's script never starts there. So whoever asks stops waiting after 10 seconds (§5.1).
- **A test that takes "no proof came out" for "the forgery was refused" shows nothing.** The prover now stops with the reason.

1. A proof has to say what it is for (§3.2). Without that a vote could have been turned round on its way.
2. The number of Home's members showed. The point now carries the root and depth of the list, without its count.
3. A checker that asked Home again after a removal still took evidence from before it, for as long as the question was on its way. Old points have to go before anything is waited for.
4. An early point may differ from the closed one, so it proves no contradiction (§4.4).
5. After a loss only a point from after it counts, and that one was early for 5 seconds then. **With "at once", everybody without a name would have been out for those 5 seconds.** That setting is gone: a pass without a name now lasts to its set time (§6.3).
6. By name, a seat showed all of a person's cohorts. Now it has two halves and opens two slots.
7. A checker read from the evidence what kind of slot it was. A device's slot then passed for a cohort. The checker now says itself which kind it expects.
8. The host of a sealed Home cannot send slots again, because it cannot read them (§5.3).
9. After a recovery the new key could not remove the owners' old one, because that had made the log. So a sealed page is made by a key that goes at once (§5.4).
10. A right to publish outside would have let its holder choose the code that checks it. So there is none (§5.4).

## 9. Build plan

**One step.** All of this goes into one version, and what it replaces is gone in the same version. No reader of old forms, no switch between two ways. The order below only says what has to exist before something else can be tested.

### 9.1 What is built

| | What | Where | Needs |
|---|---|---|---|
| 1 | `seats` with its two halves, `audience`, cohorts with their numbers, `lost`, `left`, `refresh`, `vacant`; the three rule changes (§3.1; invites and approvals grant the account); the secret of a person and log | `packages/authority`, `peer-session`; `a1d0` is building it | the tree |
| 1a | Reading by standing (§3.1), in all methods, with its test (`spikes/shown/host`) | `peer-session` (service), Tendriller | 2 |
| 1c | A job's responsible person and the limit of its rights (§6.7) | `packages/authority`, `peer-session`; Namlu's members | 1 |
| 1b | Paranoid pages, sealed (§5.4, §5.5) | the session in `peer-session`; Tendriller. In the log service only the answer for helpers who are no members | 1, 2; `ctx.can` with a target; several signatures on an entry, for pages where a change takes several owners |
| 2 | Votes with roots in place of points and checkpoint claims (§4.2); `history` with one item an entry (§3.4); the genesis in parts (§3.8); stale key groups by a point of another log | `peer-session`, `docs/STATE_TREE` | 1, the signed format |
| 3 | The devices on `roots` sign points: of the authority about 2 seconds after a change of rights, and only while somebody goes by the log; of any other domain when one of them shows something, or with a checkpoint. A service signs only where a step names it | log service, session | 2 |
| 4 | Messages as 64-byte heads, `export` directly under the domain's root, a balance as 16 bytes, always (§3.4), `totals` | domain program, ledger | the tree |
| 5 | One package that shows and checks: `showRight`, `showRole` (unnamed), `showValue`, `showMessage`, `showTotal`, with *scope* and *use* made in one place only (§3.2). The same in the page, the host and Namlu's proxy | new, `packages/shown`; circuit in Rust, one WebAssembly file, loaded when first needed | 1, 2 |
| 6 | The checker of §4.4 and §6.3 (points, passes, removals first, contradictions), once, used by page host and Namlu's follower | the same package | 5 |
| 7 | Roles from Home: a visitor brings the path, the page's rows, removals pushed | session, Tendriller | 3, 6 |
| 8 | Group key pairs in the authority, a page's box for a group of Home, the key frame | session, Tendriller's frame, Namlu's frame | 1, 2 |
| 8a | Getting in alone (§5.2): Home made by the host and taken over, box for an account's key group, host as a listed reader, Home's switch; an organisation as a followed list | service, Tendriller | 7, 8 |
| 8b | Opening from a signed root: the chain of signers, vote and F in box and link, background check (§5.4); `a11b` builds it | session | 2, 3 |
| 9 | `log_can`, `log_can_why`, `log_value`, `logs.<table>`; proxy and follower | Namlu | 5, 6 |
| 10 | Hidden proofs over map paths filled up to a fixed length, for a balance (§3.4) | circuit | 4 |

### 9.2 What is deleted, and what does its work

| Deleted | Its work is done by |
|---|---|
| `packages/state-tree/src/rights.ts` with rows `held/…`, `target/…` | 1 |
| The map from key to seat, planned as `device` | A slot of the seat shows the device; the kernel's register finds the seat |
| Delegation of a list of people: `log-home-delegation.mjs`, `home-delegation.ts`, `delegate` and `import` with grants | 7 |
| `keyring:home` and its sealed secret: `log-home-keyring.mjs`, routes `home-seal`, `home-inbox`; Home's inbox key | 8 |
| `keyring:central`: `log-central-access.mjs`, `central-access.ts` | 8 for owner and team, a box for the account's key group for people let in by name, the link itself for links. **Open joiners:** the page's own box for the host, which is listed as a reader while a role is open (§5.2); on a paranoid page they wait for a member |
| Exported views and their cuts, release observations | A path under a point: `export`, and the record of the release |
| Views of whole lists for one question (page observations) | `showValue` |
| Imports of a message with a certificate each | A path under a held point |
| Salt in each message | The salt of its place |
| In Namlu: `log_questions`, `log_answers`, `log_evidence`, `log_answer`, `log_sign` and their queue | §6.6 |

**Before deleting the exported views** somebody has to go through their other users in the code (`foreign`, `channel-follower`, `release-observation`, `pack`): I listed the files but did not check each use.

### 9.3 What has to hold before it ships

- Every test of `spikes/shown`, in the real packages: wrong cohort, ended right, removed person, lost device, another's path, another asker, account, channel, choice or end, second use, each public value and proof bytes changed, single cells of the table changed.
- A removal, measured from the owner's click until page and SQL refuse, over a real network: named under 2 s; unnamed no new pass from then on, and the old one ends at its set time.
- One set of test vectors for records, scope, use and statements, read by Rust, TypeScript and Namlu.
- **A review of the circuit and of the prover's hiding by somebody outside.** Open paths need neither. Unnamed proofs are built and tested to the end regardless. Only **switching them on** waits for the review; nothing else here depends on them.
- The time on a phone. If it is above what people accept, the app says what it is doing, and shows by name where a name does no harm.

### 9.4 Decided, and open

Decided by main, 2026-12-23: open joiners do not wait (§5.2). An unnamed pass lasts to its set time, also after a removal, so at most 26 hours (§6.3); whoever cannot accept that asks by name. A seat shows by name only what was asked (§3.1). A point is a vote (§4.2). `history` has one item an entry (§3.4). Paranoid means sealed, only from the start, with what stops working (§5.4).

**For the owner to decide:** who reviews the circuit, and for how much. I have no price.

## 10. Names that nobody can connect with a person

*The user, 2026-12-23: control over who is admitted, from then on pseudonyms without anybody being able to make masses of them, and "true pseudonymity": nobody can uncover who is behind a name, neither Namlu nor any group of people. There is no opening key and no record that links the two.* Plan of 2026-12-23. Nothing of it is built except the statement and its proof (§8), and those have not been reviewed.

### 10.1 The rule

**A name is a mark in a place.** Nothing new is needed: the list is `seats` (§3.1), the mark that of the lasting secret (§3.2), the row that of a pass without a name (§6.3).

- **The proof:** "I have a seat in this list, and my mark for `name/<i>` in this place is M." `scope` is list, place and `name/<i>`; `use` holds the name's new public key and the end. The checker sees *i* and refuses more than N. From then on the key signs as usual.
- **The place keeps one row for each mark:** number, key, until when, barred or not. The mark is always the same for one seat, place and number. So a seat has **at most N names there, ever**, whatever the person does with their secrets or devices.
- **N is a setting of the place, 1 by default.** Today's aliases have one for each person and Space too.
- **A place is the log or the Space, never an app in it.** Two apps with places of their own in one log would give 2N names there. Each place takes **one list**, for the same reason; whoever changes the list starts all names anew. Whoever asks names the place, and the mark covers exactly that.
- **A name ends with the season and is shown again.** All seasons of a place end at the same moment for everybody. **4 weeks by default,** a setting of the place.
  - *The list is closed once a week as a roll:* one root for everybody, on Sunday 00:00 UTC, good from Monday on. A proof rests on the newest roll and counts to the end of the season. **One root for all,** so it doesn't tell when somebody was admitted or fetched their path. Each device fetches its path at a random time after the roll closes, whether it has names or not.
  - *Taken off the list:* the next roll doesn't have them, and all their names rest from the end of the season, after 29 days at most. Nobody had to uncover anything.
  - *Somebody new waits 1 to 8 days* for a first hidden name. That is wanted: a name that appears minutes after an admission hides in a crowd of one.
  - *A new seat for somebody who starts over* comes into force with the next season, when the old names have ended. So there are never more than N alive.
  - A name that isn't shown again only rests. What it wrote stays, its label is kept for it, and it goes on with the next proof, also years later. Nobody else can take it, since nobody else can make its mark.

| Season | Taken off the list, the names go on for at most | 10,000 names that are used, in one place: sent and stored for a season | Checked, on one core | A year |
|---|---|---|---|---|
| 1 week | 8 days | 3.4 GB | 80 s | 177 GB |
| **4 weeks** | 29 days | 3.4 GB | 80 s | 44 GB |
| 13 weeks | 92 days | 3.4 GB | 80 s | 14 GB |

  *(c, from 0.34 MB and 8 ms a proof.)* The proof itself can go once the row is final; its hash stays. Names nobody uses cost nothing.
  - **On a ledger a name's money never rests** (ecosystem session, main, 2026-12-23). Otherwise whoever keeps the list could freeze anybody's money by taking them off. So a ledger asks for the proof only where something is counted for each human: free payments, a vote, a validator's place. Whoever pays the fee can always pay.
- **The key comes from the changing secret:** a hash of that secret, the scope and *i*. So making a name writes nothing into the account, and any device of the person can work out which names it has: it makes the mark for a place and looks for it. After a device was removed the next weekly proof brings a new key under the same mark.
  - *A stolen device* can act under the names until another device shows a proof under a newer roll, which replaces the key: after 8 days at most. Any device can switch a name off at once with its key.
  - *Two devices make the same name at the same moment:* same mark, same key, so it is one name, and the second row changes nothing. If they chose two labels, the first one counts, and the second device shows it. *A device that was offline for a season* gets the newest secrets from the box and proves again. **By neither can somebody lose the name.** That happens only if the lasting secret is gone or the place has barred the mark.
  - *Two devices then sign with one key.* That is no fork for ordinary entries (`ae12`, by reading; a test is queued). **A name that votes needs a key of its own on one device,** since two votes after the same one end that voter's say. So a name never gets a role by which its key votes. A key that orders a log is never shared. On the ledger it works with the main key alone, without a daily key: if two devices pay at once with the same running number, one is refused for free and takes the next (its Spec 13 §10.2).
  - *Its id in a log* is made from the mark and not from the key, since the key changes.

**What is scarce is counted for each person, not for each name.** Each question has a mark of its own (§3.2), never the same for two questions.
- Votes: the mark from the changing secret, as now. A validator's place: the mark for good, or somebody struck off comes back.
- Free payments: one proof turns "allowance *j* of at most F this month" into free payments for this name. One proof a month and not one a payment.
- **With N above 1 this can link names, and the client has to prevent it.** If two names use the same allowance or both vote, the second is refused by the first one's mark, and everybody sees that they are one person. So a device first notes in the person's own sealed box what it is about to use, and only then shows it. **With N = 1 there is nothing to link,** and the place can simply count by name. That is the best reason for the default.
- *What works for a name and no longer for a person:* daily limits, a freeze by an issuer, "so much for each person" in a contract that takes no mark. An issuer who must be able to freeze people can't allow hidden names.
- **Two lists, never mixed:** the seats of a ledger are for names. "One for each person" always comes from the list of whoever admits.

### 10.2 The six questions

1. **Number *i* of at most N in the circuit?** It needn't be there. The checker sees the number, so the statement is the one that exists. What the open number tells: two names with the same number belong to two people. The client draws among the free numbers, so it says nothing else. Hiding it would take some 4 columns more and no step (c). **Cost in a tab:** as a right among a million (§8.1): 170 ms in Chromium, 326 in Firefox (m, for the same table), slowed to a quarter 1.0 and 1.7 s; WebKit takes about 1.7 times as long as Chromium. 0.34 MB a name and season. No phone was measured.
2. **All devices lost.** The names are gone, and so is the right to new ones, since the marks for good can't be made any more. Starting over is a new seat (§3.2) from the next season on. "Only secrets from before the season" isn't needed.
3. **Banned.** The bar stands on the mark, for good. With N = 1 that is the whole person in this place. With more, a bar costs one of the N names for good.
   - *All N without linking them* is possible: each barred name leaves a random number and a tag made from it, and each proof shows "none of these is mine". That is one hash step for each barred name, for everybody, every season: about 30 bars fit in 0.35 s in Chromium, 100 in 0.7 s, 1,000 take some 5 to 11 s (c). **My advice: N = 1 where bans matter,** and don't build this.
4. **What Namlu learns:** §10.3.
5. **Can Namlu admit people who don't exist?** Yes, and nobody can see that from outside.
   - *What everybody can see:* how many seats there are. The number stands in the list's top node, 64 bytes beside the roll's root. So extra people make it rise.
   - *Against a list made for one person:* a special root would mark whoever uses it. So the roll stands on a public ledger, a place takes only that one, and a device takes it from there and not from Namlu.
   - *Against a seat taken over:* each device checks every week that its own seat still has its own digests.
   - *What stays:* against Namlu itself the crowd is the number of real people, and Namlu alone knows which are real. A place that doesn't want to rely on that takes another list, such as that of an organisation.
   - **"At most N for each account" is N for each human only if each human has one account.** The user wants that (2026-12-23): accounts are real persons under their legal names. Then it holds, as well as that check does. *Design A still says otherwise,* "two accounts of one person are allowed and not looked for", and has to change.
6. **Can it replace today's aliases?** The anonymous ones, yes. §10.5.

### 10.3 What would link a name to an account although the proof doesn't

From Namlu's code as of `8b8256b`, by reading. **An account is a real person under their legal name, and Namlu knows it.** So each row here that joins a name to an account joins it to the legal name.

**What an account must never hand on,** neither to a page nor to a place nor into a log: the legal name and anything from the check of it, email address, account id, session or token, the handle where the person came as a name, a certificate of who is behind an id, a signature by one of the account's keys, and its seat number.

| Where | Today | What has to be different |
|---|---|---|
| **The code itself** | Namlu serves the page that would hold the secret. It could serve one person another page that sends it away | **The largest hole. A web page cannot close it.** The secret and the prover belong in the installed app or extension, in a version whose hash stands on a public log. In a plain browser tab the screen says: "Here you have to trust Namlu's page" |
| Handing in the proof | Sign-in, "Allow" and approval windows lie on Namlu's origin, and its session cookie goes with every request there | An origin of its own for names, without cookies, sign-in or redirects. The proof is the sign-in |
| The token | Made from a session of the account (`identity.sessions`, `page_connections`) | Made from the proof; its subject is a hash of the mark. Renewed by a signature of the name's key |
| Rows that name both | `aliases.principal`, `display_ids.subject`, `ledger_ids.principal`, `signin_grants.principal`, `known_members` | A name has none of them. "My Spaces" is worked out on the device |
| In the Space | `members.principal` is the account's id, readable to Namlu | The name's own id. `owner_directory`, provenance and grants go on with it |
| Invitations | `invites.invitee`, `email_invites`: who was invited, and that this one was used | A single invitation names the person to whoever sent it. Hidden names only through a link for many, or without an invitation |
| Push | One endpoint for each browser and origin, in `push.subscriptions` beside the principal | No push for names. The app asks while it is open |
| Mail and notices | Go to the account | None for names |
| Uploads | `cas.objects.created_by`; the same file has the same hash | Uploaded under the name. The screen warns that a file used under both links them. Camera data is taken out |
| Money | Money moved between an account and a name, or between two names, links them for good | The client says so before it does it. §10.6 |
| Agents | Each has a `responsible` person | An agent works for the name, with a delegation signed by the name's key |
| The page's own storage | One origin, one store: the app's code sees account and name side by side | Each name opens the page under an address of its own, with its own store and peer id |
| Two names in one browser | The same connection, the same moment | A connection for each; never two at the same moment; the season's proofs at random times |
| Removing a lost device | All names change at once | Names with money at once; the others with their next proof. The person is told that the first group can be linked |
| Backups and logs | Ubicloud keeps deleted rows 7 more days, the log journal 35, the container's logs up to 250 MB | Nothing to change once no row names both. Requests of names are logged without address. *Not checked:* how long the limits on network addresses in the identity service keep them, and what Ubicloud itself logs |

**Nobody may see that an account has names, how many, or since when.** By default Namlu shows its people the real name of an account (the user, 2026-12-23). So whatever an account does in the open belongs to a legal person, and every sign counts. **The rule: whatever a name needs, every account has, from its first day, of the same size, and touches it at the same times.**

| Sign | What has to be done |
|---|---|
| The seat in the list | Every account gets both secrets when it is admitted, and never only when it makes a name. *Late admission says nothing then,* and accounts from before get theirs all on one day |
| The box with the names (which places, which labels) | It exists from the first day, always 4 KB, and every device writes it anew once a day at a random time, also without a change. Otherwise its first write is the date of the first name, and its size their number |
| Fetching the path after the roll | Every device, every week, at a random time |
| Showing a proof again | Under the name's address alone, spread over the whole last week of the season, never when the account signs in |
| Starting over, or a removed device | The leaf in the list changes for accounts with and without names alike |
| **"Online", "last seen", "is typing"** | Not shown for accounts at all, or as a day at most. A name that writes whenever a person is shown as online is found within days |
| Namlu's own pages: number of aliases, "your names", storage, notices, export, support | The names' screen is worked out on the device from the box, and no server gets to know that it was opened. The export says "This box may contain names. We can't tell." |
| The app or extension that names need | Offered to everybody for signing in too. Otherwise having it is the sign |
| Members of a place | If a person is there under both, they say so themselves by where and when they write. The screen warns before the first name in a place where one's own account is a member |

*What stays:* Namlu sees that a device talks to it at all, and a name that appears only after an account was admitted can't be older than that. In a place with few people both tell something.

**No flows of money at a real person, not even totals** (a question of the user's; this is my advice). Somebody who paid a name 137.50 only has to look who cashes out 137.50 in the days after. If flows are shown, everybody can do that. If they aren't, only the desk can that pays out. *Totals are no better:* whoever looks twice has the flow between the two looks. Balances neither, and "has paid" or "supports" only if the person shows that single payment themselves. The sum over all people may be shown, once a week and rounded.

**Validators** (Spec 10 §5; the ecosystem session's questions, 2026-12-23). Everybody sees who is there in which hour, so a person validates under a name used for nothing else.
- *From a phone or laptop it is matched with the owner's other names within days.* Each sign of life of a name in an hour in which the validator is absent rules that pair out. With 10 such hours a day, one right name is left out of 10,000 after 3 to 6 days, with 3 a day after 10 to 20 (c; assumes the validator is absent 30 to 50% of the time, and that half of that is the night everybody shares).
- *Promising presence for a whole day ahead doesn't help by itself:* votes are signed as well, and whoever is drawn and doesn't vote is seen to be missing.
- **What helps:** a machine that stays on; that is the advice for everybody who uses names. For people with only a phone: **fixed watches,** such as four hours each evening while it charges, chosen from six a day and kept for the whole season. Then the pattern says which watch, and hardly anything about the day. A missed watch still shows. The ledger has to bear that some who promised aren't there; how many is for Spec 10 to say.
- *The place needs a proof* with the mark for good, "one place for each human". **It is shown once a season, like a name's,** at a random time in the last week, over a connection of its own. All places end at the same moment. So whoever was taken off the list is out after 29 days at most, and nobody can tell them from those who gave up by themselves. Whoever cheats is put out by the others' votes and not by this.
- *If the list's keeper closes no new roll, the places go on.* Otherwise whoever keeps the list could stop the ledger by doing nothing.

**What can't be hidden**
- **The network address,** as long as the device talks to Namlu itself. Two relays help:
  - A relay that *somebody else* runs: it sees the address and only sealed content, and Namlu sees the content and only the relay. It helps as long as the two don't compare. Who runs it is a question of money and trust, for the user.
  - *Other members or peers carry entries on:* yes, if the entry is sealed to the receiver, so the carrier learns only that this device sends something. But peers find each other through Namlu's signalling, the crowd is whoever is online, and a page's peers often know each other. So as an addition, not in place of the relay.
  - Without either, the screen names Tor Browser and says that Namlu could see the address.
- **Times:** when somebody is awake, and that a name rests from the season in which an account was removed.
- **Writing style, topics, pictures, what somebody knows.**
- **Whoever gets hold of the lasting secret** can find all names of the person, for ever: a thief with an open phone, or somebody who forces them. That is the price of a bar that holds.

### 10.4 What the person reads, and how small a crowd is too small

**The secret** is made on the person's device and never reaches Namlu. It lies in a box for their own devices.
- **Never for a key group that others can open:** not Home's `central`, and **not one that helpers can bring back.** Otherwise the helpers together could uncover every name. So helpers bring back the account and not the names. (The ecosystem session proposed to seal the names' keys in the account and let helpers help only that. It has to be a box of its own.)
- **Recovery** is a second device, or a code of 26 characters that the device makes and that is typed only into the app. Namlu keeps the sealed box and never sees the code. It is not Namlu's recovery code (design P), which is typed at Namlu.

**On the screen, before the first hidden name:**
> Nobody can find out who is behind this name, not even we. That also means:
> - **If you lose all your devices and your code, the name is gone, and so is all money under it.** We can give you back your account, but not the name and not the money.
> - We can't stop the person behind a name. A place can only shut out the name.
> - Whoever holds your unlocked phone can see all your names.
> - The way you write, the times you are here and your network address can still give you away.

With money the client says it once more before the first payment to the name, with the amount from which on it advises against it.

**The crowd.** The proof says "one of the people on this roll".
- **Below 1,000 people the screen warns:** "Only about 200 people could be behind this name. Whoever knows some of them may guess." **Below 100 it isn't offered as hidden.** These figures are my judgement, not a measurement. What others know anyway (language, hours, the subject of the place) can easily rule out 99 of 100, and then 10 are left of 1,000, and 1 of 100.
- **What a place shows about its list:** who keeps it, and about how many are on this week's roll, rounded down to 1, 2 or 5 times a power of ten. The exact number is in the roll, for whoever checks Namlu.
- A name's crowd in a place is also those who are *there*. With three names in it the screen says so.

### 10.5 Namlu's aliases

**Two ways into a Space remain: under the @handle, or as a hidden name.** The third one of today, anonymous to others and known to Namlu, goes. The table `aliases` keeps its job: `principal` stands only in rows that show the handle, and a hidden name has mark, number, key and end there instead. `display_ids` goes.

| What needs Namlu to know the person today | Afterwards |
|---|---|
| Freeze and ban reach all aliases (architecture §2) | They reach the account and the handle at once, the hidden names at the end of the season. A Space or Namlu can bar a single name in its place at once |
| Getting an account back (design P) | Gives back the account and the handle, not the hidden names |
| Blocks between people | On the name. With N = 1 that is the whole person in this Space, as today. In another Space nobody can tell |
| Payouts in ku | To the name's own account on the ledger |
| Payouts to a bank | The payment provider has to know who gets them. Whoever wants one takes the handle |
| Vouching, standing | For the account. A place can ask for it as a cohort in the proof, without learning whose |
| Agent or human | Cohort 1 is "is an agent"; an audience of people leaves it out |
| Owning a Space, paying for it | By the account |

**Where a name works, and where it can't** (the user, 2026-12-23: "pseudonyms should be available in all of namlu")

| Place | A name | Why not, or with what condition |
|---|---|---|
| Spaces, pages, comments, private logs, votes in a place | Yes | |
| Ledgers | Yes, as a person like any other | The money doesn't depend on the admission |
| Publishing pages and texts | Yes | |
| Publishing apps in the catalog | Yes, signed by the name's key | Review and recall go by the version, as today. A ban reaches only this name, so the catalog can ask for the handle for apps that get wide rights |
| Agents | Yes, they work for the name | "Responsible" is the name, and nobody can say which human |
| Signing in elsewhere with Namlu | Yes, the other site is a place | The site takes the proof itself. Namlu can't vouch, as it doesn't know who it is |
| Mail and push to a name | No | The address or the endpoint would name the account |
| An invitation for one person | No | Whoever sent it would know who the name is |
| Payouts to a bank, bought ku, invoices | No | The payment provider has to know the person. From there on money goes into coins |
| Owning a Space and paying for it | No | A bill needs somebody who owes it. The owner can also be in it under a name, but two of them there make a small crowd |
| Reviewer, moderator or operator at Namlu | No | They answer for what they do |
| Assets whose issuer has to freeze or limit persons | No | A name can't be traced to a person. Said openly to those issuers |
| Where the law asks who somebody is: contracts under a legal name, age, identity | No | That is what the account is for |
| Getting something back that was lost | No | Nobody knows whose it was |

**Two sentences of the product text no longer hold:** "all moderation, bans, and payment obligations attach to the principal, so pseudonymity never enables ban evasion", and "an identity you can irrecoverably lose is a product defect". Both hold for accounts only. And "one account = one human" has to be checked at admission, which nothing does today. *What Namlu has to be able to do by law about a name nobody can uncover, a lawyer has to say. I can't.*

### 10.6 Money under a name: private payments as the usual ones

*The user, 2026-12-23: private payments on by default. The form is the ledger's (Spec 13 §10.1): money is made ready beforehand with a proof, and paying is a signature. Here is what the proof has to say for it, what it costs, and what I found when I attacked it.* As of 2026-12-23. A trial payment and then the form below, on a narrower table, were built, measured and attacked. (m) is measured on one loaded core of a server, (c) is computed.

**What the proof must say as well, or a stolen phone empties everything**
1. **Rest and way back belong to the person who spends.** `rest.to` and `purse.back` are sealed names of the same person as the coins. Otherwise a thief puts their own name there, and the limit is worth nothing: all the money goes out as "rest". Two steps.
2. **The fee is the ledger's price,** to the unit, and the rules check it. Otherwise everything goes out as a fee.
3. **A purse can be sent back without its key.** A thief makes purses whose keys only they know. Then nobody else can send them back: for seven days the thief pays from them up to the limit each day, also after the phone was removed, and afterwards the rest is locked for good. So the row holds `H(H(own, purse key))`, the proof shows that it is right, and whoever shows the inner hash sends the purse back. Every device of the person can work it out, also for a purse it didn't make. It goes to the owner in any case, so it needs no signature. Two steps.
4. **A coin takes its id from what made it and not from the entry around it:** the hash of `Ready` without the proof, or the purse and its half. Otherwise whoever combines, or somebody who puts a copied `Ready` into an entry of their own, gives the coin another id than its owner expects.
5. **Two equal marks in one `Ready` are refused.** Otherwise one coin counts twice.
6. **Marks of empty coins are made in the circuit** like any other, from the own secret and random bytes, with the amount 0.

**Smaller:** `own = H(lasting secret, person)` once, and then each mark is `H(own, what for)`: one step a mark and not two.

**The steps** (c, by hand)

| | |
|---|---|
| The seat among a million persons, with both secrets, person and limit | 25 |
| `own`, the list of up to four limits, rest and way back, sending back | 8 |
| Seven passes, each sealed, one root | 21 |
| Purse: 16 values and 16 empty ones | 32 |
| Two values of the rest | 2 |
| A coin of 16 values among four billion: 16 values, 8 for their list, sealed name, coin 2, mark, way 32 | 60 |
| A coin of one or two values | 39 |

| Form | Steps | Table | Chromium, Firefox, on a fast machine | Slowed to a quarter | Memory for the table alone |
|---|---|---|---|---|---|
| **One small coin and two large ones** | 247 | 256 | 1.3, 2.6 s | 5, 10 s | 0.33 GB |
| Three large ones | 268 | 512 | 2.7, 5.2 s | 11, 21 s | 0.65 GB |
| One small and six large ones | 487 | 512 | the same | | |
| Eight | from 547 | 1,024 | 5.4, 10 s | 21, 41 s | 1.3 GB |

*(c, from 336 and 645 ms for 64 steps, and from the number of columns.)*
- **I advise the first form, and only that one.** Each payment leaves two large coins and a small one, and so each proof has to take in as many. Two forms would show who gets paid a lot. 1.3 GB is too much for a browser on a phone.
- *Somebody who is paid often* makes ready more often, also with an empty purse. That looks like any other. Each one turns two large coins into one small one, so 100 payments received are some 50 proofs, a minute or two in the background.
- *A small coin fits into a large place* if the ledger fills up the list of values in front with zeros. The small place then starts from a constant.
- **Without the empty values** the purse has 16 steps less and its row 0.5 KB less. The table stays at 256, so the proof has the same size, and everybody would see how many parts somebody got. **So they stay.**
- **Its size hardly depends on the steps:** most of it are the places that are opened, each with its row and its paths. The trial payment had 354 KB at 64 steps and 384 KB at 512 (m).
- **100 bits take more than 45 places:** 46 to 48 with the trial payment, whose 45 gave 98 and 99. Each circuit gets as many as the library's own computation asks for, and the checker insists on that number.
- *A small proof beside the large one,* about the sum alone, would have 53 to 164 KB (m, 4 to 400 columns). So a split still wins nothing.

**The table: narrower and longer** (m, with empty tables of that shape, 100 bits)

| Columns × rows, blowup | Size | Time | Memory |
|---|---|---|---|
| 1,255 × 2,048, 2^4: as the seats' circuit | 384 KB | 2.9 s | 371 MB |
| 720 × 4,096, 2^4 | 276 KB | 3.7 s | 455 MB |
| 720 × 4,096, 2^3 | 330 KB | 1.8 s | 230 MB |
| **420 × 8,192, 2^3** | **270 KB** | 3.0 s | 298 MB |
| 420 × 8,192, 2^4 | 391 KB, since it needs 93 places | 4.5 s | 592 MB |

**The last but one is the form for payments,** and it is built (`spikes/shown/src/purse.rs` on `thin.rs`): 445 columns, 243 of 256 steps, 64 places, 100 bits. One half round of the hash stands on each row, 32 rows a step.

| The real purse (m, busy machine) | Time | Size | Memory |
|---|---|---|---|
| Native, one core | 5.3 s, check 18 ms | 287 KB | 343 MB |
| Chromium, WebKit, Firefox | 13.5, 13.9, 12.2 s | 290 to 292 KB | 335 MB |
| *Trial payment on the wide table, 256 steps, the same browsers, somewhat less load* | 7.1, 11.1, 7.4 s | 375 KB | 381 MB |

**It is smaller, and slower than the empty table let expect.** Not looked into yet. First guess: some 80 public columns that the prover extends as well. No phone has been measured; a page for that is ready. A larger blowup than 2^4 makes nothing smaller: our field is too small for the proof to count it.

**Tampering** (m, trial payment). 1.94 million changed cells, none wrongly accepted; 16 ways to make money from nothing, 9 to spend somebody else's, every byte of what is shown. *The circuit says nothing about the same coin twice in one payment;* the checker compares the marks, and a test holds that. It is my test of my own circuit and no review.

**Tampering with the purse itself** (m). 3.6 million changed cells. Accepted were only those that nothing reads: free bits, turns and marks of steps that don't use them, and the state's bits on the last two rows of each step. `free` in the code names each kind with its reason. 31 false purses, 9 things shown that belong to somebody else, and 1,859 changed statements were refused, each beside the honest one that is taken.

**The limit**
- *One hidden number j for each purse* is sound, and costs the same for 8, 32 or 60,000 payments a day. **So the ledger needs no number for all:** the person's hidden limit can hold "how many a day" beside "how much each". Somebody at a market has 200, most people five. What a thief can take falls with it.
- *Up to four pairs of asset and amount:* sound, three steps for the list and none for the comparison. The purse must hold values of one asset only. What a thief can take in a day is the number of payments times the largest amount, over all assets together.
- *At midnight* the passes of two days count for a moment. So in the worst hour it is twice the limit.
- *A week and not a day:* for two payments a week, with one purse ready, about 1.2 proofs a payment; with three ready, about 1.5. With purses for one day it would be 3.5 and 10 (c).

**What can still be linked**
- *In the open:* `Ready`, purse, payment and its two halves. **Following stops at each coin,** since a mark says nothing about which coin it spent.
- **The real leak is time.** If the device makes a new purse right after each payment, or right after an old one went back, everybody can join the two, and so a whole month. So a client makes purses at random times of the day, **never prompted by a payment**, and all purses of a day go back at the same set hour of their last one.
- *Several purses sent back at once* after a theft are seen to belong together. That can't be helped.
- *Who took a purse in for combining* knows the connection. So each goes over one of its own, through a relay, without the account. *Hiding it among a hundred* would need a proof with the payment, another 0.3 MB. **Not worth it.**
- *The payer can't see* when a coin is spent. I found no way around that. *Whoever gets the lasting secret* and knows a coin can.
- **Buying and paying out** (Spec 13 §10.1, part 3; attacked 2026-12-23). The desk knows who bought how much and when. A shop that works with it compares amount and time (c, by a small simulation; the wait is random with that mean):

| The same amount is bought | Paid after an hour | After a day | After three days | After a week |
|---|---|---|---|---|
| Practically never (137.50) | 100% found | 99% | 97% | 93% |
| 2 times a day | 93% | 34% | 14% | 7% |
| 20 times a day | 56% | 4% | 2% | 1% |
| 200 times a day | 12% | 0.5% | 0.2% | 0.1% |

  - **Fixed amounts are what helps; waiting without them doesn't.** The crowd is about "how often this amount is bought a day" times "days of waiting". So few amounts, such as 10, 50 and 200, and none that is bought less than some 20 times a day.
  - **Neither helps against repetition.** If a name pays the same shop each week, and each time a purchase came some days before, each round leaves about a quarter of the accounts. Of 10,000 there are 10 left after five weeks and none but the right one after seven (c). What helps is a stock: buy rarely and much, spend often and little. The app says so and proposes the next purchase by the calendar, never because something was paid.
  - *Paying out* is the same the other way round: fixed amounts at set times, and the rest stays in. "Pay out everything" is the worst case.
  - *The desk must not be who combines* or runs the relay, or it also knows the connection of the purse.
- **Finding notes by a few bits of `H(person, day)`** (attacked 2026-12-23):
  1. **The bits belong only into a sealed name that somebody else makes for a person unasked.** What a device makes for itself, rest, way back, and *the name it gives the desk*, has random bits. Otherwise the desk sees 8 bits a purchase of the person that belongs to a name, and two purchases are enough to find it among 10,000 names. And all purses of a person would show the same bits.
  2. **Whoever asks for the money gives a fresh sealed name with the bill.** Then nobody needs bits: the payee knows what to look for. So a shop never stands out. The payer sends the note back the way the bill came. If that fails, the payee asks the relay for this one name. *That gives away* that somebody who expects this payment is awake, and nothing of who: the payment stands in the ledger anyway. Three rules: one name for each connection, since two on one belong together from then on; ask at random times and at most once a day, or the asking shows when somebody is awake; and never from a connection that also fetches something for an account.
  3. *Payments nobody asked for:* whoever knows the person's id can count the group. In 2,500 chance alone makes 50 more or less, so on one day some 100 payments show. **A new group each day is no help against that,** since the group can be worked out for each day: over a month 18 a day show, over a year 5 a day (c). For most people that is far off. Somebody who gets many gifts should have a name for them.
  4. **Fetching gives away more than the notes do.** Whoever serves the notes sees which group a connection fetches, 8 bits a day, and after two days knows the person. So each day's group is fetched through the relay over a connection of its own that nothing else uses.
- *Why bits at all:* if each device had to try all notes, it would fetch 1.6 GB a day at ten payments a second. With groups of 2,500 it is some 5 MB (c).

**Combining many proofs into one: not worth it** (tried 2026-12-23; the parts are measured, no combined proof was built)
- Nobody has published it for our hash. Checking one payment takes 7,000 hash steps (m), and these would have to be proven.
- *With the library's hash table* a proof about 65,536 steps, eight or nine payments, took 71 s and had 7.9 MB. Checking *that* takes 133,000 steps (m). So it shrinks only from 18 payments on, and slowly.
- *With a narrow table* it gets down to some 0.35 MB (c, from 318 KB for 65,536 rows). For two payments that is a minute and 10 GB of memory, and saves a third. For eight it is several minutes, and 40 GB or pair by pair. The arithmetic comes on top. No phone and no ordinary laptop can do it, so a few strong machines would have to, and the ledger would hang on them.
- **Instead each proof is checked only by the group drawn for it,** and the others go by the group's signatures. With ten payments a member a day a member fetches 2 to 4 GB a day, at 1,000 as at 10,000 members (c, from the ledger's Spec 10; its authors have to confirm that). That suits a laptop or a small box at home, and no phone.
- *Flock* proves the same hash 14 times as fast, and hides nothing. The arithmetic of our field seems heavier in it than the hashing (estimated).

**What whoever checks a payment fetches** (c; 1.5 proofs a payment)

| | |
|---|---|
| Payment: signature and key 5.3 KB, note 1.9, pass 0.2 | 7.5 KB |
| `Ready` without its proof, 1.4 KB each | 2 KB |
| Proofs | 0.4 MB |
| **At 10 Mbit/s** | 3 payments a second |

**The hash is BLAKE3, keyed by use, as in the state tree.** Chronolog has it in Rust and JavaScript, and the ledger has it in Lean for its own tree (`Blake3.lean`). What is missing are the new uses and the padding of the list, with vectors for all three.

**Smaller proofs, and other systems**
- *Other settings and shapes of ours:* the table above.
- *A hash made for proofs* (Poseidon2) would make circuit and combining many times cheaper. **I advise against it for money.** In 2026 attacks on its forerunner Poseidon reached 28 of 31 rounds in one setting (eprint 2026/1692, by its summary), and BLAKE3 is all we rest on today.
- *Lattices:* 50 to 115 KB are reported (Lether, eprint 2026/076: 51 KB, but hiding among 16 only). They are held to withstand quantum computers and need no trusted set-up, but rest on another assumption than our hash. I found none that is ready, hides, and has been reviewed.
- *Proofs of a few hundred bytes* need a trusted set-up or fall to quantum computers, mostly both.

### 10.7 Who builds what, in which order

| | What | Who | Waits for |
|---|---|---|---|
| 1 | Seat: two digests, the second written once; new seat for starting over; vectors | `a1d0`; vectors in Rust with me | — **format of 0.4.0** |
| 2 | `once.id` with the person in it; two devices under one key | `a11b`, `ae12` | — **format of 0.4.0** |
| 3 | Circuit with the seat of step 1; forgeries again; tests: number N + 1, the same mark with a second key, last week's roll, another root, another place or list, a barred mark, a removed device | me | 1 |
| 4 | Prover and checker as packages: tab, app, extension, Node, Rust | me | 3 |
| 5 | Namlu's list of the admitted, weekly roll on the ledger with its number, path for each account | `a6bf`, ledger `afcb` | 1 |
| 6 | Box for the names' secrets and the code; keys from the secret | `a1d0`, `affc` | 1 |
| 7 | Origin for names, token from the proof, `aliases` as in §10.5, members under the name's id, bars, no push or mail: the 16 places of §10.3 | `a6bf`, after the logins | 4, 5 |
| 8 | Page under an address of its own for each name; connection and peer id apart | `affc` | 7 |
| 9 | Screens of §10.4, the crowd, the warning about money and files | `affc`, Namlu | 6, 7 |
| 10 | Names on the ledger: allowance for a month, a validator's place by a mark for good | ecosystem session, `afcb` | 3, 5 |
| 11 | Hidden payments: purses, limit, paying by signature (§10.6) | me the circuit, ecosystem session the form, `afcb` the ledger | 3 |
| 12 | Relay | whoever the user chooses | the user |
| 13 | **Search for links:** 100 made-up accounts with 100 names use everything for two seasons of made-up time. Then a program gets all databases, logs and backups and looks for any value that stands on both sides | me with the identity service | 7 to 9 |
| 14 | Review from outside, of circuit, hiding and of steps 6 to 9 | the user | 13 |

**Until 14 is done nothing is called private in public,** and hidden names stay switched off. Steps 1 and 2 are the only ones that 0.4.0's formats have to wait for.

**For the user to decide:** whether hidden names are offered in a plain browser tab at all, where Namlu's page has to be trusted, or only in the app and the extension (my advice: only there); who runs a relay; how often somebody may start over with a new seat (my advice: once a year).

### 10.8 Settled, and open: where to go on

As of 2026-12-23, when this work was set down. Whoever takes it up begins here.

**Settled**

| | Where |
|---|---|
| The circuit for the purse exists, measured and attacked by its author only. **Nothing may rely on it before a review** | `spikes/shown/src/purse.rs` |
| Private payments are purses: made ready with a proof, paid with a signature. One form for all, one small coin and two large ones, empty values stay in | §10.6 |
| "How many a day" and "how much" are a person's hidden limit. One hidden number for each purse, its passes last seven days | §10.6 |
| Rest and way back go to the same person, the fee is the ledger's price, a purse can be sent back without its key | §10.6 |
| No proof about many proofs. Each is checked by the group drawn for it | §10.6 |
| The same coin twice in one `Ready` is refused by the checker, not by the circuit | §10.6 |
| The seat's number goes into every mark, two secrets for every account, names end with the season of four weeks | §3.1, §10.1 |
| All devices of a name write with one key, and the same request from two of them counts once (tested by `ae12`, branch `once-plain`) | §10.1 |
| No totals and no flows at a real person, no sign that an account has names | §10.3 |
| The general prover's proofs of page observations go in 0.4.0. A path under a signed root says more. *What is lost:* one has to believe those who sign the root, and a question the program didn't foresee can't be answered over hidden contents | main and `a11b` |

**Open, and not begun**

| | What is known | What to do first |
|---|---|---|
| **Matching at the desk** (buying and paying out) | Fixed amounts help, waiting alone doesn't, and repetition beats both: of 10,000 accounts 10 are left after five weekly purchases (§10.6, simulated) | Fix the amounts, and write the app's advice to buy a stock. Then run the simulation with real numbers of purchases |
| **Groups for finding notes** | Bits only in names that others make unasked; fetching goes through the relay (§10.6) | Decide how many bits at how much traffic, and none while there is little. Needs the relay |
| **Renewing a validator's place** | Once a season, last week, random time, own connection; places go on if no new roll is closed (§10.3) | The ledger has to say how many who promised to be there may be missing. Then the statement: the seats' circuit with the mark for good and another purpose |
| **Time to make a purse ready** | 12 to 14 s in a browser on a busy machine (§10.6), against 7 to 11 s with the wide table | The phone's figure. Then fewer public columns: most of them say only what kind a step is |
| **Hidden numbers** ("sum at least N") | The seats' prototype proves it for a list with running totals: 46 steps, 0.35 s (§2.2) | After payments, on their narrower table and not with a circuit of its own. Missing: short map paths have to be filled up, or their length says whose they are |
| **Who checks hidden payments** | 2 to 4 GB a day for a member (c). If only devices that declare themselves are drawn, an attacker declares all of theirs. With a tenth dishonest and a fifth of the honest declared, 36% of the pool is dishonest. **Invented money would never be seen,** so the group must not be smaller than others | The ledger reckons its groups over the pool and not over all members. Proofs are kept until nothing can be disputed any more, then deleted |
| **The seats' circuit** | Works for a seat with one secret in the marks' old form; forgeries tested (§8.1) | Two digests of §3.1 and the seat's number in marks, against `seats-v1.json` of `a1d0`; then all forgeries again; then the narrower table. At least 46 places, for 100 bits |
| **Sealed pages in the session** | Plan §5.5 | After the seats are merged |
| **Search for links** | §10.7, step 13 | When names exist |

**For the user:** the review from outside and its price; who runs a relay; hidden names in a plain browser tab or only in app and extension; how often somebody may start over; a lawyer for payments under a name.

**What could still be simpler:** two tables for one hash. The seats' circuit has the wide one and payments the narrow one, each with its own rules for joining steps. The narrow table can carry both, and then there is one circuit to review and not two.
