# What one log can believe about another

Status: design, 2026-12-22. Nothing here is built, except where the text says so.

Chronolog, its ledger, Namlu and Tendriller have about fifteen ways for one log to use what another
log says. This design replaces most of them with one. It does not depend on fast proofs; they fit in later as
one more kind of evidence. What can be proven, and how fast, is a separate study in chronolog-ledger. What reviews found is
in [their own list](PROVEN_LOGS_REVIEW.md).

**Nothing old is supported.** Each part replaces the one before it in the same commit. A page, Home or log made
before that is not opened by the new version, and nothing converts it.

## 1. The idea in short

- Every domain has a **state root**: 32 bytes that commit to everything the domain holds, as a tree.
- A **point** is a state root at one position in the log, with evidence of two separate kinds:
  - **agreed**: this is the log's one history up to there. Only the log's own signers can say so.
  - **valid**: the root follows from an earlier root by the log's rules. A proof, a re-run, signatures
    of people who ran it, or an unanswered chance to object can say so.
- An **answer** is a path from the root of a point to one value, or to the gap where it would be.
- A **source** is the reader's own record of another log: which rules it expects, which evidence it
  accepts from whom, how old an answer may be, and the last point it believed.

The answer travels inside an ordinary fact. The reader's kernel checks it before any program runs. The program gets a plain value and never sees a certificate.

## 2. What there was

The first four rows are gone: rows shown under a signed root do their work ([SHOWN](SHOWN.md)).

Line counts are source lines without tests. "Trust" is what the reader believes beyond hashes and signatures. What
only looks alike (merging forks, key delivery, derivations) is in §6.

| Mechanism | Question it answers | Used by | Trust | Cost, and what it shows | What is clumsy |
|---|---|---|---|---|---|
| Page observations: replay, consent, outbox, following | What does this program give over these signed facts? | One Tendriller template (`verified-poll`), its panels and agent tools | Nobody, but only for the facts shown | 7.5 KB and 10 to 16 ms a fact in QuickJS. Shows every fact | Commits to a set of facts, not to a state. The verdict stays on one device; no reducer can use it |
| Exported views, `import`, `delegate` (558, and about 500 in `datalog-authority.ts`) | Which rows does this log publish? | Every Tendriller Home and its pages | The source's signers, over a view root nothing ties to its state | Small deltas, up to 100,000 grants. Shows the view | Its own root, its own rotation of signers, its own chunking |
| Release channels and governed tracks (1,747) | What is the current release? | Tendriller polls. Its `openLogPage` can pin a `track`, but nothing there calls `connectTrack` to apply one | A quorum of release keys | Paths, small | A second follower, a second evidence format |
| Finality certificate (790) | Is this domain final through this time? | Namlu's answers; ledger tests | The log's signers | Every vote ever signed (measured with anchor statements, before votes: 124 came to 1.0 MB). Shows all fact ids and the member list | Starts at genesis. Says what is final, not what the program accepted |
| Checkpoints (about 1,180) | What is the state now? | Every page that opens | Any one owner or admin | State and tail | The root is one flat hash of the header, so there is no path to one value |
| Sequence batches (branch `sequence-format`) | What did the committee order? | Ordered ledgers | One orderer, a majority, or over 2/3 | Header of 93 or 125 bytes, 3.3 KB a signature | Good. It can already carry a 32-byte state |
| Ledger imports and signed vaults (87 and 398) | Is this row in that ledger? | Bridge demo, tests | Over 2/3 of a committee | Path and signatures | A certificate format of its own |
| Checked vaults and findings (branch `disputes`) | Does this state follow from that one? | Being built | One honest watcher, and home's signers | 133 to 187 KB for a disputed step | Best model so far. Only the ledger has it |
| `CertifiedExport`, `AcceptancePolicy`, `ClaimBundle`, proof backends (about 1,520) | Everything, in general | **Nobody**: tests, vectors and Lean only | By policy | | Eight dimensions, no reader |
| Namlu `log_ask`, `log_answer`, `log_use` (645, and SQL) | Was this entry made? What is this total? | Built on branch `answers` | The log's signers and k members | Up to 1 MiB of evidence, checked after the transaction | Every need it lists is a missing state root |
| Namlu's follower (readable logs) | The log's rows as tables | Spaces that connect a log | Namlu | Namlu reads the log | Fine as an option. Not evidence |
| Continuation chains (496, and about 95 in the derivation code) | Resume a checked computation | No user found outside Chronolog | Local | | Not cross-log. Resumable OS processes are something else and stay |

The missing piece is the same everywhere: **no root has a path to one value of a page**, so each made its own.

## 3. What people need

| Case | How fresh | Private | How final | How fast | One answer or many |
|---|---|---|---|---|---|
| A vault pays out what an L2 says it owes | Last point that stood | Often: the L2's members only | As final as possible; money leaves | Minutes to hours is fine | One per exit |
| A Namlu app: "did they pay?", "is the total at least N?" | By the app | Yes. Namlu should not read the log | Final | Inside one Postgres transaction | One per booking |
| **Namlu learns a permission**: "this key has role R", or "some member has", unnamed | An hour at most; a removal at once | One permission and nothing else of the group | Early is needed for removals | The same | One per use |
| A log relies on a row in Namlu's Postgres | By the reader | The row | Namlu's word, never more | Seconds | One |
| My page shows a number from a friend's page | A minute | The number only | Early is fine if marked | Under a second | Many |
| A shop checks a receipt | Any age, used once | The shop sees one receipt | Final | Seconds | One |
| One group's log reacts to another's | Minutes | Between the groups | Final | Minutes | Many |
| Home gives and takes page roles | **Seconds**, above all when taking away | Shows the grants | Final where the voters are there, early where they aren't | Seconds | Many |
| A fork merges back | The fork's last state | As the parent | Parent decides anew | Seconds | One |
| A newcomer opens a large log on a phone | Latest | Member | Final part, then the tail | Seconds, little data | One, then live |
| An agent acts on a result | By the harm it can do | Varies | Final, and valid for large acts | Seconds | One |
| Public components and releases | An hour; warnings sooner | No | A quorum of release keys | Seconds | Many |

So roles need a signed word *before* finality. And a number on a page and a payout from a vault differ only in what the reader accepts.

## 4. The mechanism

### 4.1 One state tree per domain

One kind of tree, one kind of path and one checker, for ledgers and for pages with JavaScript reducers. It
is a binary tree with one hash step a node, in two shapes: a **map** by hash of the key, and a **list** by
number. A page's JSON fits without help from its author: an object is a map, an array a list. [One state tree
for every domain](STATE_TREE.md) has the layout, the hash, checkpoints, large values, and what authors notice.

**A path is a list of keys, never a string that gets split**: `['topic', 'results', 'total']`. A key may hold any character, and
part of a path often comes from a stranger. This text writes `topic/results/total` only to be short. The top is a map:

| Key | What stands there |
|---|---|
| `topic` | By topic, the root of its state's own tree stands here, so a path goes right on into it. A topic without a state has no entry |
| `program` | By topic: hash of the program that runs. Also under a name that binds many topics (`account/*`), for those not made yet |
| `write` | By topic, 72 bytes: id of the last accepted write, the running digest over the topic's places, and their number |
| `results` | By topic: the results it keeps, by their numbers |
| `history` | What came of every entry: `list`, a list of its own by its root, and `edge`, what its next item needs ([State tree §1](STATE_TREE.md#1-two-shapes)) |
| `last` | By author: the last accepted write |
| `guests` | What guests used up in the current window: `all`, `key:<id>`, `account:<name>` ([guest limits](FINALITY.md#guest-limits)) |
| `once` | What counts once: requests with an end, and rows of other logs that were taken. By the day the end falls on, or `ever` for those without one, then by log and domain, then the mark ([Entry format §3](ENTRY_FORMAT.md)) with the id of the entry that counts. A day goes whole, once nothing dated on it or before can come in any more |
| `out` | By receiver and id: messages to another log or to the world, until the receiver has them |
| `export` | Rows the log publishes on purpose, grouped or in order: a Home's grants, a release channel |
| `imported` | Entries of the logs this one is a copy of that were folded here |

A member that would be empty isn't there. **The rule for what belongs here: whatever decides how the next entry is judged stands under the root.** Otherwise whoever hands
out a checkpoint could change the next result, and nobody would see it. What two honest devices may have differently stands beside it: votes, copies, keys. And nothing
under a root changes by time alone.

- `history` starts at genesis. It shows what came of any entry that folded, but not that an entry was *never* made. The authority domain has the same tree, with its rows in
  place of topics.
- The root is computed only at positions that somebody signs or asks about, never per entry.
- What private domains hold is blinded, so that a path does not let anyone guess the values beside it. That a key is *not* there can show
  a neighbour's key to who guesses it ([State tree §1](STATE_TREE.md#1-two-shapes)).
- **Maps have no order.** Reducers and queries notice nothing. But "all payments in June" can be shown to be
  complete only if the page exports them by month, or in order. Asking without that gives a clear error.
- **A topic that keeps a database is one hash here.** Its rows can be shown only through an export ([State tree §5](STATE_TREE.md#5-what-a-page-author-or-an-agent-notices)).

### 4.2 Agreed: one chain of headers for each log

A log has **one chain of headers and one set of signers**, for all its domains. A domain that needs other signers is a log of its
own, and its answers come with evidence like any other's. The header is designed in chronolog-ledger
(`docs/specs/09-LEAST-WORK.md`, not merged yet): height, previous header, time, and `domains`, the root of a private map (its entries blinded):

`domain → { entries, count, through, state before the batch: format and root, or "none" }`

- **One header is enough for a right too**: it names the authority's root and the domain's together.
- **The state is the one *before* the batch**: the root after batch 7 is in header 8. "After" would make members run a batch before they
  vote on it. When a log goes quiet, one more batch without facts names the last state. It must leave every domain's root
  as it was, or there would always be one more to sign. That is why `at` and `history` skip it.
- **`entries`** is a list of 64-byte records: hash of the content, digest of the signatures. So signatures can be dropped later.
- **A domain in the order of its authors** (people write offline) says `through` which time its facts are decided. One that has to wait
  for a fact keeps its old `through` and holds up nobody.
- **A host that cannot read is the main case.** A private Tendriller page has one signer, its host, and the host has no
  key. So two signatures answer two questions. The host signs the entries, with "none" as the state: *this set is decided*. **A
  member's device signs the root**, which names that header in `at`: *this is what it gives*.
  - Who may sign roots is a row in the page's authority state. By default any one owner or admin, as with checkpoints today.
    Their device does it by itself with each checkpoint, and when somebody asks. So an author gets answers without
    setting anything up. They rest on one person's word, and say so. `k: 2` needs two *people*, not two devices of one.
    If no such device is open, the answer waits. The page itself does not.
- **Early**: a header marked `early` about a state that is not final. It is one person's word, and shows up as that. **A source
  names a role for it, not a key**, and the path that shows the signer has the role comes from the last *final* authority state,
  which must be fresh too (`maxAgeMs`). So a stolen device stops counting once it is removed. An early header may take a
  right away but not give one, unless the reader asked for `early` ([§4](LOGS_AND_POSTGRES.md#4-freshness)).

**Which signers?** The reader starts from a point it already believes, or from genesis. For every change
of signers since then, the evidence has a *link*: a header by the old signers, and the path in the
authority state that names the new ones. Evidence grows with changes of signers, not with history.
One signer's evidence is about 5 KB, three signers' about 15 KB, plus a few KB of path (estimates).

**When signers are replaced by a recovery.** Keys apart from the signers can end them at a height and name new ones: two acts, *end* and
*start* (`09-LEAST-WORK.md` §4). This is settled for ledgers under a committee. **For a page and its host it is open**; the aim is that an owner
can always leave a host. The header names the log's last step by number and hash ([SOVEREIGN_DOMAINS.md](SOVEREIGN_DOMAINS.md) §3, built), points go along the chain of steps and then by height, and the first header
afterwards has the start act as its previous one. A reader whose last final point lies

- **at or below the end** takes the acts as a link. The quorum that counts is the one the state there names, or the last start act.
- **above it** believed something the log has given up. What it used stays used, and `used` is never rolled back: the same receipt does not count
  again. Claims and waiting periods that began above end. Then the source decides: `stop` (anything `once`, contracts, vaults) takes no new
  answers until whoever may change the source agrees; `follow` goes on with the new history, and a right that only the lost state gave ends at once.
  That pages, numbers and rights should `follow` by default is a proposal.

Once a reader knows the end act, the old signers count for nothing above it, and there are no `once` answers until the start. Two different acts with
one number stop the source always. A reader who has not heard still believes the old signers, so the acts are pushed to known readers.
**"Final" means "unless the log is recovered".** A ledger's own replicas go back by an hour at most. So a `once` answer from a source with such a
quorum waits until that log has a header dated more than that span later. Whoever cannot wait takes the risk knowingly.

### 4.3 Valid: one claim, several kinds of evidence

A claim says: *under these rules, these steps lead from this root to that root.* It is the ledger's
`Claim` made general: `{ log, domain, rules, from, to, count, steps }`. `rules` is a hash of the kernel
version, limits and genesis. `steps` is the Merkle root over (input hash, root after), as now.

| Kind | What convinces the reader | Needs | Fits |
|---|---|---|---|
| `proof` | A proof system the reader has switched on | A prover for this kind of rules | Ledger, authority; later more |
| `rerun` | The reader runs the steps itself, from the facts or from the nodes they touch | The inputs, so it shows them | Small public logs, short gaps |
| `signed` | k named keys say: I ran it, this is the root | Members who run it | Any domain, private ones too |
| `stood` | The claim lay in the reader's log for a set time and no question went unanswered (ledger spec 07) | A watcher, bonds or members who care, and the reader's own finality | Vaults, larger L2s |
| `own` | This device follows the source itself | Reading it | A page beside its Home |

These are not equal: `stood` means nothing when nobody watched. The value a program gets always says what it rests on.

**A proof shows what its rules cover, and no more.** For a full claim the step includes admission: the author's signature
and right to write there, checked against the `authority` root in the state, which needs evidence of its own. The
ledger's present rules check who signed a payment, not who was allowed to put it in the log. That is enough for a
vault. The rules hash says which.

### 4.4 Source: what the reader accepts

```ts
{ log, domain, rules: [hash], programs?: { results: [hash] },
  agreed: 'final' | { early: { k: 1, role: 'owner' } }, // a role in the source's own last final authority state
  valid: 'none' | { any: [...] } | { all: [...] },      // proof(system) | rerun(maxSteps) | signed(k, role) | stood(ms)
  maxAgeMs, maxGapMs, onRecovery: 'follow' | 'stop', start: point }
```

A source is a value with a hash. Where it is pinned depends on who decides:

| Reader | Where the source lives | Who may change it |
|---|---|---|
| A page or group log | A row in its authority domain | Its admins |
| A contract on a public ledger | **The contract's own data** (a vault's terms) | Its own rules, with notice |
| A Namlu Space | A row of the app | Whoever may ask today |
| A person's device | A link plus defaults | That person |

The authority domain alone is not enough: on a public ledger anyone may open a vault to their own L2, and
the ledger's admins cannot approve each one. And the reader **keeps the last point it believed**. That ends
whole-history evidence, stops old answers from coming back, and gives every claim a `from` that is trusted.

- **It keeps two: the last final point and the last early one.** An early state may never become final. So an early point
  never makes a final one look old, and no link and no claim starts from it.
- **`maxGapMs` limits how old the final one may be** when a link starts from it. Beyond that, a second source must confirm the new
  point: an admin, or another log the source names. Signers who were removed long ago can still sign ([attacks](PROVEN_LOGS_REVIEW.md)).

### 4.5 Answer

`{ source, point or evidence for a newer one, path, value, proof }`. Four kinds of question:

1. `get`: the value at a path, or that there is none. A right is asked with `can`, which climbs from topic to domain
   to page as the kernel does ([§2](LOGS_AND_POSTGRES.md#2-permissions-as-paths)).
2. `all`: a whole map or list, or a stretch of a list, with none missing. A follower gets only the changes since the
   root it has; they must give the new root of that part. (Delegation views do this today, with `since`.)
3. `outcome`: whether a given fact is in the history, and what the program made of it.
4. `compute`: a small pinned function over such rows. Evidence is `rerun` on the rows, `signed`, or later a
   proof that hides them ("over 18", "balance at least 20").

The kernel does the following, in this order, the same on every replica: find the source; check the
header, links and signatures; check valid evidence; refuse a point older than the one held of its kind; check age
against the fact's own time; check the path; check `used`. Work is metered, and there are limits on bytes
and steps. A failure refuses the fact with a clear code (`answer_old`, `answer_signers`, `answer_used`).
Big evidence is not carried twice: a fact can move the source's point, and later answers are only paths.

## 5. For developers

Each step of a path must be a string or a whole number. A list or an object there is refused, so a payload cannot add steps.

**A page** shows a number from a friend's page. `follow` keeps the source on this device only.

```js
const poll = await session.follow(friendLink, { agreed: 'final', valid: { any: [{ signed: 1, role: 'admin' }, 'rerun'] } });
poll.watch(['topic', 'results', 'total'], a => { total.textContent = a.value; note.textContent = `${a.atMs} · ${a.trust}`; });
```

**A reducer** in a shop's log accepts a receipt once. The declaration does the checking.

```js
export default {
  answers: { paid: { source: 'bank', path: p => ['topic', 'payments', p.payment], once: true } },
  reduce(state, tx, ctx) {
    const paid = tx.answers.paid.value;
    if (paid?.to !== 'shop' || paid.amount < state.orders[tx.payload.order].price) return { ok: false, code: 'not_paid' };
    return { ok: true, state: markPaid(state, tx.payload.order) };
  }
};
```

**A ledger predicate** pays an exit. The vault's terms hold the source's hash, so it says what counts.

```ts
const exit = tx.answers.any(a => and(a.get('source').eq(v.get('terms').get('away')),
  a.get('row').cases({ Object: o => isExit(o, v, amount) }, no)))
```

**Namlu SQL.** The three functions of branch `answers` stay. A path is one more kind of evidence. It is checked
outside the transaction; the transaction uses the answer or fails.

```sql
select namlu.log_ask('paid', 'value', 'app', $log, p_path => array['topic', 'payments'], p_all => true, p_members => '[["ab12…"], ["cd34…"]]', p_k => 2, p_once => true);
select namlu.log_answer($question, $log, $evidence);
begin;
insert into bookings (id, paid) values ('b1', namlu.log_use($answer, $question, $log, p_match => '{"booking": "b1"}', p_for => 'b1'));
commit;
```

**Permissions, hiding who, and Postgres to a log**: see [Between a log and Namlu's Postgres](LOGS_AND_POSTGRES.md). A
permission is a few paths. Hiding *who* needs a hiding proof. From Postgres a log can only take Namlu's signed word.

Developers no longer meet certificates, coverage, consent packets, view cuts or chunks. To publish something, a page writes it to a topic, or names an export.

## 6. What goes, what becomes small, what stays

| Today | Then | Lines that go |
|---|---|---|
| Page observations, RISC Zero page guest, its tools | `answer` with `rerun` or `signed`; an outbox message is a value in a topic | 2,675, 2,185 Rust, 683 tools |
| Exported view cuts, imports, chunking, quorum rotation, `readExportedView`, `proveExportedViewLookup` | An `export/…` map at an early or final point: `all`, its changes, `get` | about 1,050 |
| Release observations, channel follower, tracks and their relation | A source and `watch` on an export | about 1,620 of 1,820 |
| Finality certificate | Header, links and a path | about 540 of 790 |
| Continuation chains | Nothing | about 590 |
| Checkpoint claim by one admin, formats v3 and v4 | A header and a signed root. The checkpoint carries the tree | about 200 |
| Ledger `CertifiedExport` stack and proof backends | Nothing. Specs 01, 02, 03 and 06 lose the chapters | about 1,520, and some 300 Lean |
| Ledger import certificates, `ExecutionSignable`, their committee code | The same header as everywhere | about 140 |
| Namlu evidence codec and checks | Calls the shared check | about 340 of 442 |
| Tendriller observation code, and the template `verified-poll` | One port, done at once: template, panel, `verifier/`, two agent tools, capability catalogue, tests | about 470 of 668 |

About 12,300 lines go, and their tests. The new code is perhaps 3,500 with the tree (an estimate).

**Becomes a thin case**
- *Newcomer's start*: believe a point, load tree nodes as needed. **The default stays a start from a
  checkpoint, never a full replay.** `trust: 'none'` stays as `rerun` from genesis.
- *Vault posts*: a post is a claim waiting to become `stood`. *Copies of a page*: genesis names the parent's point.

**Stays different, and why**
- *Merging a fork back* moves people's signed commands, and the parent decides on each one again.
- *Key delivery* moves secrets. *Key certificates* are Namlu's word about a person, not a log's state.
- *Derivations and process proofs* are about one computation without a log. They may share the proof verifiers.
- *Effects on the outside world* wait for the log's own finality. They can cite an answer.
- *Following a log you may read* (Namlu's tables, peers) is replication. It needs no evidence.

## 7. What no evidence can do

- **A proof never shows agreement.** Signers can sign two valid histories, leave out a fact, choose the
  order, or go silent. Who can do that:

| Domain | Two histories | Leaving out, delaying |
|---|---|---|
| Author-ordered | A quorum of signers | The same, and hosts that all hold a fact back |
| `sequencer` | The one orderer | The orderer |
| `crash-quorum` | Any member who lies, in the wrong moment | The leader for a while; a majority for good |
| `bft-qc` | Over 1/3 | Over 1/3 |
| Early points | Each named key alone, up to k | The same |

- **`stood` rests on the reader's log too.** Its signers decide whether a question gets in on time.
- **JavaScript reducers cannot be proven quickly on people's devices.** The present guest needs over a
  million cycles a fact, hours on a CPU for a real page. Fast GPU provers exist by vendor figures, but
  a GPU host would have to see private facts.

| Rules | `proof` | Until then |
|---|---|---|
| Ledger kernel and CRL predicates | The aim of the parallel study | `stood`, `signed` |
| Authority (Datalog), admission, history, headers | Good second target: one fixed program that **every** log uses | `signed`, `rerun` |
| Reducers compiled from Rust to WebAssembly | Later, with a machine that proves WebAssembly | `rerun`, `signed`, `stood` |
| JavaScript reducers | No plan | `rerun`, `signed`, `stood` |

  A mix is useful too: "these facts were allowed" proven, "and the program gave this" signed.
- **A fast proof may leak.** The fastest known system hides nothing. A private log needs it wrapped in one that hides.
- **An answer is about the past.** If the reader must know that something is *still* so, the source has to
  lock or use up the thing, as vault exits do. `maxAgeMs` only limits the loss.

## 8. Attacks and answers

They are a table of their own, with what remains after each answer: [Attacks, and what reviews found](PROVEN_LOGS_REVIEW.md). The largest:
- **Whoever signs can lie together.** With `valid: 'none'` the reader believes them. Every value says what it rests on.
- **Removed signers can write a second history** for a reader who was away. `maxGapMs` limits for how long.
- **An owner who can recover a log can also give up what a stranger relied on.** A shop trusts the page's owner then, not only its host.

## 9. Stages (only 5 and 6 need proofs)

| Stage | What | Gain | Meets |
|---|---|---|---|
| 0 | Delete the ledger's `CertifiedExport` stack, then continuation chains | About 2,100 lines | `disputes` and `consensus` edit the same files and specs |
| 1 | The state tree, one Rust crate for pages, ledger and proofs. Built as a library and [measured](STATE_TREE.md#7-measured); next in checkpoints, where `stateBefore` is its root. Checkpoint formats v3 and v4 go | Lazy opening, small checkpoints, paths, cheaper payments | `sequence-format` (0.4.0) comes first. The feasibility study: the node layout |
| 2 | One chain of headers a log, links, recovery, `early`. The finality certificate goes. Paths as evidence in Namlu | Evidence in KB, not MB; permissions for Namlu | `sequence-format`, `answers`: the four needs in its document end here |
| 3 | `source` and `answer` in the kernel, on pages and in Namlu, with `signed`, `rerun`, `own` | Roles, releases, friends' numbers and receipts work one way. The old parts go in the same step: observations with `verified-poll` and the RISC Zero guest, tracks with releases, Home roles | `answers`: ship as it is, but do not extend its evidence format |
| 4 | The ledger's imports become answers, vault terms name a source, posts become `stood` | One certificate format | `disputes`: finish spec 07 first. Its `Claim`, steps and findings are kept |
| 5 | `proof` for the ledger, then for admission | Payouts without a wait | The feasibility study. `disputes` already has a place for a proven finding |
| 6 | Answers that hide the value or the person | "At least N", "some member", once | A hiding proof system |

**Keyring logs are made differently from stage 3 on.** Home lists and team rosters are created with finality `'none'` today, so no
final point exists for them. They will name their keyring as the one signer, which is online anyway since the host keeps it.

**Do not do yet:** proofs of JavaScript; hidden signatures; a general language for policies (nobody used the ledger's).

## 10. Decided on 2026-12-22

- Sources are pinned in the authority and also in a contract's own data. Public vaults need the second.
- Pages accept a root signed by one owner or admin by default, shown as "their word". For anything that moves money there is no default: the author must choose.
- The tree uses BLAKE3, everything else SHA-256, unless the study ends without a usable proof system.
- Every JSON member is an entry of its own. Measured, and no reason found against it.
- The ledger's full claim includes admission later. The vault does not need it, and the rules hash leaves room.
