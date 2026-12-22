# What one log can believe about another

Status: design, 2026-12-22. Nothing here is built, except where the text says so.

Chronolog, its ledger, Namlu and Tendriller have about fifteen ways for one log to use what another
log says. This design replaces most of them with one. It does not depend on fast proofs; they fit in later as
one more kind of evidence. What can be proven, and how fast, is a separate study in chronolog-ledger.

## 1. The idea in short

- Every domain has a **state root**: 32 bytes that commit to everything the domain holds, as a tree.
- A **point** is a state root at one position in the log, with evidence of two separate kinds:
  - **agreed**: this is the log's one history up to there. Only the log's own signers can say so.
  - **valid**: the root follows from an earlier root by the log's rules. A proof, a re-run, signatures
    of people who ran it, or an unanswered chance to object can say so.
- An **answer** is a path from the root of a point to one value, or to the gap where it would be.
- A **source** is the reader's own record of another log: which rules it expects, which evidence it
  accepts from whom, how old an answer may be, and the last point it believed.

The answer travels inside an ordinary fact. The reader's kernel checks it before any program runs. The program
gets a plain value and never sees a certificate.

## 2. What exists today

Line counts are source lines without tests. "Trust" is what the reader believes beyond hashes and signatures.

| Mechanism | Question it answers | Used by | Trust | Cost, and what it shows | What is clumsy |
|---|---|---|---|---|---|
| Page observations: replay, `page-attested/v1`, `page-proof/v1`, consent, outbox, following (2,675 TypeScript, 2,185 Rust) | What does this program give over these signed facts? | One Tendriller template (`verified-poll`), its panels and agent tools | Replay: nobody, but only for the facts shown. Attested: k members. Proof: RISC Zero | 7.5 KB and 10 to 16 ms a fact in QuickJS; a proof takes about 1.0 to 1.4M cycles a fact. Replay shows every fact | Commits to a set of facts, not to a state. The verdict stays on one device; no reducer can use it |
| Exported views, `import`, `delegate` (558, and about 500 in `datalog-authority.ts`) | Which rows does this log publish? | Every Tendriller Home and its pages | The source's signers, over a view root nothing ties to its state | Small deltas, up to 100,000 grants. Shows the view | Its own root, its own rotation of signers, its own chunking |
| Release channels and governed tracks (1,747) | What is the current release? | Tendriller polls. Its `openLogPage` can pin a `track`, but nothing there calls `connectTrack` to apply one | A quorum of release keys | Paths, small | A second follower, a second evidence format |
| Finality certificate (790) | Is this domain final through this time? | Namlu's answers; ledger tests | The log's signers | Every statement ever signed: 124 came to 1.0 MB. Shows all fact ids and the member list | Starts at genesis. Says what is final, not what the program accepted |
| Checkpoints (about 1,180) | What is the state now? | Every page that opens | Any one owner or admin | State and tail | The root is one flat hash of the header, so there is no path to one value |
| Sequence batches (branch `sequence-format`) | What did the committee order? | Ordered ledgers | One orderer, a majority, or over 2/3 | Header of 93 or 125 bytes, 3.3 KB a signature | Good. It can already carry a 32-byte state |
| Ledger imports and signed vaults (87 and 398) | Is this row in that ledger? | Bridge demo, tests | Over 2/3 of a committee | Path and signatures | A certificate format of its own |
| Checked vaults and findings (branch `disputes`) | Does this state follow from that one? | Being built | One honest watcher, and home's signers | 133 to 187 KB for a disputed step | Best model so far. Only the ledger has it |
| `CertifiedExport`, `AcceptancePolicy`, `ClaimBundle`, proof backends (about 1,520) | Everything, in general | **Nobody**: tests, vectors and Lean only | By policy | | Eight dimensions, no reader |
| Namlu `log_ask`, `log_answer`, `log_use` (645, and SQL) | Was this entry made? What is this total? | Built on branch `answers` | The log's signers and k members | Up to 1 MiB of evidence, checked after the transaction | Every need it lists is a missing state root |
| Namlu's follower (readable logs) | The log's rows as tables | Spaces that connect a log | Namlu | Namlu reads the log | Fine as an option. Not evidence |
| Fork family imports | Run these commands of a sibling here too | Tendriller copies | The command's author | One fact a command | Not a question about state (§6) |
| Continuation chains (496, and about 95 in the derivation code) | Resume a checked computation | No user found outside Chronolog | Local | | Not cross-log. Resumable OS processes are something else and stay |
| Derivations and claims; process proofs | Did this function give this output? | Builds, published sites, `zk verify` | Recompute, or a decider | | Not about a log's state (§6) |
| Namlu key certificates; Home key delivery | Who is behind this key? Give me the secret | Payments; Homes | Namlu; guardians | | Not about a log's state (§6) |

The missing piece is the same everywhere. **There is no root with a path to one value of a page**, so
each mechanism made its own root and had its own people sign it.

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
| Home gives and takes page roles | **Seconds**, above all when taking away | Shows the grants | Early is needed: final takes ten minutes | Seconds | Many |
| A fork merges back | The fork's last state | As the parent | Parent decides anew | Seconds | One |
| A newcomer opens a large log on a phone | Latest | Member | Final part, then the tail | Seconds, little data | One, then live |
| An agent acts on a result | By the harm it can do | Varies | Final, and valid for large acts | Seconds | One |
| Public components and releases | An hour; warnings sooner | No | A quorum of release keys | Seconds | Many |

So roles need a signed word *before* finality: "agreed" must have an early form. And a number on a page and
a payout from a vault differ only in what the reader accepts.

## 4. The mechanism

### 4.1 One state tree per domain

One kind of tree, one kind of path and one checker, for ledgers and for pages with JavaScript reducers. It
is a binary tree with one hash step a node, in two shapes: a **map** by hash of the key, and a **list** by
number. A page's JSON fits without help from its author: an object is a map, an array a list. The path
`topic/results/total` is topic `results`, member `total`. [One state tree for every domain](STATE_TREE.md) has
the layout, the hash, checkpoints, large values, and what authors notice. The top of the tree is a map:

| Key | Value |
|---|---|
| `at` | Digest, position and time of the last header *that had facts* (§4.2) |
| `authority` | Time and root of the authority state those facts were admitted under |
| `program/<topic>` | Hash of the bound program |
| `topic/<topic>` | The topic's state |
| `export/<name>` | Rows the log publishes on purpose, grouped or in order: a Home's grants, a release channel |
| `source/<name>`, `used/<source>` | The last point believed of another log; answers that count once (§4.4) |
| `last`, `quota` | What the kernel needs to judge the next fact |
| `history` | A list with one entry a fact: its id, and what came of it |

- `history` shows what came of any old fact, but not that a fact was *never* made. A device keeps only its edge.
- The authority domain has the same tree, with its rows in place of topics.
- The root is computed only at positions that somebody signs or asks about, never per fact.
- Entries of private domains are salted, so that a path does not let anyone guess its neighbours.
- **Maps have no order.** Reducers and queries notice nothing. But "all payments in June" can be shown to be
  complete only if the page exports them by month, or in order. Asking without that gives a clear error.

### 4.2 Agreed: one header for both lanes

Branch `sequence-format` already has the right object: a header with height, previous header, time,
authority time, hash of the ids, and an optional state root (`stateBefore`) with the name of its format, also
32 bytes. A policy can require one. This design uses that header everywhere.

- **Ordered domains** name the state *before* the batch: the root after batch 7 is in header 8. "After" would
  make members run a batch before they vote on it, and a slow reducer would cost the round. When a log goes
  quiet, one more batch without facts names the last state. It must leave the root as it was, or there would
  always be one more to sign. That is why `at` skips it.
- **Author-ordered domains** get the same header as a **close**: "everything through T is final, this is
  the root". It lists no facts, so the root means the same as above. Their anchor signers sign it. They
  cut at whole minutes, so that all sign the same bytes, and only when a checkpoint or a question needs it.
- **Signers who cannot read the domain**, such as a blind host, sign the ids and no root. Then the
  root must name that header in `at`, and the reader must ask for *valid* evidence as well.
- **Early**: a header marked `early`, signed by keys the source names (a Home's owner, release keys),
  about a state that is not final. It is one person's word, and shows up as that. It never moves the final line,
  and it may take a right away but not give one, unless the reader asked for `early` ([§4](LOGS_AND_POSTGRES.md#4-freshness)).

**Which signers?** The reader starts from a point it already believes, or from genesis. For every change
of signers since then, the evidence has a *link*: a header by the old signers, and the path in the
authority state that names the new ones. Evidence grows with changes of signers, not with history.
One signer's evidence is about 5 KB, three signers' about 15 KB, plus a few KB of path (estimates).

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

These are not equal. `signed` is somebody's word about something that could be checked. `stood` says nobody
objected, which means nothing when nobody watched. The value a program gets always says what it rests on.

**A proof shows what its rules cover, and no more.** For a full claim the step includes admission: the
author's signature, and the author's right to write there, checked against the `authority` root in the
state. That root needs evidence of its own, by the same scheme. The ledger's present rules do less: they
check who signed a payment, but not who was allowed to put it in the log, and they pin the list of role
holders. That is enough for a vault, since no ledger rule asks who carried a payment. The rules hash says which.

### 4.4 Source: what the reader accepts

```ts
{ log, domain, rules: [hash], programs?: { results: [hash] },
  agreed: 'final' | { early: { k: 1, by: [key] } },
  valid: 'none' | { any: [...] } | { all: [...] },      // proof(system) | rerun(maxSteps) | signed(k, by) | stood(ms)
  maxAgeMs, start: point }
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

### 4.5 Answer

`{ source, point or evidence for a newer one, path, value, proof }`. Four kinds of question:

1. `get`: the value at a path, or that there is none.
2. `all`: a whole map or list, or a stretch of a list, with none missing. A follower gets only the changes;
   they must give the new root of that part. (Delegation views do this today.)
3. `outcome`: whether a given fact is in the history, and what the program made of it.
4. `compute`: a small pinned function over such rows. Evidence is `rerun` on the rows, `signed`, or later a
   proof that hides them ("over 18", "balance at least 20").

The kernel does the following, in this order, the same on every replica: find the source; check the
header, links and signatures; check valid evidence; refuse a point older than the one held; check age
against the fact's own time; check the path; check `used`. Work is metered, and there are limits on bytes
and steps. A failure refuses the fact with a clear code (`answer_old`, `answer_signers`, `answer_used`).
Big evidence is not carried twice: a fact can move the source's point, and later answers are only paths.

## 5. For developers

**A page** shows a number from a friend's page. `follow` keeps the source on this device only.

```js
const poll = await session.follow(friendLink, { agreed: 'final', valid: { any: [{ signed: 2, by: 'readers' }, 'rerun'] } });
poll.watch('topic/results/total', a => { total.textContent = a.value; note.textContent = `${a.atMs} · ${a.trust}`; });
```

**A reducer** in a shop's log accepts a receipt once. The declaration does the checking.

```js
export default {
  answers: { paid: { source: 'bank', path: p => `topic/payments/${p.payment}`, once: true } },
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
select namlu.log_ask('paid', 'value', 'app', $log, p_path => 'topic/payments/*', p_members => '[["ab12…"], ["cd34…"]]', p_k => 2, p_once => true);
select namlu.log_answer($question, $log, $evidence);
begin;
insert into bookings (id, paid) values ('b1', namlu.log_use($answer, $question, $log, p_match => '{"booking": "b1"}', p_for => 'b1'));
commit;
```

**Permissions, hiding who, and Postgres to a log**: see [Between a log and Namlu's Postgres](LOGS_AND_POSTGRES.md). A
permission becomes one path in a map that the kernel writes, with no proof system. Hiding *who* needs a hiding proof, but
no signature inside it. In the other direction a log can only take Namlu's signed word, or use a log Namlu orders.

Developers no longer meet certificates, coverage, profiles, projections, consent packets, view cuts,
committees or chunks. To publish something, a page writes it to a topic, or names an export.

## 6. What goes, what becomes small, what stays

| Today | Then | Lines that go |
|---|---|---|
| Page observations, RISC Zero page guest, its tools | `answer` with `rerun` or `signed`; an outbox message is a value in a topic | 2,675, 2,185 Rust, 683 tools |
| Exported view cuts, imports, chunking, quorum rotation | An `export/…` map at an early or final point | about 1,050 |
| Release observations, tracks, channel follower | A source and `watch` on an export | 1,747 (about 200 stay as a helper) |
| Finality certificate | Header, links and a path | about 540 of 790 |
| Continuation chains | Nothing | about 590 |
| Checkpoint claim by one admin | A header. The checkpoint format carries the tree | small. The format changes; reading v3 and v4 stays |
| Ledger `CertifiedExport` stack and proof backends | Nothing. Specs 01, 02, 03 and 06 lose the chapters | about 1,520, and some 300 Lean |
| Ledger import certificates, `ExecutionSignable`, their committee code | The same header as everywhere | about 140 |
| Namlu evidence codec and checks | Calls the shared check | about 340 of 442 |
| Tendriller observation code, verifier, panel | A page that checks an answer | about 470 of 668 |

About 12,000 lines go, and their tests. The new code is perhaps 3,500 with the tree (an estimate).

**Becomes a thin case**
- *Newcomer's start*: believe a point, load tree nodes as needed. **The default stays a start from a
  checkpoint, never a full replay.** `trust: 'none'` stays as `rerun` from genesis.
- *Vault posts*: a post is a claim waiting to become `stood`. The tip is the source's held point.
- *Copies of a page*: genesis names the parent's point, so a copy can show what it was made from.

**Stays different, and why**
- *Merging a fork back* moves people's signed commands, and the parent decides on each one again. It does
  not believe the fork's result. State trees only show what differs.
- *Key delivery* moves secrets. *Key certificates* are Namlu's word about a person, not a log's state.
- *Derivations and process proofs* are about one computation without a log. They may share the proof verifiers.
- *Effects on the outside world* wait for the log's own finality. They can cite an answer.
- *Following a log you may read* (Namlu's tables, peers) is replication. It needs no evidence.

## 7. What no evidence can do

- **A proof never shows agreement.** Signers can sign two valid histories, leave out a fact, choose the
  order, or go silent. Who can do that:

| Domain | Two histories | Leaving out, delaying |
|---|---|---|
| Author-ordered | A quorum of anchor signers | The same, and hosts that all hold a fact back |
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

  A JavaScript page still takes part in full. A mix is useful too: "these facts were allowed" proven, "and the
  program gave this" signed.
- **A fast proof may leak.** The fastest known system hides nothing from whoever gets the proof. For a
  private log it must be wrapped in one that hides, or not be used. Fast and hiding are two results.
- **A phone** checks a header and a path in milliseconds: a signature took under 1 ms in WebAssembly on a
  [laptop](PQC_AT_SCALE.md), several times that on a phone (not measured). It should not make proofs or watch claims.
- **An answer is about the past.** If the reader must know that something is *still* so, the source has to
  lock or use up the thing, as vault exits do. `maxAgeMs` only limits the loss.

## 8. Attacks and answers

| Attack | Answer | What remains |
|---|---|---|
| Signers sign a false state | Ask for `valid` too | With `valid: 'none'` the reader believes them. The value says so |
| Signers show two histories | Two headers with one height are proof. Anyone puts both into the reader's log; the kernel stops that source until an admin acts | What was believed before |
| An old, true answer is shown again | Not older than the held point; `maxAgeMs`; `once` | A reader who was away sees age, not that news is missing |
| A header dated far ahead, to shut out the true ones after it | Refused beyond 60 s after the reader's clock; final and early held apart | A minute |
| One receipt, two evidences, used twice | `used` names the path, not the bytes of the evidence | |
| Old signers' keys are stolen and used to write a new past | Start from the held point, not from genesis | A newcomer with only genesis. Links should carry a recent point |
| k members collude, or an admin admits devices of their own | Name the keys, or count people and not devices | k people who lie together |
| Nobody watched, so a false claim stood | A source with `stood` names who watches; the guard warns when a claim got no "checked" from any of them | A lazy watcher |
| A break in a proof system | It is a registry entry: an admin switches it off, or it is sealed off in advance by date. Agreement is still needed, so the attacker must own the signers too | Points already believed are listed as resting on it |
| The same for a large sum | `all: [proof, stood]`, or two unrelated systems | Slower |
| The source upgrades its rules or programs to something bad | `rules` and `programs` are pinned. A new one is refused until the reader adds it | The source stops until someone acts. Give notice first, as vaults do |
| A path that shows neighbours | Salted entries | Tree height shows size; headers show times and counts |
| The question itself shows interest | Ask off the log. Put only the answer in, in a private domain | Evidence names the source log and its signers |
| Hiding which log it was | The header's signatures would have to be inside a hiding proof: 76 s for one today | Not offered |
| A removed member shows an old root | `maxAgeMs`; early headers; the reader never goes back to an older one | A removal nobody told the reader about, for that age |
| A flood of heavy evidence | Metered by the author's quota; limits on steps and bytes; the cheap checks come first | |
| A reads B, B reads A, and each vouches for the other | A proof about B shows that B kept its own policy, not that B's sources were right | A reader takes on the policies of what it reads |
| The source withholds the tree nodes for a path | Signers only sign states they hold; members keep nodes; vaults have requests and a way out | Outsiders can be refused |
| Trust is withdrawn while answers are in use | Removing a source ends new answers and everything followed live (roles) at once. Values already used stay | Undo is the app's own business |

## 9. Stages (only 5 and 6 need proofs)

| Stage | What | Gain | Meets |
|---|---|---|---|
| 0 | Delete the ledger's `CertifiedExport` stack, then continuation chains | About 2,100 lines | `disputes` and `consensus` edit the same files and specs |
| 1 | The state tree, for pages and for the ledger. Checkpoints carry it; `stateBefore` is its root | Lazy opening, small checkpoints, paths, cheaper payments | `sequence-format`: `stateBefore`, its format name, and the promise that a batch without facts keeps the root. The feasibility study: the node layout |
| 2 | One header and links for both lanes, `early` included. The finality certificate goes. Paths as evidence in Namlu | Evidence in KB, not MB; permissions for Namlu | `sequence-format`, `answers`: the four needs in its document end here |
| 3 | `source` and `answer` in the kernel, on pages and in Namlu, with `signed`, `rerun`, `own` | Roles, releases, friends' numbers and receipts work one way. The old parts go one by one: observations, releases and tracks, Home roles last | `answers`: ship as it is, but do not extend its evidence format |
| 4 | The ledger's imports become answers, vault terms name a source, posts become `stood` | One certificate format | `disputes`: finish spec 07 first. Its `Claim`, steps and findings are kept |
| 5 | `proof` for the ledger, then for admission | Payouts without a wait | The feasibility study. `disputes` already has a place for a proven finding |
| 6 | Answers that hide the value or the person | "At least N", "some member", once | A hiding proof system |

**Settle early:** the node layout, salts and hash (STATE_TREE.md); that `at` and `authority` are *in* the root; the
claim, with (input, root after) steps; a format name on each.
**Tracks need care:** a page can hold a `track` rule from its creation. The relation stays until it is known that
no live page has one.

**Do not do yet:** more work on the RISC Zero page guest; proofs of JavaScript; hidden signatures;
a general language for policies. The ledger tried that one, and nobody used it.
**Not measured:** the tree on a phone (STATE_TREE.md, section 7), and how fast roles arrive over early points.

## 10. Open decisions

| Decision | Recommendation |
|---|---|
| Are sources pinned in the authority only, or also in a contract's data? | Both. Public vaults need the second |
| Does a program need `valid` evidence by default? | Pages: `signed` by 2 or `rerun`, else shown as "their word". Anything that moves money: no default, the author must choose |
| Who signs closes of an author-ordered page? | Its anchor signers who can read it. A blind host signs closes without a root |
| Which hash for the tree? | BLAKE3, SHA-256 everywhere else. If no proof system becomes usable, SHA-256 alone is good enough |
| Is every JSON member an entry, or only large ones? | Every one, if measuring allows it |
| Do we stop supporting old observation certificates? | Yes, with no converter. One template uses them; port it in stage 3 |
| Does the ledger's full claim include admission? | Later. The vault does not need it. The rules hash leaves room |
