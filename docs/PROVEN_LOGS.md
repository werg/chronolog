# What one log can believe about another

Status: 2026-12-24. **Two parts of this design are built, and have pages of their own that say how they work:** the state of every domain is one tree
([STATE_TREE](STATE_TREE.md)), and an entry shows rows of another log under a root that its signers signed ([Going by another log](SHOWN.md)). Build from those.
This page has the reasons, and what is not built: evidence that a root also follows by the log's rules (§4.3), one chain of headers for all domains of a log (§4.2), and
proofs. They fit in later as one more kind of word. What can be proven, and how fast, is a separate study in chronolog-ledger. What reviews found is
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

A dozen ways for one log to use what another says, each with its own evidence, followers and limits. Pages, exported lists of roles, release tracks, finality certificates and
copies of facts that were run again each had one. Rows shown under a signed root took the place of all of these. The ledger's imports and vaults, and Namlu's answers, still have forms of their own.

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
| Home gives and takes page roles | **Seconds**, above all when taking away | Shows the powers | Final where the voters are there, early where they aren't | Seconds | Many |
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
| `write` | By topic: id of the last accepted write, 32 bytes |
| `results` | By topic: the results it keeps, by their numbers |
| `history` | What came of every entry: `list`, the root of a list of its own, and `edge`, what its next item needs ([State tree §1](STATE_TREE.md#1-two-shapes)) |
| `last` | By author: the last accepted write |
| `deadlines` | By topic: the times its programs named ([deadlines](FINALITY.md#deadlines)), those long past left out. Absent while no topic has one |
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

For one topic with a private state the `proof` kind is built ([PRIVATE_STATE.md](PRIVATE_STATE.md#from-one-root-to-another)), without admission.

These are not equal: `stood` means nothing when nobody watched. The value a program gets always says what it rests on.

**A proof shows what its rules cover, and no more.** For a full claim the step includes admission: the author's signature
and right to write there, checked against the `authority` root in the state, which needs evidence of its own. The
ledger's present rules check who signed a payment, not who was allowed to put it in the log. That is enough for a
vault. The rules hash says which.

### 4.4 Source: what the reader accepts

Built, with signatures as the evidence: [Going by another log](SHOWN.md) §4. A page keeps its sources in its authority or in the domain that reads them. **On a public ledger the
authority is not enough,** since anyone may open a vault to their own L2, and the ledger's admins cannot approve each one. There a source belongs in the contract's own data (a vault's
terms), which change by its own rules and with notice. That part isn't built.

With §4.3 a source's rule would also say which evidence of validity it asks for.

### 4.5 Answer

Built for the value at a path, or that nothing stands there: [Going by another log](SHOWN.md) §5. Not built: a small pinned function over such rows, whose evidence is a
run on the rows, signatures, or later a proof that hides them ("over 18", "balance at least 20").

## 5. For developers

Pages, programs and releases: [Going by another log](SHOWN.md) §1 to §3, with an example of each. Permissions, hiding who, and what a log can take from Postgres: [Between a log and Namlu's
Postgres](LOGS_AND_POSTGRES.md).

## 6. What still goes, what becomes small, what stays

| Today | Then | Lines that go |
|---|---|---|
| Continuation chains | Nothing | about 590 |
| Ledger `CertifiedExport` stack and proof backends | Nothing. Specs 01, 02, 03 and 06 lose the chapters | about 1,520, and some 300 Lean |
| Ledger import certificates, `ExecutionSignable`, their committee code | The same header as everywhere | about 140 |
| Namlu evidence codec and checks | Calls the shared check | about 340 of 442 |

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
| Authority (the program of rights and the fold's checks), admission, history, headers | Good second target: one fixed program that **every** log uses | `signed`, `rerun` |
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

| Stage | What | |
|---|---|---|
| 0 | Delete the ledger's `CertifiedExport` stack, then continuation chains | Built |
| 1 | The state tree, one Rust crate for pages, ledger and proofs | Built |
| 2 | Steps from one list of signers to the next, and roots that are votes. One chain of headers for all domains | The first two are built |
| 3 | A log keeps what it goes by, and is shown rows of others: roles, releases, numbers and receipts work one way | Built on pages |
| 4 | The ledger's imports become shown rows, vault terms name a source, a post counts once no question went unanswered | Open |
| 5 | Proofs for the ledger, then for admission: payouts without a wait | Open |
| 6 | Answers that hide the value or the person: "at least N", "some member", once | Open |

**Do not do yet:** proofs of JavaScript; hidden signatures; a general language for policies (nobody used the ledger's).

## 10. Decided on 2026-12-22

- Sources are pinned in the authority and also in a contract's own data. Public vaults need the second.
- Pages accept a root signed by one owner or admin by default, shown as "their word". For anything that moves money there is no default: the author must choose.
- The tree uses BLAKE3, everything else SHA-256, unless the study ends without a usable proof system.
- Every JSON member is an entry of its own. Measured, and no reason found against it.
- The ledger's full claim includes admission later. The vault does not need it, and the rules hash leaves room.
