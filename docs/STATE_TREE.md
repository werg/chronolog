# One state tree for every domain

Status: 2026-12-23. The tree is built and tested as a library of its own; nothing uses it yet, and storage (§3) and checkpoints (§4) are design. It is the first step of
[What one log can believe about another](PROVEN_LOGS.md), and useful without the rest: smaller checkpoints,
pages that open by loading only what they show, and short paths to single values. The layout is the joint
recommendation of this design and the study of fast proofs in chronolog-ledger.

**One implementation.** The tree is the Rust crate `rust/core/tree`, for the ledger, for pages (as WebAssembly) and for the circuits.
`packages/state-tree` has the rules once more in TypeScript, slow and plain, as the oracle of its tests; both read `vectors/tree-v1.json`.

**One entry point for whoever holds only some nodes.** `open_witness` takes a root and nodes as bytes, within limits on bytes and nodes, and refuses them
unless they make that root. After that, reading a path, showing that nothing is there and changing many entries work as on the whole tree. What
was not handed over is an answer, "missing", with the digest of the part. The proof of one path is the witness that opens one path. So checking
an answer, a judge who runs a step again, and a page that loads its state in parts all use the same code.

## 1. Two shapes

Every node is one hash step: standard BLAKE3 `keyed_hash` over 64 bytes, giving 32. Each use of a node has a key
of its own (written `K_…`), so no node can pass for one of another use. Any BLAKE3 library gives the same bytes.

| Node | 64 bytes |
|---|---|
| Inner node of a map or a list | left, right |
| Map leaf | hash of the key, digest of the value |
| `K_top`: closes each map and list | root of its tree, then kind, count and salt |
| `K_record`: a fixed record, such as a ledger account | the record |
| `K_value`: a plain value | salt in private domains, then the bytes (more steps when longer) |

**A map** places an entry by the hash of its key, one bit a level.
- A key is hashed with its kind (text, bytes, whole number), so `1` and `"1"` are two keys.
- A part of the tree with exactly one entry *is* that leaf; an empty part is a constant. So the shape depends only
  on the content, never on the order of changes.
- A path has about log2(n) + 1.3 steps of 32 bytes: under 1 KB among a million entries (computed). A key is
  missing if its path ends in an empty part or in another key's leaf.

**A list** holds digests by number, filled from the left, with a known constant for an empty part of each size.
Its depth follows from its length. Appending touches only the right edge.

`K_top` binds the count and tells a map, a list and a plain value apart. "How many?" is answered by that one node.

**Values.** An object is a map of its members, an array a list, and anything else a value in
canonical CBOR. A number that is no whole number, or too large for one, is a CBOR double of eight bytes, so nobody has to print numbers alike. There is no size limit below which an object stays whole: one rule, and a path
to one member shows no other. A string or byte value over 4 KB is a list of 4 KB pieces.

**`history`** is a list too, with one item for each batch that had facts: the root of its entries, as in the header, and the root of a list
of outcomes in the same order. An outcome is a small map: accepted or why not, author, topic, command, input. So one field can be shown
without the others. A list finds an entry by number, so whoever shows an outcome must know its place.

**The authority state** is a tree of the same kind. Its registers map onto maps and lists with two small changes, and the
kernel adds maps with what each key holds and where, so that a permission is a few short paths. See
[Between a log and Namlu's Postgres, §2](LOGS_AND_POSTGRES.md#2-permissions-as-paths).

**Private domains** put a salt into every value and every `K_top`. It comes from a key that every reader has and
from the entry's path. Without it, anyone shown a path could guess the neighbours: a "yes" or an amount is
easy to try out. The person who shows a value hands over its salt. The key does not change when a member
leaves, since that would rewrite the tree. A former reader can still guess neighbours in paths they are shown later.

The top map of a domain is listed in [PROVEN_LOGS.md §4.1](PROVEN_LOGS.md#41-one-state-tree-per-domain).

### How large a proof can get

**The size of a proof has a bound that follows from the request alone, whatever anybody keeps beside the places asked for.** Otherwise somebody could
crowd a place until the proof of an exit is too large to be accepted. It holds for reading, for showing that nothing is there, for setting and for
removing:

- A key is asked for by its hash, so a path through a map has at most 256 levels, however the neighbours' keys were chosen. A neighbour adds one
  digest a level (34 bytes) and never its key or its value.
- A path into a list has exactly as many levels as the count needs. Nobody can make it longer, except by adding items.
- A plain value is at most 4 KB in a proof. A longer text shows its digest and size (at most 58 bytes); whoever asks for the text gets it beside the proof.

| One request, everything included but the value itself | Bytes at most |
|---|---|
| A record or value in a list with 30 levels (a billion items) | 1,136 |
| The same with 32 levels | 1,204 |
| A key in a map, present or not, if its path has 30 levels | 1,270 |
| The same with 32 levels | 1,338 |
| The same if somebody tried 2^64 keys to crowd it (about 64 levels) | 2,426 |
| **A key in a map, the hard bound (256 levels)** | **8,954** |
| How many entries a map or list has | 58 more than the path to it |

**Each operation touches one path.** With `D` levels, reading, inserting, deleting or showing that nothing is there opens at most `D` inner nodes, the map itself, an entry
with its value, and for a deletion one entry beside it; inserting or deleting makes at most `D` + 3 new nodes. No keys that others chose make an operation walk along a row of entries,
as runs in `@chronolog/prolly` do.

**What a longer path costs an attacker.** To share `k` bits with a chosen key takes about 2^k hashes, so each further level costs twice as much, and one stored entry. It adds
34 bytes. Whoever tries 2^96 keys gets to about 96 levels.

An exit on a ledger inserts 3 rows and touches 9 more keys. The paths for all 12, in bytes, with shared nodes counted once and (in brackets) not:

| Levels | 12 keys | With 66 KiB of programs and 6.5 KiB for the exit itself |
|---|---|---|
| 30 | 12,388 (14,148) | 84.6 KiB (86.3) |
| 32 | 13,204 (14,964) | 85.4 KiB (87.1) |
| 96 | 39,316 (41,076) | 110.9 KiB (112.6) |
| 256, the hard bound | 104,596 (106,356) | 174.6 KiB (176.4) |

Even with every key three maps deep, all three crowded to the last bit, and twelve values of 4 KB, it is 433 KiB, less than 512 KiB. That counts one value for each key. A
ledger whose rows have several large fields must count them all, in a test of its own.

**Who keeps values small.** Two limits, and both are needed:

- *The tree.* A plain value in a node has at most 4 KB. Whoever builds the tree cuts a longer text into pieces, and every reader refuses a proof with a longer plain value. So a
  large value never makes a path to something else longer, and a path to the large value itself ends in 58 bytes.
- *The ledger.* A step that has to **read** a long text needs all its pieces, and the tree cannot help there. So the program's kernel refuses, when a row is *written*, any field over
  its limit. chronolog-ledger does this today: 4,096 bytes for an object's data, 16 resources an object. An account is a record of 64 bytes, which cannot grow at all. An exit
  may read only rows whose every field has such a limit, whoever writes them. Then nobody can make a row large that somebody else's exit has to show.

**No fixed depth for maps.** Two keys share a place only if their hashes agree in all 256 bits, which is as hard as breaking the hash. The tree has no smaller limit, and nobody
may add one. With 32 levels about 2^32 hashes would find a key in the place of a chosen victim, and about 2^17 keys would hold some pair. Then either the
victim is shut out, or one place holds a growing list. So a circuit of 30 or 32 levels can only be for a **list**, where the place is a number given out in order and nobody
chooses it. That fits a ledger: accounts are found by number (below). Where a proof needs a map (something not spent yet, say), it must take paths of any length up to 256.

**Using up the numbers of a list.** The tree sets no price, so the ledger has to:

- *Opening an account costs a deposit*, set by the ledger and paid by whoever opens it. Without one, 2^30 accounts take 12 days at 1,000 openings a second, and 2^32 take 50 (computed).
  They would also cost every replica 137 GB and 550 GB, at 64 bytes for the record and 64 for a node above it. Storage hurts long before the numbers run out, so the deposit should
  be set by that. chronolog-ledger has no such rule for numbered accounts yet.
- *A number is never used again.* A closed account leaves an empty record, and the count never goes down. Otherwise an old signature or an old proof could speak for the next owner. The
  tree allows taking away the last item, so this is a rule of the ledger as well. Closing gives back less than the deposit, since the place stays taken.
- *Running out must hurt newcomers only.* When a circuit's depth is used up, no account can be opened, but those that exist can pay and leave. So an exit must not need a new number: the
  rows it puts in (exit, receipt, request) go into maps by their hash, where there is always room.

So 512 KiB is always enough for 58 keys of maps, or for about 435 places in lists of 32 levels. A ledger's accounts are a list for this
reason too. `Limits::of` in the crate computes the bound, and whoever checks a request takes its limits from there. Nobody may refuse a proof within them.

**No such bound:** "all entries of a map" and "everything between A and B". They are as large as what others wrote. A
stretch of `n` items of a list has one: `n` items, and two digests a level beside them.

**Rule: a step that somebody must be able to show elsewhere reads single places only.** This is kept by what the program is given, not by care. In a checkable domain its state has `get`
and `edit` by path and nothing that lists or searches; asking for a whole map gives its digest and count. So a step
that lists is refused where it tries, on every machine alike, and never becomes part of a state. chronolog-ledger works like this already: a transaction names its accounts and objects beforehand, and listing a table is an error, both
when a checkable ledger runs a step itself and when somebody else runs it again. The reads of an ordinary page's reducer are not known beforehand. So no exit may rest on one.

A page (§3) holds neighbours' values, so an exit is proven by a witness and never by pages.

## 2. Which hash

**Recommendation: BLAKE3 for the tree, SHA-256 for everything else** (fact ids, the content store, signed
headers). The format name signed beside the root says which one a tree uses.

One 64-byte node, in ns (i7-1360P laptop under load, Node 24, best of 40 runs, range of two rounds). Standard
SHA-256 needs two steps for 64 bytes, because of its padding:

| | BLAKE3 | SHA-256, standard | SHA-256, first step alone |
|---|---|---|---|
| WebAssembly | 127 to 247 | 784 to 1,305 | 331 to 674 |
| WebAssembly, four nodes at once | 88 to 138 | 263 to 384 | 139 to 238 |
| Plain JavaScript, own code | 118 to 181 | not measured | 282 to 306 |
| Plain JavaScript, `@noble/hashes`, one call a node | 4,681 to 4,821 | 1,833 to 2,782 | |
| WebCrypto, one call a node | none | about 16,000 to 18,000 | |

- Proving one *step* of BLAKE3 was 1.6 to 3.9 times faster than one of SHA-256 in the proof study's runs (two busy
  machines). A node takes one step instead of two, so a node is about 3 to 8 times cheaper to prove.
- WebCrypto is no argument for SHA-256 here. A call costs far more than the hash.
- A page that only checks paths can use any library: 25 nodes take about 0.1 ms with noble. Building trees needs
  the WebAssembly module (§7).
- **Against it:** one more hash to trust. Whoever breaks *either* can forge something. BLAKE3 has fewer rounds
  and less study behind it than SHA-256.
- If the study ends without a usable proof system, SHA-256 with one hash to trust would be good enough.

## 3. Storage

A part of the tree makes one **page** in the content store, with small values inside it. A part goes into the page above it until that would pass
about 16 KB; then the largest parts get pages of their own. This follows from the content alone, and does not change the root. A page has
the *keys* of its entries, not only their hashes, or nobody could make the state from it again. A page's address is the digest of its own top node. So the tree that proves is also the tree that syncs: two
versions share every page that did not change, and two devices compare roots and descend where they differ.

- A store checks a page by hashing its nodes again. This is a new kind of address (`cas:tree1-…`), because it is not
  the hash of the page's bytes.
- In a private domain each page is encrypted by itself, under a name that only readers can compute. The host
  cannot check it. The reader does, after decrypting. The host sees which pages are read, and their sizes.
- **The host must still know which pages are in use**, or it would delete live ones or keep them all: it cannot read the links
  between encrypted pages. So each checkpoint brings a list of its pages' names *in the clear*: what is new and what
  fell away since the last one, and every so often the whole list. The list says no more than the host sees anyway. Readers
  check it too: a page that the tree needs and the list lacks makes the checkpoint invalid.
- **Pages travel in bundles.** Object stores charge by request, so the pages that one checkpoint changes are written as one
  object with an index, and read by range (today one write makes 10 to 17 objects, §7). A bundle is deleted when none of its pages is in use, and one that is mostly
  dead is written again. §7 has the numbers.

## 4. Checkpoints

Checkpoints v3 and v4 go in the same commit that brings this form, with their readers. A log has the tree from its first fact.

| | Today (v4) | Then |
|---|---|---|
| Root | SHA-256 of the header, with all small topics inside | Root of the tree, in a signed header |
| Who signs | Any one owner or admin | The domain's finality signers; where these cannot read, an owner's or admin's device beside them |
| Public domain | Topics of 8 KB and more are one node each | Pages |
| Private domain | One encrypted block, read whole | Encrypted pages, read as needed |
| Next checkpoint | Every changed topic whole; a private one whole | Changed pages only |
| One value | Load the topic | A path |

- The default stays: a device starts from a checkpoint and does not replay history.
- Programs and files a domain needs travel beside the tree, as now. So does what a device needs to go on
  with the signers' statements: it can differ between devices, so it must not be in the root.

## 5. What a page author or an agent notices

| Limit | What they notice | What they do |
|---|---|---|
| **Maps have no order** | Nothing in reducers and queries: they see the same objects as today. Only questions *about a log from outside*, and loading part of a topic. "All payments in June", "names from A to C" or "the newest 20" of a map cannot be shown to be complete | Declare an export, below. Or take the whole map. Asked anyway, the answer is an error that says so: `ANSWER_NO_ORDER: payments is a map. Ask for all of it, or export it by a field` |
| **A database in a page is one value** | Chat, notes, inventory and sessions keep their rows in SQLite, and their state is only the database's root hash. A path ends there: no message can be shown by a path | Declare an export from a query, below. The database's own nodes stay as they are |
| Taking from the front of a list, or inserting, renumbers the rest | `posts.slice(-300)`, as on the Commons wall: every write changes every page of that topic (109 KB instead of 21 KB, §7). No error | Append, or use an object keyed by id. The development tools warn when a long array keeps being renumbered |
| The kernel looks for what changed | Nothing on small pages. A topic of many MB makes the moments when a root is needed slower, not each write | Split large topics, as today |
| A reducer still gets the whole topic | Lazy loading helps views that read by path. The first write to a topic loads all of it | Keep hot and old data in separate topics |
| Values over 4 KB are cut up | Nothing | |
| The count is visible | Whoever gets a path learns how many entries that map or list has | Do not show a path into a map whose size is a secret; publish an export |
| The tree is a WebAssembly module | 138 KB (46 KB compressed) where trees are made, 63 KB (21 KB) for a page that only checks paths | Such a page imports `@chronolog/state-tree/check` |

**Exports give order back.** An author names them next to the program. The kernel fills them whenever it makes a
root, from the topic's state or from one of the program's own queries, so no reducer code is needed:

```js
export default {
  exports: {
    paymentsByMonth: { from: 'payments', by: 'month', fields: ['to', 'amount'] },   // a map of months, each a map
    newestPosts:     { from: 'posts', order: 'atMs', last: 100, fields: ['title'] }, // a list, in order
    release:         { query: 'latestRelease', by: 'channel' }                      // from a topic that keeps a database
  },
  reduce(state, tx, ctx) { /* … */ }
};
```

- `by` answers "all of June": a whole inner map, provably complete. `order` answers "the newest 20": a stretch
  of a list.
- `fields` picks what outsiders see. A path into an export shows nothing of the topic behind it.
- An `order` export is rewritten from the first changed place on, so it has a limit (10,000 rows proposed).
- An export has to exist before the question. A question nobody planned for gets the whole map or the error.
- A `query` export runs that query once for each root that somebody signs. It has a limit on rows, as an `order` export does.
- That the rows are the right ones is part of what the rules say, so it is as *valid* as the root is.

Tables in a Space, SQLite in a page and the authority's own queries are not affected. They keep their indexes.

## 6. Attacks

| Attack | Answer |
|---|---|
| Keys chosen so that their hashes share a long start, to make paths long | Two such keys of one's own with 64 bits in common take about 2^32 hashes, so this will happen. It makes paths to those two entries dear and nothing else, up to the bound in §1. **The format must not cap the depth** below 256: the root is made after facts are accepted, so a refused entry would leave the domain without a root. Nor may a ledger refuse deep entries by rules of its own: then anybody could shut out a chosen key for 2^32 hashes and a limit of 32 |
| Crowding somebody's place until the proof of their exit is too large | The bound in §1 follows from the request alone. Tested with the worst neighbours there could be at every one of 256 levels, for reading, setting and removing, and with keys really ground |
| A branch shown as a leaf, a record as a digest, a list as a map | Every use has its own key, and `K_top` names the kind |
| A tree with a one-entry part not written as a leaf, so two roots fit one state | Readers refuse such a branch, and signers build the tree themselves |
| Rows left out of "all" | All pages of the part must give its root, and the count must fit |
| A path for another topic or log | The path names every key from the top. The header names log and domain |
| A key that contains a separator (`p1/note`), to reach inside another entry | Paths are lists of keys. Nothing splits a string, and a step that is not text, bytes or a whole number is refused |
| A host returns a wrong page | The address does not match |
| Guessing neighbours | Salts, except by former readers |

## 7. Measured

**Time** (2026-12-23, AMD Ryzen 5 8645HS, one thread, load 4 to 8 from other work; median of 7 to 9 rounds, fastest in brackets). Other work kept the processor near 100 °C, so
waiting did not cool it. A fixed piece of work before and after each round showed its real speed instead: the clock was 4.2 to 4.6 GHz after the rounds that count, and 3 of
36 in which it fell to about 1 GHz or less are left out. The state is a map of 100,000 small objects, 1.14 million nodes. **No phone was measured.** WebKit would not start on that machine. On a laptop
with a load of 70, an earlier build took 1.05 to 1.6 times as long there as in Chromium beside it, and less to start (fastest runs).

| In ms | Native | Node 24 | Chromium | Firefox |
|---|---|---|---|---|
| Build the state | 249 (238) | 513 (489) | 485 (462) | 508 (484) |
| Change 1 entry | 0.0041 (0.0040) | 0.011 (0.009) | 0.012 (0.011) | 0.010 (0.010) |
| Change 100 | 0.15 (0.14) | 0.41 (0.39) | 0.53 (0.50) | 0.34 (0.32) |
| Change 10,000 | 32 (31) | 53 (51) | 68 (63) | 49 (46) |
| Open a witness for 5,000 changes, 1.4 MB | 5.9 (5.8) | 16 (13) | 15 (12) | 15 (13) |
| Open it and make the 5,000 changes | 25 (22) | 44 (41) | 51 (49) | 42 (38) |
| Check the path to one value | 0.0045 (0.0043) | 0.011 (0.010) | 0.012 (0.012) | 0.012 (0.012) |
| Find one change among 100,000 objects in JavaScript, and make it | | 44 (41) | 37 (36) | 22 (21) |
| Start the whole module | | 10 (9.9) | 7.3 (7.1) | 5.0 (4.7) |
| Start the module that only checks | | 4.4 (4.2) | 3.0 (3.0) | 2.1 (1.9) |

| A ledger's list of 1,000,000 accounts, native, in ms | |
|---|---|
| Build | 113 (108) |
| Change 1, 100, 10,000 accounts | 0.0023 (0.0022), 0.076 (0.072), 7.8 (7.5) |

- The witness for 5,000 changed entries is 1.4 MB and has 63,836 hashes. A judge in QuickJS took 15 to 19 s for one of that size with 24,000 hashes (on another, loaded machine). So
  the tree must be a builtin of the host there, not JavaScript.
- Start-up is from the text in the bundle to the first call, compiled each time.
- In JavaScript, encoding the values is part of each figure.
- One path to a value among 100,000 objects is 759 bytes.

**Size** (Tendriller's templates and test pages, filled by their own programs with invented content; no user's page). In bytes, compressed in brackets. The state is what
the tree covers, content is the databases' own nodes:

| | State today | As pages of 16 KB | New pages after one write | Content | New content after one write |
|---|---|---|---|---|---|
| Chat, 300 messages | 6,558 (3,556) | 1 page, 575 (331) | the same | 359 nodes, 1.46 MB (700 KB) | 11 nodes, 38 KB (14 KB) |
| Notes, 200 | 6,542 (3,553) | 1 page, 551 (318) | the same | 239 nodes, 972 KB (455 KB) | 9 nodes, 30 KB (9 KB) |
| Inventory, 200 bins | 7,090 (3,882) | 1 page, 1,039 (551) | the same | 1,239 nodes, 5.1 MB (2.6 MB) | 16 nodes, 58 KB (26 KB) |
| Wall, 300 posts in a list | 99,521 | 9 pages, 109 KB (29 KB) | all 9 | none | none |
| The same posts as an object by id | | 11 pages, 129 KB (31 KB) | 2 pages, 21 KB (5 KB) | none | none |

The state today is the checkpoint's header with its topics; it also has what a device needs to go on with the signers' statements, which the pages do not have.

- **For pages with a database the tree itself saves little.** What saves is that each node is encrypted by itself. Today a *private* chat of 300 messages is one block of about
  700 KB, written and read whole (computed from the parts). Then a write adds about 15 KB.
- **The tree is no smaller than the plain state**: 17 % larger for the wall. It wins by what does not change. So an extra rule that keeps small objects whole is not worth it.
- **Objects and requests:** one write makes 10 to 17 objects if each page and node is one, and one object as a bundle. So bundles stay.
- The databases reach many more nodes than their rows need (5 MB for 200 bins). Whether old nodes are kept alive there was not looked into.
