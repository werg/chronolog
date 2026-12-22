# One state tree for every domain

Status: design, 2026-12-22. Nothing here is built. It is the first step of
[What one log can believe about another](PROVEN_LOGS.md), and useful without the rest: smaller checkpoints,
pages that open by loading only what they show, and short paths to single values. The layout is the joint
recommendation of this design and the study of fast proofs in chronolog-ledger.

**One implementation.** The tree is the Rust crate `rust/core/tree`, for the ledger, for pages (as WebAssembly) and for the circuits. It is not used by
anything yet. `packages/state-tree` has the rules once more in TypeScript, slow and plain, as the oracle of its tests; both read `vectors/tree-v1.json`.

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

**Values.** An object is a map of its members, an array a list, and anything else a value in the kernel's
present canonical encoding. There is no size limit below which an object stays whole: one rule, and a path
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
  our own loop, in JavaScript or WebAssembly.
- **Against it:** one more hash to trust. Whoever breaks *either* can forge something. BLAKE3 has fewer rounds
  and less study behind it than SHA-256.
- If the study ends without a usable proof system, SHA-256 with one hash to trust would be good enough.

## 3. Storage

A few levels make one **page** in the content store, with small values beside the digests. Six levels are 64
digests, eight are 256. How many is a question of storage only: it does not change the root. A page's address is the
digest of its own top node. So the tree that proves is also the tree that syncs: two
versions share every page that did not change, and two devices compare roots and descend where they differ.

- A store checks a page by hashing its nodes again: 63 steps for six levels. This is a new kind of address (`cas:tree1-…`), because it is not
  the hash of the page's bytes.
- In a private domain each page is encrypted by itself, under a name that only readers can compute. The host
  cannot check it. The reader does, after decrypting. The host sees which pages are read, and their sizes.
- **The host must still know which pages are in use**, or it would delete live ones or keep them all: it cannot read the links
  between encrypted pages. So each checkpoint brings a list of its pages' names *in the clear*: what is new and what
  fell away since the last one, and every so often the whole list. The list says no more than the host sees anyway. Readers
  check it too: a page that the tree needs and the list lacks makes the checkpoint invalid.
- **Pages travel in bundles.** Object stores charge by request, so the pages that one checkpoint changes are written as one
  object with an index, and read by range. A bundle is deleted when none of its pages is in use, and one that is mostly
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
| Inserting in the middle of a list renumbers the rest | A long array that gets entries at the front makes checkpoints larger and slower. No error | Append, or use an object keyed by id. The development tools warn when an array over 1,000 entries keeps being renumbered |
| The kernel looks for what changed | Nothing on small pages. A topic of many MB makes the moments when a root is needed slower, not each write | Split large topics, as today |
| A reducer still gets the whole topic | Lazy loading helps views that read by path. The first write to a topic loads all of it | Keep hot and old data in separate topics |
| Values over 4 KB are cut up | Nothing | |
| The count is visible | Whoever gets a path learns how many entries that map or list has | Do not show a path into a map whose size is a secret; publish an export |
| Our own hash loop | A few KB more to download where nodes are made in bulk | |

**Exports give order back.** An author names them next to the program. The kernel fills them whenever it makes a
root, from the topic's state, so no reducer code is needed:

```js
export default {
  exports: {
    paymentsByMonth: { from: 'payments', by: 'month', fields: ['to', 'amount'] },   // a map of months, each a map
    newestPosts:     { from: 'posts', order: 'atMs', last: 100, fields: ['title'] } // a list, in order
  },
  reduce(state, tx, ctx) { /* … */ }
};
```

- `by` answers "all of June": a whole inner map, provably complete. `order` answers "the newest 20": a stretch
  of a list.
- `fields` picks what outsiders see. A path into an export shows nothing of the topic behind it.
- An `order` export is rewritten from the first changed place on, so it has a limit (10,000 rows proposed).
- An export has to exist before the question. A question nobody planned for gets the whole map or the error.
- That the rows are the right ones is part of what the rules say, so it is as *valid* as the root is.

Tables in a Space, SQLite in a page and the authority's own queries are not affected. They keep their indexes.

## 6. Attacks

| Attack | Answer |
|---|---|
| Keys chosen so that their hashes share a long start, to make paths long | Two such keys of one's own with 64 bits in common take about 2^32 hashes, so this will happen. It makes paths to those two entries dear and nothing else. **The format must not cap the depth** below 256: the root is made after facts are accepted, so a refused entry would leave the domain without a root. A ledger may refuse deep entries by its own rules, before it accepts a payment |
| A branch shown as a leaf, a record as a digest, a list as a map | Every use has its own key, and `K_top` names the kind |
| A tree with a one-entry part not written as a leaf, so two roots fit one state | Readers refuse such a branch, and signers build the tree themselves |
| Rows left out of "all" | All pages of the part must give its root, and the count must fit |
| A path for another topic or log | The path names every key from the top. The header names log and domain |
| A key that contains a separator (`p1/note`), to reach inside another entry | Paths are lists of keys. Nothing splits a string, and a step that is not text, bytes or a whole number is refused |
| A host returns a wrong page | The address does not match |
| Guessing neighbours | Salts, except by former readers |

## 7. To measure before building

- Time and memory to build the tree of a large state, and to find what changed, on a phone. From the figures
  above, 100,000 entries at about four steps each would take 0.04 to 0.1 s of hashing on the laptop, without
  encoding and comparing.
- Sizes of real checkpoints of Tendriller pages, before and after. Many tiny members cost 32 bytes each and more.
- How many objects and requests a checkpoint takes, with an object a page and with bundles.
- If that is too much for small objects, keep objects under a fixed size whole. That is one more rule, and it
  makes a path show the small object's other members.
