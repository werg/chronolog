# One state tree for every domain

Status: 2026-12-23. The state of every domain is such a tree: its root is what checkpoints name, and its parts are what devices store and load (§3, §4). The exports in §5 are built (`config.exports` of a binding). It is the first step of
[What one log can believe about another](PROVEN_LOGS.md), and useful without the rest: smaller checkpoints,
pages that open by loading only what they show, and short paths to single values. The layout is the joint
recommendation of this design and the study of fast proofs in chronolog-ledger.

**One implementation.** The tree is the Rust crate `rust/core/tree`, for the ledger, for pages (as WebAssembly) and for the circuits.
`packages/state-tree` has the rules once more in TypeScript, slow and plain, as the oracle of its tests; both read `vectors/tree-v1.json`.
[§8](#8-the-format-byte-by-byte) has everything that one needs to write another.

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
| `K_top`: closes each map, list and long text | root of its tree, then kind, count and zeros |
| `K_record`: a fixed record, such as a ledger account | the record |
| `K_salt`, `K_blind`: only in private domains, over whatever stands at a place | secret, digest; then salt, digest |
| `K_value`: a plain value | its bytes (more steps when longer) |

**A map** places an entry by the hash of its key, one bit a level.
- A key is hashed with its kind (text, bytes, whole number), so `1` and `"1"` are two keys.
- **The key of an amount** has a kind of its own (4) before that, and the key of a map of amounts another (5). Under the one stands only a whole number that isn't below zero, under the other only a map with such
  keys. An amount is a path's last step, and from the first map of amounts on there are no other keys on the way. So a path says by itself whether it leads to an amount, or can have some below it. In an entry
  such a step is the list `[4, key]` or `[5, key]`. A value that is written as a whole has none in it: each amount is written by itself.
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

**`history`** is a list with one item for each entry that folded, in the order of the fold, those included that the program or a guest's limit refused. Not in it: what the signers refused as
late, what was withdrawn, and any further sealing of an entry that is there already. A device may never have received those, so two honest
ones would have two roots.

- An item is the root of a small map: `id`, the entry's, and `parts`, what came of each of its commands: `answer`, or `refused` with why (and `at`, where a program below refused), or `unfinished`. So one field can be shown
  without the others. Who signed the entry, its topics, commands and input aren't said again: the id stands for them, and [the entry's own parts](ENTRY_FORMAT.md) show each of
  them under it. A list finds an item by its number, so whoever shows an outcome must know its place.
- Whoever goes on with the list needs only its right edge, one digest a level. The state holds that beside the list's root, 100 to 700 bytes, and not the items. Payer and payee
  keep the path of their own entry; whoever has the entries can make any path.
- In a private domain a key made of the entry's own seed hides the places of an item, and not the group's key. So the list is the same on a device that folded an entry when it
  came as on one that folds it years and many keys later.
- A path stays good under later closed roots only in a domain without `withdraw`. A path from an early root is good for that root alone, because an entry with an earlier date
  moves all items behind it.

**The topics of a [batch program](BATCH_PROGRAMS.md)** stand under a member of their own, `tree`, nested hierarchically by `/`-separated topic segments, with each leaf topic's own tree stored under the empty-string key `""` (alongside any sub-topic children) and empty intermediate directories pruned canonically. The others stand under `topic`, and no topic under both.

- The digest of the member `tree` is the root of a tree that has these topics and nothing else, and any prefix `tree / seg_1 / ... / seg_k` (such as `book`) has a single **branch root** covering that topic and everything below it, independent of sibling topics outside the branch (`proveBranch`). Modelled in `specs/tla/BranchRoots.tla`.
- Topic names may be up to 512 UTF-8 bytes so multi-layer sub-program paths fit cleanly.
- Nobody but the program's module looks into such a topic. Only the module knows which content its rows name; a value that looks like the name of content is none by itself.
- When a topic goes over from one kind of program to the other, one step takes it out of the one member and puts it into the other.

**The authority state** is a tree of the same kind. Its registers stand in maps and lists. Beside them the
kernel keeps a seat for each person and a row for each audience, so that a permission is three short paths. See
[Rights that others can check](AUTHORITY_MODEL.md#210-rights-that-others-can-check).

**Private domains.** Without more, anyone shown a path could guess the neighbours: a "yes" or an amount is easy to try out. So in a private state every *place* (the
root itself, each member of a map, each item of a list) holds a **blind** node over what stands there, be it a value, a record, a map, a list or a long text:

- `salt = K_SALT(secret of the place ‖ digest)`, and `blind = K_BLIND(salt ‖ digest)`.
- Each place has two keys. Its **secret** makes its salt and leads nowhere else. Its **inside**, if a map or list stands there, gives both keys of each place in it:
  `K_SECRET(inside ‖ place or number)` and `K_INSIDE(inside ‖ place or number)`. Those of the root come from a key that every reader has, the **state key**.
- **When a member leaves, the state gets a new state key,** and what is written from then on is written under that. Everything else keeps the blind it has (§8.6). To blind it all anew would change the root
  without a transaction, and a vault that another log checks would have to close for it.

Everything below a blind is built as in a public state, so a public and a private tree have the same kinds of nodes, and only the places differ. Whoever shows a value
shows its salt with it. A private state never passes for a public one or the reverse: the one's root is a `K_BLIND` node, the other's never.

What this hides, and what it does not:

| Who | Learns |
|---|---|
| Someone shown a path | Of the parts beside it: digests that nobody can try guesses on. Of the maps and lists on the way: how many entries they have |
| Someone shown a value once, and later only its neighbour | Nothing about a new value there, since the salt changes with the content. They recognise the value if exactly it comes back |
| Someone who sees two roots with paths | Which of the parts beside changed, and which went back to what they were before. A root that follows from the content alone cannot avoid it |
| Someone shown that a key is **not** there | Often the **neighbour's place**, the hash of its key. It has no secret in it, so keys that can be guessed (names, addresses, small numbers) are found by trying. See below |
| Someone shown a long text without its bytes, by count and digest | Enough to try a guess at the whole text. Whoever gets the path to it may read the text, so this is accepted |
| Someone given both keys of a place | All that is written there **under that state key**, now and later, and nothing beside it. So they are for those who may read that place until the key changes. Anyone else gets a witness, which shows one state |
| Someone given only the secret of a place | Enough to try guesses at what is written there **under that state key**, now and later. For a map or list that says no more than whether it is empty or came back, since what is in it stays blinded. For a value it is not nothing |
| A former reader | See below |

**What somebody who was put out can still learn.** They keep what they have read, and the state keys they had. If they are shown paths later:

- What was written under the new key is closed to them, as to any stranger.
- What was **not** written since then stands as it stood. They know it, can tell that it has not changed, and can go on trying guesses at it if they never read it. A place opens to nobody new by this, but it closes only when it is
  written again. Setting it to what it already is counts as that, so a group can close a place on purpose.
- The new key begins with the first **batch** that names it, not with the moment of the removal. Batches in between are written under the old key, and the former member can try guesses at what those wrote.
- They see how many entries the maps and lists on a path have, as everybody does who is shown one.

Newcomers get every state key a state has had, and read all of it.

**"Not there" shows a neighbour.** The path to a missing key ends in another key's leaf or in an empty part, and a checker who can compute the place of "bob" can
compute that of "alice". Putting a key in and taking one away open neighbours too. So a private state gives such a witness only to a caller who says that neighbours may be shown (§8.8).
Do not ask outsiders to check that something is missing from a private map whose keys are a secret; publish an export, or a list.
(What would hide it is a place that only readers can compute and anyone can check, a verifiable random function, as key directories have. It costs an
operation on an elliptic curve for each key put in or checked, hundreds of times a hash (not measured here), and is one more thing to trust. Not taken.)

**A judge who runs one private step again need not become a reader.** The step needs the secret of each place it goes through or sets, and the inside only where it puts in a whole
map or list, whose content the judge sees anyway. A reader makes these *keys of the edit* and hands them over. But the judge can check them only in part (§8.8): **if the root
comes out different, that speaks against a signer only if the signer stands behind the keys**, for instance by having signed their hash with the step. Otherwise anybody could hand over a wrong key and make an honest signer look like a liar.

The top map of a domain is listed in [PROVEN_LOGS.md §4.1](PROVEN_LOGS.md#41-one-state-tree-per-domain).

### How large a proof can get

**The size of a proof has a bound that follows from the request alone, whatever anybody keeps beside the places asked for.** Otherwise somebody could
crowd a place until the proof of an exit is too large to be accepted. It holds for reading, for showing that nothing is there, for setting and for
removing:

- A key is asked for by its hash, so a path through a map has at most 256 levels, however the neighbours' keys were chosen. A neighbour adds one
  digest a level (34 bytes), and at the end of the path at most its place and one digest more. Its value is never in it.
- A path into a list has exactly as many levels as the count needs. Nobody can make it longer, except by adding items.
- A plain value is at most 4 KB in a proof. A longer text shows its digest and size (at most 73 bytes); whoever asks for the text gets it beside the proof.

`Limits::of` in the crate has the formula (§8.7), one for private and public states. In a public one a proof is 32 bytes shorter for each place it opens.

| One request in a private state, everything included but a plain value itself | Bytes at most |
|---|---|
| A record or value in a list with 30 levels (a billion items) | 1,159 |
| The same with 32 levels | 1,227 |
| A key in a map, present or not, if its path has 30 levels | 1,225 |
| The same with 32 levels | 1,293 |
| The same if somebody tried 2^64 keys to crowd it (about 64 levels) | 2,381 |
| **A key in a map, the hard bound (256 levels)** | **8,909** |
| How many entries a map or list has | 74 more than the path to it |

**Each operation touches one path.** With `D` levels, reading, inserting, deleting or showing that nothing is there opens at most `D` inner nodes, the map itself, an entry
with its value, and for a deletion one part beside it; inserting or deleting makes at most `D` + 3 new nodes, and in a private state a blind for each place on the way. No keys that others chose make an operation walk along a row of entries,
as runs in `@chronolog/prolly` do.

**What a longer path costs an attacker.** To share `k` bits with a chosen key takes about 2^k hashes, so each further level costs twice as much, and one stored entry. It adds
34 bytes. Whoever tries 2^96 keys gets to about 96 levels.

An exit on a ledger inserts 3 rows and touches 9 more keys. The paths for all 12, in bytes, with shared nodes counted once and (in brackets) not:

| Levels | 12 keys | With 66 KiB of programs and 6.5 KiB for the exit itself |
|---|---|---|
| 30 | 12,753 (14,689) | 85.0 KiB (86.8) |
| 32 | 13,569 (15,505) | 85.8 KiB (87.6) |
| 96 | 39,681 (41,617) | 111.3 KiB (113.1) |
| 256, the hard bound | 104,961 (106,897) | 175.0 KiB (176.9) |

Even with every key three maps deep, all three crowded to the last bit, and twelve values of 4 KB, it is 432 KiB, less than 512 KiB. That counts one value for each key. A
ledger whose rows have several large fields must count them all, in a test of its own.

**Who keeps values small.** Two limits, and both are needed:

- *The tree.* A plain value in a node has at most 4 KB. Whoever builds the tree cuts a longer text into pieces, and every reader refuses a proof with a longer plain value. So a
  large value never makes a path to something else longer, and a path to the large value itself ends in 73 bytes.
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

So 512 KiB is always enough for 58 keys of maps, or for about 427 places in lists of 32 levels. A ledger's accounts are a list for this
reason too. Whoever checks a request takes its limits from `Limits::of`. Nobody may refuse a proof within them.

**No such bound:** "all entries of a map" and "everything between A and B". They are as large as what others wrote. A
stretch of `n` items of a list has one: `n` items, and two digests a level beside them.

**Rule: a step that somebody must be able to show elsewhere reads single places only.** A batch program may list too, since each name it hears is paid with the evidence for it ([BATCH_PROGRAMS.md](BATCH_PROGRAMS.md#the-words)). Elsewhere this is kept by what the program is given, not by care. In a checkable domain its state has `get`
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

A state lies in the content store in **parts** of a few KB, and a device loads those it looks into. A part is one piece of the tree, written out down to where the next
parts begin. It has the *keys* of its entries, not only their hashes, or nobody could make the state from it again. `rust/core/tree/src/nodes.rs` has the form.

- **Where it is cut follows from the content.** From below, a piece of at most 4,096 bytes becomes a part where the next piece above has more; then the same again with
  links in its place. Level and size are counted within one map or list: whatever stands in an entry or an item is of level 0 there. In any map, a value of more than 1,024 bytes
  that itself holds a map or a list is a part of its own, so a device finds the names of all topics close together, without having loaded the large ones. A link tells
  the level and size of what lies behind it, and in the level's bit 0x80 whether a map or a list stands there. So the cut can be found again without loading any further.
  It looks only at the content and never at where it stands, so the same content has the same parts everywhere. A reader refuses a part that is cut in any other way:
  everybody loads the same parts, whoever served them. **No root depends on the cut.**
- **A part has two names.** The tree calls it by its digest, and the store by the SHA-256 of its bytes, like any content. `state-node.ts` keeps the store's names of the
  parts below beside the bytes. So the service follows them as links of content, and knows what is still needed. Two versions of a state share every part that did not change.
- **A part also leads to the content that its own values name,** such as a file: to all of it and to nothing else, or it is a wrong part. So whoever keeps a state's top part keeps
  what the state needs, and no list of it stands anywhere else. A reference is a text, or an object with at most 16 plain fields and 1,024 characters in them. Such an object is
  never cut in two. When content is withdrawn, the parts that lead to it go from the service with it, and the rest of the state waits for the next one.
- **Who checks:** the store, that the bytes are those of the name asked for. The reader, that the digests made from them lead to the one above. A part that fails is
  fetched once more from elsewhere. It is a bad copy, and never says anything about an entry.
- **In a private domain** each part is sealed by itself, under a key that follows from the group's key, the part's digest and where its content lies. Content that a program wrote
  there lies at the service as a sealed copy, and only inside the part it says which copy belongs to which name: before the part's bytes stands how many names there are (2 bytes,
  the lower one first), and for each, in order, which of the part's contents is its copy (1 byte). Two names may have one copy. The host sees how many parts and copies there are, how large
  they are, which one names which, and which are read. A state is written under the group's key of its time. After a new key all of it is written once more, and until a
  device holds that key or has loaded all of the state, it goes on under the key before and signs no root.
  With 200 small topics that is 50 KB in 20 parts, with 100,000 it is 25 MB in 8,578 parts and 5.5 to 6.7 s of work (Node on dgx, two cores). That's nothing for a page. In a public
  domain, a ledger's for instance, it never happens: its parts are under no key.
- **Copies of content, and the topics of batch programs,** are sealed so that they can be opened by themselves, under whichever epoch's key: the name of the epoch (32 bytes, its number may still change), a tag
  (32) and the body under AES-256-GCM (`sealBody`). The tag is made from the group's key and the hash of the body, and the body's key from the tag. So the same body is the same on every
  device, and nothing ever seals two. Those topics aren't written anew after a new key (docs/BATCH_PROGRAMS.md).
  - **A new key changes no copy.** What stood in the state when it came keeps the copies made with the key before, or gets them now if this device never made them. Only what comes after is
    sealed with the new one. Whoever is admitted later is sent the keys of all epochs, and opens them all.
  - **The service never hears what a content is called.** It is asked for copies by their own hash. Nobody asks it whether it has something either, since that would tell it which known files
    are in there. It is asked by name only for what it knows anyway: what the state or a sealed copy says lies in the clear, what stands in the clear part of an entry, in the authority or in the state of a public
    domain, and all that such content names (`PrivateContent.askable`). A query in a public domain that is told the name of something private ends with `CONTENT_PRIVATE`. A device that doesn't know where something lies looks for its copy, then asks linked devices that read the domain, and then says
    `CONTENT_MISSING`. An entry that needs it waits, and goes on when the content comes. A call to the service takes a `PublicName`, so a plain string doesn't compile.
- **A state leads to all content it needs.** A device that starts from a checkpoint, a host that copies the log and a service that drops what nobody needs all go by what a state's values name,
  and nobody looks into the pages of a database for that. So a program that keeps references in tables also keeps them in a *content map*: by `<hash>/<table>`, how many times it is
  named there. The state names the map as `{ profile: 'chronolog-content-map/v1', hash }`. A device finds one content in it with a few nodes, however many there are. Up to 32 contents that
  writes named lately stand in the state beside the map, so a small write doesn't touch it. The standard programs do that by themselves; for tables of your own see docs/CRDT_CONTRACT.md, section 6.
- **A device whose state's content is gone** begins again. When the log has a newer checkpoint, the service keeps what the newer one leads to. A device that began at the older one and
  still needs something of it takes the newer one instead, as it does when it was away longer than the history is kept.
- **On a device** the parts lie under `state-parts/`, apart from what a session reads when it opens. A part is written before the record that names its state. When as much was written as the
  states still named take up, what nobody names goes.

### Content you bring into a private domain

```js
const pkg = await putPackageDag(app.cas, { runtime: 'wasi-proc-v3', files, wasm, tool }, 'private')
await app.submit({ updates: [{ topic: 'os/dev', command: 'installPackage', input: { name, ref: pkg.ref } }], content: [pkg.hash] })
await app.session.bindTopic({ topic, module: casRef(await app.cas.put(source, [], 'private')) })
```

- **Name it by its own hash.** The programs of all members do too. In the clear part of the write, and in the binding, stands the name of its sealed copy.
- **What is private on this device is sealed,** with all below it. What it has as public only stays open, under its own hash. If it has something as both, it is sealed.
- **The copies go out with the write.** They are stored first. So a device that is closed before it sent them sends both when it is opened again, and until then nobody else sees anything of it.
- **Each device that folds the write loads and opens all of the copy** before a program reads it. Then a copy that is broken somewhere says the same everywhere: it is content that the write didn't
  declare. A device that starts from a checkpoint loads what it needs.
- **What is refused at once:** private content in a write or a binding of a public domain (`CONTENT_UNAVAILABLE`), and in an `initialState`, which stands in the clear; public content that has something
  private below it, in any domain (`CONTENT_UNAVAILABLE`, with the name of the private one); a `bind` handed to `submitAuthority` with the plain name of private content (`CONTENT_PRIVATE`:
  `bindTopic` puts in the name of the sealed copy); a root that isn't on this device, or lacks something below it (`CONTENT_MISSING`). Nothing is recorded then.
- **It takes the group's key.** Until a new device has it, a write or a binding that names private content fails there, and nothing waits for the key.
- **Members store such content twice,** the sealed copy and what they opened.
- **The service sees** how many copies there are, how large each is and which one leads to which, that this write or binding brought them, and from the epoch's name which key sealed them.
- **A checkpoint names a private program by its copies,** as the binding does. So a new device gets them with the service's first answer, like a program in the clear.
- `session.bindings()` gives a program back under its own hash, once the device has opened it. Its `programHash` is made from the names that stand in the log.

**A device starts from a state of its own fold.** It keeps one every 64 settled entries, at least 32 of them back, with what became of each entry before it. Opened again, it reads the
entries that follow. What lies before stays in its store, and is read when somebody asks for the past. Opening costs the same with 20 and with 800 entries (docs/PERFORMANCE.md).

## 4. Checkpoints

A checkpoint is a header with the root of a domain's state at its final cut, signed by whoever may vouch for it, and the parts under that root. A log has the tree from its first entry.

- **A device starts from the root alone.** It loads the names of the topics and the rows for judging the next entry, then the topics somebody looks at. It does not replay history.
- **The first parts travel with the header**, up to 96 KB: those that the page's first queries read, in that order (`firstQueries`), then from the top down. They are a hint. A useless one costs
  a new device another request, and changes nothing it shows.
- **The next checkpoint** uploads the parts that are new.
- **Nothing under a root changes by time alone.** The same entries give the same root, however late somebody makes it. What has to grow old, such as the word that a quiet log is
  still up to date, stands in the signed header and not under the root.
- Beside the root the header has what a device needs to go on with the signers' votes (docs/FINALITY.md). It can differ between two devices, so it is not under the root.

## 5. What a page author or an agent notices

| Limit | What they notice | What they do |
|---|---|---|
| **Maps have no order** | Nothing in reducers and queries: they see the same objects as today. Only questions *about a log from outside*, and loading part of a topic. "All payments in June", "names from A to C" or "the newest 20" of a map cannot be shown to be complete | Declare an export, below. Or take the whole map. |
| **A database in a page is one value** | Chat, notes, inventory and sessions keep their rows in SQLite, and their state is only the database's root hash. A path ends there: no message can be shown by a path | Declare an export from a query, below. The database's own nodes stay as they are |
| Taking from the front of a list, or inserting, renumbers the rest | `posts.slice(-300)`, as on the Commons wall: every write changes every page of that topic (109 KB instead of 21 KB, §7). No error | Append, or use an object keyed by id. The development tools warn when a long array keeps being renumbered |
| The kernel looks for what changed | Nothing on small pages. A topic of many MB makes the moments when a root is needed slower, not each write | Split large topics, as today |
| A reducer still gets the whole topic | Lazy loading helps views that read by path. The first write to a topic loads all of it | Keep hot and old data in separate topics |
| Values over 4 KB are cut up | Nothing | |
| A state is at most 256 steps deep, as in the kernel's encoder | An error where such a state is made | |
| The count is visible | Whoever gets a path learns how many entries that map or list has | Do not show a path into a map whose size is a secret; publish an export |
| The tree is a WebAssembly module | 210 KB (67 KB compressed) where trees are made, 68 KB (23 KB) for a page that only checks paths | Such a page imports `@chronolog/state-tree/check` |

**Exports give order back.** An author names them in the binding's `config.exports`. They are filled whenever a
root is made, from the topic's state or from one of the program's own queries, so no reducer code is needed:

```js
await app.bindTopic({
  topic: 'shop', module, initialState,
  config: { exports: {
    paymentsByMonth: { from: 'payments', groupBy: 'month', fields: ['to', 'amount'] }, // a map of months, each a map
    newestPosts:     { from: 'posts', order: 'atMs', last: 100, fields: ['title'] },   // a list, in order
    release:         { query: 'latestRelease', by: 'channel' }                         // from a topic that keeps a database
  } }
})
```

- `by` keys the rows by a field. `groupBy` answers "all of June": a whole inner map, provably complete. `order` answers "the newest 20": a stretch
  of a list.
- `fields` picks what outsiders see. A path into an export shows nothing of the topic behind it.
- An `order` export is rewritten from the first changed place on, so it has a limit (10,000 rows): without `last` it has the newest 10,000. Rows with the
  same value of that field stay in the order of the list or query they come from, and those of an object in that of their names.
- Nothing that somebody wrote keeps a domain from having a root. A row that doesn't fit the `layout` (no 64 bytes, no amount below 2^96) is left out,
  as is one without the field that `by` or `groupBy` names. A list then has no gap: the rows after it move up. An export without `order` that would have more than 10,000 rows
  is left out as a whole, so nobody can show from a part of it that a row isn't there. A query that fails still keeps the domain from making a
  checkpoint, until it answers again: whether it failed by the state or on this device alone, a signer can't always tell.
- An export has to exist before the question. A question nobody planned for gets the whole map or the error.
- A `query` export runs that query once for each root that somebody signs. It has the same limit on rows.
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
| Guessing neighbours | Blinds, except by former readers. A neighbour's *key* can be guessed from a proof that something is missing (§1) |
| A witness that hands over the bare digest under a blind, so that short values can be tried out | It cannot be written: a place is open with all that stands there, or it is the blind's digest and nothing else (§8.7) |
| A public state shown as a private one, so that an honest edit is refused, or the reverse | Their roots are nodes of two uses. An edit of a private state without keys, or of a public one with them, is refused |
| A node served with the wrong number of its key, so that an honest state looks false | The tree has no such number. The salt says which key a place was written under, and the root covers the salt. Where a page has the number to save the search, a wrong one gives other digests, and the page counts as missing (§8.6) |
| A wrong key handed to a judge, so that an honest step looks false | It cannot always be told from a right one. The signer has to answer for the keys, and a judge asks whether they cover the edit before blaming anybody (§8.8) |
| A state so deep or so large that it has a root and no proof | One limit on depth for building, changing and reading (§8.5), and one on counts |
| A value that fills a device's memory | An error of that device (`Memory`), never a verdict about the state. Nothing is left behind |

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

- **The tables are for a public state,** and from before private ones got their blinds. Native, public building and changing are as fast as they were (best of 9 on the same machine:
  210 ms and 0.0035 ms). In browsers and in Node nothing was measured again.
- **A private state costs about a third more:** 279 to 285 ms to build, and for 1, 100 and 10,000 changes 0.0047, 0.16 and 32 ms (native, best of 9). It has 1.44 million nodes.
- **Old state keys cost little.** At each place on its way an edit tries them one after another. In a state of 10,000 objects whose places were written under all of its keys, one change took 0.011 ms with one key, 0.012 with 2,
  0.018 with 10 and 0.071 with 100; a hundred changes together 0.63, 0.72, 1.08 and 4.1 ms (native, median of 3, load 40). So no store needs to keep the number of a key beside a place to be fast.
- **Memory:** a node takes 76 bytes: its digest (32), its parts (40) and how often it is used (4). 1 MB of CBOR with nothing but small numbers makes 2 million nodes and takes 235 MB in
  WebAssembly, or 538 MB if private. 830 KB of small objects take 59 MB and 134 MB. What is not nodes is rows that double when they are full, and lists for the change under way.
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

The state today is the checkpoint's header with its topics; it also has what a device needs to go on with the signers' votes, which the pages do not have.

- **For pages with a database the tree itself saves little.** What saves is that each node is encrypted by itself. Today a *private* chat of 300 messages is one block of about
  700 KB, written and read whole (computed from the parts). Then a write adds about 15 KB.
- **The tree is no smaller than the plain state**: 17 % larger for the wall. It wins by what does not change. So an extra rule that keeps small objects whole is not worth it.
- **Objects and requests:** one write makes 10 to 17 objects if each page and node is one, and one object as a bundle. So bundles stay.
- The databases reach many more nodes than their rows need (5 MB for 200 bins). Whether old nodes are kept alive there was not looked into.

## 8. The format, byte by byte

All that another implementation needs. `‖` puts bytes one after the other. Numbers are little-endian, except inside CBOR, which has its own rule. Bit 0 of a digest is the
highest bit of its first byte, bit 255 the lowest of its last.

### 8.1 The hash and its keys

Every hash is standard BLAKE3 `keyed_hash(key, input)` with 32 bytes of output, nothing cut off. The key of a use is `BLAKE3("chronolog/state-tree/v1/" ‖ use)`, the plain hash of ASCII text.

| Use | Input | Bytes | Key |
|---|---|---|---|
| `key` | a step (§8.2) | any | `77a93bfee13332db891d4e2534b35092d65f84f2e5a5b206fe4daef85d4dea71` |
| `map-inner` | left ‖ right | 64 | `95470b282274ea5c4a7bc8a4ba7fb38d8ad5a8f0654afec3a712717275edf780` |
| `map-leaf` | place ‖ what stands there | 64 | `9024609ad1006dfa1b505198b00692b442cfcc79f57fcbc9b29b5cb93eac0eb0` |
| `list-inner` | left ‖ right | 64 | `13885f3b2680ed731f90147fce849652895e6946791b9d8afc51ace705d130bc` |
| `top` | root (32) ‖ kind (1) ‖ count (8) ‖ zeros (23) | 64 | `6ffcfe883cec401808bacfb1199ba7267cc2c785c946b147d271102dc7789401` |
| `value` | a plain value in CBOR (§8.4) | 1 to 4,099 | `2021d1e1d7efbfd0b54f5a406269b96b49c687aa6a0f140436e07c52e4cb0a73` |
| `piece` | one piece of a long text or byte string | 1 to 4,096 | `94132aaa0d05af389cfdf7ee196615807ad6360e21d9fd19197aa70f9d2514ce` |
| `record` | the record | 64 | `d473ca7c1a292d625f5f933c1964ca857c390fad8c262aa4e40042f3e0ac584d` |
| `inside` | a state key, or an inside ‖ place or number (§8.6) | 32 or 64 | `969058ea64de3df46859398d96d7814b539d3c34cf533be24a54ad59527b0808` |
| `secret` | the same | 32 or 64 | `fbd6f750870c241ac1c5fa94d7db50caf52d503cb4fb9dc0b523d68c5e802f99` |
| `salt` | secret ‖ digest | 64 | `7a78aba08534ffee4df5d56aa8efb68f8dcea7334628e560af4876970dd7e94c` |
| `blind` | salt ‖ digest | 64 | `d470e2fa242586636b8da1197755aedb4a7539a1d574f248a990ab8fc85b0c7e` |
| `edit-keys` | the keys of an edit (§8.8) | any | `7deff59390fad764f5220f868d1cb4b44df7312bd840268821ca87068d74254f` |
| `seat-seed` | id of the fact that wrote the seat ‖ its number (4 bytes) | 36 | `f8ce3222b65817dabc16b597b860ba274d6d961b202be365d0b0b40defeebc0b` |
| `seat-salt` | seed ‖ number of the slot (4 bytes) | 36 | `da7bfd58454e4b87070fd31abc166ffdf85767aab492176887298f2e16f2bd8e` |
| `seat-device` | salt ‖ key id | 64 | `fead92e8be452e5dd2d9612b8d84d6a73c40bf124e0d47c56fdd3c33a601ad02` |
| `seat-cohort` | salt ‖ number of the cohort ‖ its end in minutes, 4 bytes each | 40 | `756e3634955f824fe4484a4ff9e5eff7e7d0d5a758bc97afc5945fa1dccb495e` |
| `seat-empty` | salt | 32 | `c5c2e2c43711d5c49c3f161d1c4908ab4e2d651ad5c7f007323907822a908e30` |
| `seat-inner` | two slots, or two of these | 64 | `e7347d83f35c4c085ceae21fdf4ba53fed4cda9d0dce932d9673bcb32b708586` |
| `seat-self` | the record of a member without a name | 64 | `8b4dbe8a486a3a62f43a489e68c954ca897dbe9ef1dbe99652c107a84070731c` |
| `commitment` | `changing` ‖ `lasting` of a member's two secrets | 64 | `156a3ca03a9aec11ec0421a8df0239ffa4ca6dc5df5639b534d84441893ed536` |
| `changing` | the secret that changes when a device leaves | 32 | `36938ab6b9b03f76351e5dab5afe3f784ae02181fc0b7181ed3cc23b4f58d892` |
| `lasting` | the secret that stays | 32 | `09929f622abff5bf0add5c7fcbb13a43afc457df4cff4182dda2a9000c63f839` |
| `vacant` | what stood in the seat before ‖ id of the fact | 64 | `f6642a14dab601a15ccd6f82c6b5bf61112d3f80b94f41077d5cd2e74e2dfca4` |
| `tag` | a member's secret ‖ first 28 bytes of the hash of the log and the purpose ‖ number of the seat (4 bytes) | 64 | `6a4fbd7cc0051aa777563e8562a042052edb1ba4ecf3f88ad4fac803b7d1b4ed` |

The last twelve are no part of the tree: they make what stands in a seat ([Rights, §2.10](AUTHORITY_MODEL.md)). A seat's inputs are filled with zeros up to 64 bytes. `EMPTY` is 32 zeros and no hash.

### 8.2 Steps and places

A **step** names a member or an item. As bytes it is one byte for its kind, then:

| Kind | Then |
|---|---|
| 1 text | well-formed UTF-8, of any length. Nothing is normalised and nothing is dropped, so U+FEFF at the start stays |
| 2 bytes | the bytes, of any length |
| 3 whole number | 8 bytes, signed, from −2^63 to 2^63 − 1 |

Any other bytes are no step. The **place** of a member is `key(its step)`. A **path** is a list of steps, and the empty path is the state itself.

### 8.3 Maps and lists

**The part of a map** below `d` turns, for the entries whose places agree with those turns:

- no entry: `EMPTY`
- one entry: `map-leaf(place ‖ what stands there)`, however small `d` is
- more: `map-inner(L ‖ R)`, where `L` is the part with bit `d` of the place 0, and `R` the one with bit `d` 1

The map's digest is `top(the part below no turns, kind 1, number of entries)`.

**A list** of `n` items has depth `D`, the smallest with `2^D ≥ n` (0 for no item and for one). Its row 0 has the items' digests, filled up to `2^D` with `EMPTY`; each next row has
`list-inner(left ‖ right)` of two neighbours; the last has one digest, the root. So one item is its own root, and the root of no item is `EMPTY`. (An empty part `l` levels high is a constant: `E_0 = EMPTY`, `E_{l+1} = list-inner(E_l ‖ E_l)`.)
The digest is `top(root, kind 2, n)`.

A count is at most 2^53 − 1, since JavaScript counts no further. An edit that would pass it is refused.

### 8.4 Values

**A state** is one of: a plain value, a record, a map, a list. Its digest, in a public state:

| What | Digest |
|---|---|
| Plain value | `value(its CBOR)` |
| Text of more than 4,096 bytes in UTF-8 | `top(root, kind 3, number of bytes)`, over a list (§8.3) of `piece(bytes)`: pieces of 4,096 bytes, the last with what is left. A piece may end inside a character |
| Byte string of more than 4,096 bytes | the same with kind 4 |
| Record | `record(its 64 bytes)`. Never equal to the byte string with the same bytes |
| Map, list | §8.3 |

**A plain value has one spelling in CBOR.** Every head is as short as it can be, and no length is left open:

| Value | Bytes |
|---|---|
| null, false, true | `f6`, `f4`, `f5` |
| whole number from −2^64 to 2^64 − 1 | major type 0, or 1 for `−1 − n` |
| larger whole number | `c2`, or `c3` for `−1 − n`, then a byte string of 9 to 1,024 bytes, the highest first, that does not start with 0. The kernel's decoder has the same limit |
| any other number | `fb` and the 8 bytes of a double, the highest first. Not allowed: infinities, what is no number, and a whole number between −(2^53 − 1) and 2^53 − 1, zeros of both signs included |
| text of at most 4,096 bytes | major type 3, well-formed UTF-8 |
| byte string of at most 4,096 bytes | major type 2 |

**A whole state in CBOR** is what `build` and an edit's value take: plain values as above, longer texts and byte strings the same way, a list as major type 4, a map as major type 5. A map's keys are
text, byte strings, or whole numbers from −2^63 to 2^63 − 1, each once, the shorter encoding first and those of one length by their bytes. Nothing may follow the end. Anything else is `Value` (§8.9). A record has no CBOR; it comes in by an edit.

**From JavaScript.** `null`, `boolean`, `string`, `number`, `bigint`, `Uint8Array`, arrays, `Map`, and objects whose prototype is `Object.prototype` or `null`. −0 is 0. `undefined` as an object's member is no member; in an array or a `Map` it is null.
An object and a `Map` with the same members are one state. All else is refused: a `Date`, a `Set`, an instance of a class, a function, a symbol, a text with a lone surrogate.

### 8.5 Depth

Every value lies at most 256 steps below the root, as in the kernel's encoder. A map or list may stand 256 steps deep if it is empty. A long text counts like any plain value, wherever it stands. This holds for
`build`, for edits, and for what a witness shows, and it has nothing to do with the 256 levels inside one map. A path of more than 256 steps leads nowhere: reading it says that nothing is there, without looking.

### 8.6 Private states

The **places** of a state are its root, the value of each entry of a map, and each item of a list. In a private state each place has two keys, a secret and an inside, and stands under a blind:

```text
of the root:            secret = secret(state key)           inside = inside(state key)          a state key has 32 bytes
of a map's member:      secret = secret(I ‖ place of its key)    inside = inside(I ‖ place of its key)
of a list's item:       secret = secret(I ‖ its number)          inside = inside(I ‖ its number)
                        where I is the inside of the place in which the map or list stands, and the number has 8 bytes, the lowest first

salt of a place             = salt(its secret ‖ digest of what stands there)
what stands there, blinded  = blind(salt ‖ digest of what stands there)
```

- "Digest of what stands there" is made as in §8.3 and §8.4, with the *blinded* digests of the members and items inside.
- Secrets, insides and salts have 32 bytes. So the input has 64 bytes for a member, 40 for an item and 32 for the root, and none of them can be another.
- The inside of a place is needed only if a map or list stands there.
- The pieces of a long text are no places. They have no secret and no blind.
- The root of a private state is the blind of its root place.

**A state can have several state keys,** one after another. Each makes a pair of keys for *every* path as above, whatever stood there when the key was new. A place stands under the key **with which it was last written**. An edit is made with one key (§8.8), and it
writes, with that key:

- the root's place, and every place it goes through;
- every place it sets, and every place inside what it sets.

It writes nothing else, and what is not written keeps its blind, bit for bit. Where one could doubt:

| | |
|---|---|
| A place is set to what already stands there | It is written, with all that is inside |
| A key is taken away that the map does not have | The map and what is around it are written, as for one that it has. So the root changes if the key is new, though the content does not |
| An entry's neighbour moves up or down in its map, since another came or went | It is not written. The keys go by the path, and that is the same |
| A list gets longer or shorter | The list is written, and the new items. The others are not |
| An edit is refused, or has no changes | Nothing is written |

So the root says what stands in a state and under which key each place was written. Two devices come to the same root only if they make **the same edits with the same keys**:

- *Which key:* all steps of one batch write with the same one. The batch's header names it by a number, 0 for a public state, so a new key always begins with a batch. How the log fixes that number, and where there are no batches, is no matter of the tree.
- *Which edits:* what a step writes is part of the rules of its program, and one that writes a value again which has not changed is another step than one that does not. Where a program gives the state before and after instead of edits, the edit is the comparison
  of the two: into two maps, key by key; into two lists, number by number, then what is longer or shorter at the end; two values that are the same are not written; anything else is set, or taken away.
- *How the steps are put together:* one after another, in the order of their transactions. **What a transaction leaves as it found it is not written,** also if it changed it in between: the edit of a transaction is the comparison of the state before all of it with the state after all of it. What a
  transaction changes is written, also if a later one of the same batch changes it back. Several transactions can be made as one edit, which sets or takes away at the outermost places what they did there, **also if in the end nothing is different**: a key that one put in and a later one took away is taken away, and a value that went
  back is set. That gives the same root if all of them write with one key. Items that were appended to a list and taken off again cannot be said in one edit, so such steps are made one after another.

**Nobody has to be told which key a place was written under.** The salt that stands there is the one that its secret makes, and only the secret of the right key makes it. So whoever has the state keys tries them, and the root, which covers the salt, vouches for the answer. The number stands neither in a digest nor in a
witness. A store that keeps the rows of a private state without their salts has to keep something to make them with, and may keep the number of the key beside each place. A wrong number then gives another digest than the one that was asked for: the page is not that page, and counts as *missing*, never as a verdict about the state.

### 8.7 Witnesses

A witness has the state's nodes as far as somebody opened them. Its first byte says the form: 0 public, 1 private. Then the root's place, and every part before what is inside it. Nothing follows.

```text
place:            0 ‖ digest (32)                              closed: what stands there, blinded in a private state
                  1 ‖ [salt] ‖ length (4) ‖ plain value in CBOR
                  2 ‖ [salt] ‖ record (64)
                  3 ‖ [salt] ‖ count (8) ‖ part of a map
                  4 ‖ [salt] ‖ count (8) ‖ part of a list      nothing after the count if it is 0
                  5 ‖ [salt] ‖ count (8) ‖ root (32)           long text
                  6 ‖ [salt] ‖ count (8) ‖ root (32)           long byte string
[salt]            32 bytes in form 1, nothing in form 0
part of a map:    0 ‖ digest (32)                              closed
                  7                                            empty
                  8 ‖ place (32) ‖ place:                      an entry: the hash of its key, then its place as above
                  9 ‖ left part ‖ right part
part of a list,   0 ‖ digest (32)                              closed
l > 0 levels up:  9 ‖ left part ‖ right part                   without the right part if it starts at or past the count
at level 0:       place
```

**A reader takes it exactly if all of this holds:**

1. The first byte is 0 or 1, every part begins with a byte allowed there, and the bytes end where the root's place ends.
2. It has no more bytes and nodes than the reader's limits. Each byte that begins a place or a part is one node.
3. No closed part is 32 zeros.
4. A plain value is one, in its one spelling, with at most 4,096 bytes of text or byte string.
5. Every count is at most 2^53 − 1, and that of a long text or byte string more than 4,096.
6. No map goes below 256 turns. An entry's place agrees with the turns that lead to it.
7. Beside an empty part of a map stands an inner node, opened. (An entry alone in its part would have to stand higher, and both sides empty would be one empty part.)
8. A map's count is the number of its entries if no part is closed, and at least the number of entries and closed parts otherwise.
9. No place lies more than 256 steps below the root, and a map or list 256 steps below it has the count 0, also if its part is closed.
10. The digests made from it by §8.3 to §8.6, with the salts it brings, lead to the root that the reader has.

The first byte alone proves nothing while the root is closed: then both forms open for the same root, and every read and edit is `Missing`.

A witness does not say under which key a place was written, or that a state has had several. The reader cannot check a salt without the secret of its place. Whoever has that does, with each edit (§8.8). **The bare digest under a blind has no form here**: a closed place shows the blind's digest, and an open one shows the salt together
with what stands there. No read and no edit needs the bare digest, and with it anyone could try guesses at a short value. An edited place whose old content nobody looks at stays closed.

**The witness for what somebody looked at** has these parts open and all others closed. So two implementations make the same bytes.

- *Reading a path:* the root's place; then for each step the inner nodes on the way and, in a map, the entry they end in, also another key's; and the place that is there.
- *An edit:* for each map or list it goes through, its place, and in it:
  - in a map, for each key changed or gone through, the inner nodes on the way to it and the entry they end in; and where the change leaves one side of an inner node empty, the top node of the other side;
  - in a list whose count goes from `c` to `c'`, each inner node over the items `s` to `s + 2^l − 1` that has a changed item which stays or is gone through, or, if the count changes, with `s < min(c, c') < s + 2^l`. If `c'` is 0, none.
- *An edit at the empty path:* the root's place and nothing in it.
- *No changes at all:* nothing, so the witness is the root closed, 34 bytes.
- *An edit that is refused:* what the implementation looked at before it refused, and in a private state all that `covered` looks at (§8.8). What else is open is not fixed.
- An inner node of a map beside an empty part is open always (rule 7).

A witness can be made from a witness, by anybody who holds one, without a secret: it closes parts, and shows salts it was given.

**Limits that follow from a request.** With `k` lookups of a key in a map, `i` of an item in a list, `L` levels of those lists together, `p` paths, and `v` bytes of plain values in which paths end (also a path that asks for something *inside* a plain value ends there), an honest witness has at most

```text
bytes  1 + k · (41 + 256 · 34 + 66) + 41 · i + 34 · L + 97 · p + v
nodes  516 · k + i + 2 · L + 2 · p
```

A reader who does not know the lists' lengths counts every step as a lookup in a map, which is always more (a list has at most 53 levels), and takes 4,099 for `v`.

### 8.8 Reading and changing

**Reading** a path gives nothing, or what is there with its digest (blinded in a private state): a plain value, a record, or a map, list or long text with its count. A map has nothing at a step whose place it does not have. A list has something only at a whole number from 0 to its count − 1.
Nothing is below a plain value, a record or a long text. Whatever would have to be opened and is closed is `Missing`, never "nothing". A path with bytes in it that are no step is refused (`Edit`), however long it is.

**Whether a whole value stands at a path** (`holds`) needs no key. In a public state the digest there says it. In a private one the value is compared with what stands there, part by part: first what it is and how much is in it, then the
members in the order of their places from left to right, or the items by number, each with all that is in it, up to the first difference. So the answer needs all of the place open, or, for "no", what was looked at until then; that may show other entries
(`Neighbour`). A long text is compared by its count and digest. A record is no value, not even the byte string with the same bytes.

**An edit** is a set of changes, made all at once, whose order says nothing. Each has a path and sets a state in CBOR there, sets a record, puts in a state of its own by its root (`Known`), or takes away what is there. It is refused (`Edit`) if:

- a step is no step, or a path has more than 256;
- one path is another's, or its beginning;
- something is taken away at the empty path;
- a state is put in by its root at the empty path or as an item of a list, or it is said to be private and goes into a public state, or the reverse;
- without its last step, a path does not lead to a map or a list in the *old* state;
- in a list, a last step is no whole number from 0 up. With `c` items before: if any are taken away, they must be exactly the last ones, `f` to `c − 1`, and none may be set from `f` on; if none are, those set from `c` on must be `c`, `c + 1` and so on without a gap;
- a map or list would have more than 2^53 − 1 entries.

The first two make no sense in any state. They are refused before anything is looked at, also by `covered` and by the function that makes keys (both below).
**A state of its own, by its root.** Somebody can keep one part of a state by itself, a topic of a domain for example, and put only its new root into the whole. The root of the whole is then the same as if all of that part
had been set there, and one path leads from it through both. Whoever puts it in has nothing of what is inside: every look and every edit there is `Missing`, never "nothing". In a private state the part has to be a private state with the keys
of the place where it stands (`keysAt`), one pair for each state key, and no root made straight from the state key. The place needs its new secret like every other one that is set, and no inside.
The tree cannot check any of this. A root is 32 bytes that say nothing about themselves, so it has to come from whoever made the part, or from somebody who made it again; and a part that lies deeper than 256 steps in the whole cannot be read there.

Taking away a key that a map does not have changes nothing. A set that would lie deeper than 256 steps is `Value`. No changes at all give the same state: nothing is looked at, so no key is refused either.

**Keys.** An edit of a private state takes either the *state keys*, or the *keys of the edit*. It writes as §8.6 says. An edit of a public state takes none, and is refused with any.

*The state keys* are all that the state has had, oldest first, and the last one is the one to write with. They need not be state keys of 32 bytes: for each, the secret and the inside of the root's place do. So the same edit can be made in a part of a larger state, by whoever has the keys of
the place in which that part stands, one pair for each state key.
At the root's place and at every place the edit goes through, one of them must make the salt that stands there. If none does, the edit is not made, and the error is `Key` with the blinded digest of that place. **That is no verdict:** this device lacks a key, or has a wrong one, and the edit may well be right.
Nothing in the tree can check a new key before something was written with it. Whoever uses it gets it from the log, which knows its hash.

*The keys of the edit* are for a judge who must not become a reader. They are:

- for the root's place and each place it goes through: the **new** secret, made with the key that the edit writes with, and the **old** one, if the place was written under another key and so has another;
- for each other place that it sets: the new secret;
- for each place that it sets to a map or a list with something in it, also the root's: the new inside.

Places only taken away need none. A place belongs to a *path*, written as in the edit; whether the last step counts in a map or in a list decides nothing here. Of what stood before at a place that is set, no key is given, and nobody looks at it, except at the root's.
A key counts only at the place it was given for: what is missing is not made from another. Only in a value that is set are all keys made from the inside of its place. So more keys than needed do no harm, also wrong ones.
At the root's place and at every place the edit goes through, `salt(secret ‖ digest)` must be the salt that stands there, with the old secret, or with the new one where no old one is given. A key that is wrong there, and one that is missing anywhere, is refused (`Edit`).

An edit at the empty path looks at the root before anything else, by the same rule. If the root is closed, that is `Missing`, for a public state too. So a private state stays private and a public one public.

If the keys are right, both ways give the same: the root of what the edit makes of the state, written as §8.6 says. But **a wrong new secret or inside gives another root and no error**, since nothing made with it is there to compare; only the old secret is checked. So whoever draws a conclusion from the root has to know who answers for the keys.
And what a judge finds right is the *content* of the step. Whether its readers can open what it wrote, only they can tell: they make the root themselves, get another one if it was written with other keys than the state's, and do not sign that.
For the same reason a judge is not told the number of the key. He could check nothing with it.

**Whether keys cover an edit** (`covered`) is a question of its own, about a state or a witness. The answer is yes, no or `Missing`; "yes" says that if the edit is refused, it is not because of its keys.
It goes along the path of every edit, from the root on. At each place on the way, and at each that is set, the new secret has to be known. Where a map or a list with something in it is set, the inside of the place has to be known too.
At a place the edit goes *through*, the old secret, or the new one if no old one is given, must also make the salt that stands there. A place only taken away needs none. The root always counts as one on the way. With the state keys, the new secrets and insides are always known, and any of the keys may make the salt.

- A way ends where nothing can be: under a place that is not there (that place itself still needs its new secret) or that is neither a map nor a list, and at a step in a list that is no whole number from 0 up. What the path says beyond that needs no secret; the edit is refused anyway.
- All of these places are looked at, whatever was found before. So one that is closed on any way is `Missing`, also if a secret is unknown or wrong elsewhere.
- A public state is covered without keys and by none. No edits at all are always covered, and nothing is looked at.
- A gap in a list and a value that is none do not matter here. Of a value in CBOR only its head counts, which says whether something is in it.

A judge asks this after comparing the hash below and before the edit. "No" for the keys that the signer committed to is the signer's own fault, as a bad step is. A judge who only makes the edit cannot tell the two apart.
**The witness of a private edit also opens what is needed to tell whether its keys cover it.** For an edit that is made this adds nothing. For one that is refused it is the least its witness has to open.

**The hash of an edit's keys.** Whoever makes a private step commits to `edit-keys(k_1 ‖ k_2 ‖ …)` where the step itself is committed. Readers who sign too compute it themselves, and a judge first compares the keys handed over with it. Each `k` is

```text
number of steps (4) ‖ for each step: its length (4) ‖ its bytes (§8.2) ‖ form (1) ‖ new secret (32) ‖ [new inside (32)] ‖ [old secret (32)]

form: 1 the new secret alone      2 with the inside      3 with the old secret      4 with both
```

It has exactly the keys listed above, each path once, also if whoever makes it knows more; an old secret is there exactly if it differs from the new one. They rise by path: the first step that differs decides, by its bytes, and what is the beginning
of another comes first, for a step and for a path. For an edit that is refused these are the keys of the places that `covered` asks about, so what is made always covers the edit. That is tested and not proved, so the function that makes them asks `covered` itself and gives an error rather than keys that do not. A signer then learns it before signing.

**In the crate** (by default without `std` and without vector instructions, so that a prover and Chronolog's sandbox can take it as it is; `std` lets BLAKE3 find out natively what the processor can do, and `simd` is for WebAssembly outside the sandbox).
The package `@chronolog/state-tree` has the same under the names in brackets:

| | |
|---|---|
| `StateKeys::new(&[Key])`, `Key::root(state key)` (`StateKeys`, `keyOf`) | The state keys, oldest first; the pair of one |
| `EditKeys`: `bytes`, `read`, `hash` | The keys of one edit, as above |
| `Store::build(value, Option<&Key>)` | A state, all of it under one key |
| `Store::edit(tree, edits, Option<Keys>)`, `Store::covered(…)` | `Keys` is `State(&StateKeys)` or `Edit(&EditKeys)` |
| `Store::keys_of_edit(tree, edits, &StateKeys)` (`keysFor`) | The `EditKeys` of an edit |
| `Store::keys_at(tree, path, &StateKeys)` (`keysAt`) | The `StateKeys` of the place at a path, as if it were a state of its own |
| `Store::written_with(tree, path, &StateKeys)` (`writtenWith`) | Which of the keys the place at a path was last written with |
| `Store::holds(tree, path, value)` (`holds`; `proveWhole` and `checkWhole` for a proof) | Whether exactly this value stands at a path. Needs no key, and all of the place open |

**Neighbours.** In a private state, a witness that shows neighbours is made only if the caller says that it may be (`Neighbour` otherwise). That is one for which, in some map, a key was found missing, put in or taken away
while the map had, before, more entries than those that were asked for and are there. So asking a map with one entry for another key shows a neighbour. The rule goes by counts and not by what happens to stand there, so that a program does not work by luck. For an edit that is refused it may be stricter.

### 8.9 What an error means

| Error | Meaning | Whose doing |
|---|---|---|
| `Missing`, with the digest of the closed part | The answer lies in a part that was not handed over. An answer, neither yes nor no | Whoever brought the witness |
| `Witness` | The bytes are no witness for this root within the limits | Whoever brought it |
| `Edit` | The change makes no sense in this state, or one of the keys of the edit is missing or does not fit | Whoever asked for the change, or gave the key |
| `Value` | The bytes are no state in its one spelling, or it would lie too deep | Whoever made them |
| `Key` (`TreeKeyError`), with the digest of a place | None of the state keys that were given makes the salt that stands there. **Never a verdict** | The device, or whoever gave it its keys |
| `Neighbour` | The witness would show other entries' places, and the caller did not allow it | The caller. The state is as it was |
| `Memory` | This device has no room. **Never a verdict**: another device may well do it | The device |

A judge gives a verdict on a step only by `Edit` and `Value`, and only with a witness that was taken and keys that somebody answers for (§8.8). After any error the state is as it was.
If several errors apply to one call, which of them comes is not fixed. **So the verdict is only "refused"**: nobody may record or sign which error it was, or two honest judges would differ.

## 9. A path for somebody without the log

`checkPath` in `@chronolog/state-tree/path-check` says what a log has at a path. It needs neither the log nor storage nor a connection, so a Worker, a program and
another log can all use it. (In workerd install `tree-check.wasm` and the ML-DSA module first.)

**Whoever asks brings:** the log's first signers, from its genesis, the domain and the path. **Whoever answers brings:**

- *The log's steps,* each with the entries that made it: the ask and the words to it. The function takes them by the same rule as the log (`askSigners`, `saySigners`), so in the end it knows who signs now.
- *Votes* under the last step, each with only its parts `under` and `root` ([The format of an entry, §11](ENTRY_FORMAT.md)). Who counts is on the domain's list `roots:<domain>`, or on `roots` where it has none of its own.
- *The keys* of those who signed the steps' entries and the votes, whole and each once (`keys`). The function hashes each and matches it to the id it is named by.
- *The path's proof* against the root that the votes agree on (§8.7).

In a domain that a committee orders in batches it is the same: its members sign such votes too, and the cut is the date of a batch. They may leave some out, so the cut can be older than the last batch.

**The answer never comes alone.** With what stands at the path, or that nothing does, comes:

| | |
|---|---|
| `signedBy` | Whose word it is: the keys, what they count for together, how much it takes, and how much there is |
| `asOf` | The state has everything dated up to `throughMs`, by the rights as of `authorityMs` |
| `step` | The step of the log that names these signers |
| `signers` | Where the next check can start, so that a long chain is walked once |

**The steps alone:** `walkSteps(from, steps, keyOf)` gives who signs after them, for whoever has no path yet, such as a new device. `keyOf` finds a whole key by its id. `checkPath` calls the same function. Before anybody believes that list, enough
of its signers have to have signed a root under its step.

**What it doesn't show:**

- **That it is true.** Enough signers said so. If a log has a single one, it is one key's word. So a text about it says "signed by 1 of 1", never "proven".
- **That it is still so.** Something later may have changed it, and whoever answers can keep a later step quiet.
- **Whoever asks for the first time can be led to an old end of the chain** by a thief with enough *old* keys, of devices that were removed since. Whoever has asked before hands in the step and the time they
  saw then (`seen`): what doesn't go through that step, or is older, is refused.

**What the function takes on trust is only a hint.** Whether an admitted key is a device or a keyring, and whether a key was removed before, only the log knows. A wrong hint gives other lists, so another step, and no
vote stands under that. Enough signers of exactly this list signed a root under this step, and honest ones do that only under one that their log has taken.
