# CRDT-Native Sub-Linear Group Key Rotation (`chronolog-keytree-dag/v1`)

> **Status:** The tree codec (`chronolog-keytree-dag/v1` / `chronolog-keytree-subtree/v1`, `writeKeyTreeToCas` / `readKeyTreeFromCas` in `@chronolog/crypto`) and its validation in the `chronolog/groups` program (`rotateGroupEpoch` / `createGroup` with a `treeRef`, per-group `distribution: 'tree'`) are implemented. Page-log sessions have no tree rotation API: a page log's domain key groups rotate by authority facts with flat lockboxes ([CRDT contract §7](CRDT_CONTRACT.md#7-authority-domains-registries-and-seals)).
> **Goal:** Reduce steady-state member-removal / epoch-rotation overhead from $O(N)$ HPKE lockboxes per rotation to $O(\log N)$ while preserving Chronolog's leaderless flat-CRDT convergence, blind-host verifiability, and post-quantum (`ML-KEM-768`) security. Initial and blank-heavy trees can still require $O(N)$ boxes.

---

## 1. Why Flat HPKE Lockboxes Are the Right Default Today — and Where They Hit Their Limit

Flat key groups (`chronolog/groups`, `distribution: 'flat'`) publish one mandatory ML-KEM-768 HPKE lockbox (`hpke-mlkem768-aes256gcm`) per admitted reader for each epoch. A 32-byte epoch key needs a 1,088-byte encapsulation and a 48-byte authenticated ciphertext. Its recipient also has a 1,952-byte ML-DSA-65 identity; lowercase hex and JSON add further wire overhead.

Sessions move flat lockbox sets to CAS above the 32 KiB serialized inline budget. This keeps control operations bounded, but a flat rotation still creates $O(N)$ recipient boxes. Frequent membership changes in large groups therefore benefit from sharing internal tree keys. Concurrent removals can each publish a rotation, so their cost matters even when replicas eventually converge.

---

## 2. Why Vanilla RFC 9420 MLS / TreeKEM Does Not Drop Directly Into a Flat CRDT

Standard MLS (RFC 9420) assumes a **totally ordered Delivery Service (DS)** that linearizes `Commit` messages into a single chain of epochs $0 \to 1 \to 2 \to \dots$. If two admins concurrently commit removals while offline:

1. In MLS, one commit wins and the other is **discarded and retried** against the winner's new ratchet tree.
2. Chronolog has **no central ordering server**: every replica independently orders operations by `(authorTimestampMs, author, opId)` and must deterministically converge on the exact same key-group state without discarding offline edits.

Therefore, sub-linear rotation in Chronolog must be **CRDT-native**, **deterministic under replay**, and **100% blind-host verifiable** without trusting any relay or delivery service.

---

## 3. Architecture: Key-Tagged TreeKEM over Structural-Sharing CAS Merkle-DAG

Encrypted payloads and the fold are completely decoupled from how epoch keys are distributed:

- Envelopes only reference `(group, epoch)` (the opaque key-group id is bound in the AEAD AAD) and authenticate against the group epoch's `mailboxVerifyKey`.
- The key-group topic is a normal reducer topic (`chronolog/groups:keyGroups`) whose state, `groups[groupId]`, is plain JSON referencing content-addressed CAS nodes. Each group has its own epochs, policy and tree; the tree's HPKE scope and epoch-key derivation are bound to the group.

### 3.1 Core Data Structure: Structural-Sharing Binary Ratchet Tree (`chronolog-keytree-dag/v1`)

Instead of storing an inline `boxes: { [pk]: Box }` map of size $O(N)$ in `groups[groupId].epochs`, a tree epoch stores:

```json
{
  "epoch": 42,
  "suite": "hpke-tree-mlkem768-aes256gcm",
  "keyCommitment": "<sha256>",
  "mailboxVerifyKey": "<mldsa65-public-key>",
  "treeRef": "cas:sha256-...",
  "leafCount": 4096,
  "activeMembers": ["..."],
  "boxes": {}
}
```

The tree itself is stored as a **structural-sharing binary Merkle-DAG of public CAS nodes** (`writeKeyTreeToCas` / `readKeyTreeFromCas` in `@chronolog/crypto`):

- **Root manifest (`chronolog-keytree-dag/v1`):** Holds `suite`, `epoch`, `leafCount` (a power of two), `treeRootRef`, `leafDirectoryRefs`, and `copathBoxes`. Boxes remain inline within a 128 KiB budget; larger sets use `copathBoxDirectoryRefs`. An updater self-box permits cold boot and one-member recovery.
- **Directory pages (`chronolog-keytree-directory/v1`):** Each typed page (`kind: 'leaves'` or `'boxes'`) holds at most 256 chunk references. Leaf pages cover fixed ranges of 4,096 slots, so inserting one member preserves other pages. At the maximum supported capacity of $2^{20}$ leaves, the root holds at most 256 leaf-page references and 512 box-page references and stays within its 256 KiB budget.
- **Leaf chunks (`chronolog-keytree-leaves/v1`):** Up to 16 `[slot, member, leafPubKeyHash]` triples per fixed slot range, sorted by slot. `chronolog/groups` derives the epoch's member set (`activeMembers`) from these full-size identities, checks eligibility, and rejects duplicate or malformed directory entries.
- **Subtree nodes (`chronolog-keytree-subtree/v1`):** Subtrees of height $\le 2$ pack inline ($\le 7$ nodes, less than 40 KiB including full member identities); higher internal nodes store their own `KeyTreeNodePublic` plus `leftRef`/`rightRef`. Subtrees, directory pages, leaf chunks and 16-box chunks remain within 64 KiB, with explicit `CasNode.links` for the whole closure.
- **Structural sharing & P2P pull:** Changed direct-path nodes, leaf chunks, directory pages and the root receive new hashes. Other pages and subtrees retain their hashes. `missingCasDependencies()` reports missing dependencies to `sync-v3` and HTTP mirrors, and `collectControlReferencedCasHashes()` keeps active tree DAGs pinned across GC. Targeted opening reads the recipient's $O(\log N)$ subtree path and all box pages/chunks, but no leaf directory. Total reads can therefore grow with the number of box chunks in a blank-heavy tree.

### 3.2 Member Removal (Forward Secrecy & PCS) in $O(\log N)$

When an admin removes member at leaf $\ell$:
1. Blank leaf $\ell$ and every node along its direct path to the root.
2. Pick a fresh random `pathSeed` for the updater's own leaf.
3. Walk up the direct path, deriving each parent's `(seed, pubKey)` via `HKDF(childSeed, "chronolog/tree-parent/v1")` and HPKE-sealing each new parent seed **strictly to the copath resolution**. There are at most $\log_2 N$ sibling subtrees, but a blank sibling can resolve to many descendant keys. Include one self-box for the updater's leaf.
4. Derive `epochKey = HKDF(rootSeed, "chronolog/tree-epoch-key/v1:" + scope + ":" + epoch)` and `mailboxVerifyKey = deriveEpochMailboxKeyPair(epochKey).publicKey`.
5. Publish the changed path nodes, directory pages and required box chunks, plus one compact `rotateGroupEpoch` command carrying the `treeRef`.

Every remaining member holds the private seed for at least one node in the copath resolution, decrypts the single box for their ancestor, verifies each derived intermediate `pubKeyHash` against the tree up to `rootSeed`, and obtains `epochKey` in $O(\log N)$ symmetric operations.

### 3.3 Chronolog-Style Undo-Do-Redo for TreeKEM: Key-Tagged TreeKEM (No Delivery Service, No Fork State Machine)

Standard MLS breaks under undo-do-redo because:
1. `epochKey(n)` is cryptographically chained from `epochKey(n-1)`'s linear transcript hash, and
2. Each commit's copath boxes assume exact tree-version parity, so if a concurrent Commit B ($t = 90$) arrives after Commit A ($t = 100$), other replicas cannot "re-encrypt" A's path secret $S_A$ to B's new public keys without knowing $S_A$.

**Key-Tagged TreeKEM** eliminates that conflict completely and makes sub-linear group rotation converge cleanly under pure Chronolog undo-do-redo:

1. **Decouple epoch roots (no linear transcript chain):**
   Each epoch derives `epochKey` from a fresh random `rootSeed` (not chained from the previous epoch's secret). A late-arriving epoch commit never invalidates decryption of another epoch. History reaches backwards separately: each epoch's `$keys` header carries a backward chain link (`prev`, the previous epoch key sealed under this one), so a device holding the current key derives every older key, and a `history: 'from-join'` admission simply rotates without a link.
2. **LWW-per-node public ratchet tree over CAS:**
   Each leaf `(memberPk, ML-KEM-768 wrapKey)` and each internal node `(nodePubKey, updatedAtMs, opId)` merges via Last-Write-Wins under Chronolog's exact `(authorTimestampMs, author, opId)` total order. Every replica and blind host converges bit-for-bit on the same public ratchet tree via standard undo-do-redo replay.
3. **Tag every HPKE copath box by `targetPubKeyHash` (not fragile tree slot version):**
   Each copath lockbox is indexed by `H(targetNodePubKey)` rather than assuming a single linear tree version. Devices retain a small rolling window of their recent node private keys (pruned once the epoch is retired). When Commit B arrives out-of-order and updates overlapping nodes, every remaining member who held `targetNodePubKey` **still decrypts Commit A's box in $O(1)$** during undo-do-redo!
4. **Deterministic `needsRotation` healing + reconnect rewrapping:**
   If Commit B removed Carol while Alice (offline) encrypted Commit A against a tree that still included Carol (which no crypto can retroactively undo once sent), undo-do-redo replay deterministically flags `needsRotation: true` (with the affected `staleGroups`) in `$keys` because the latest epoch's tree of that group still contains a leaf for a member removed in `$admission`. The first online admin emits **one $O(\log N)$ healing commit** excluding both Carol and Dave, and offline peers automatically rewrap any pending ops under the healed epoch (preserving `opId`, `authorTimestampMs`, and signature).

> **Why this beats both vanilla MLS and DCGKA for Chronolog:**
> - Unlike vanilla MLS, it requires **no central Delivery Service** and never forks into an unrecoverable group state.
> - Unlike DCGKA, it requires **no complex pairwise causal ratchet state machine** and scales at $O(\log N)$ per removal with pure PQ `ML-KEM-768` (domain-separated HKDF expands each 32-byte tree-node seed into the 64-byte ML-KEM seed).
> - Optional Phase 2: for ultra-high-churn groups, concurrent disjoint commits can additionally combine their root seeds deterministically in canonical `(authorTimestampMs, author, opId)` order.

### 3.4 Member Addition & Historical Backfill

- **Forward-only addition ($O(\log N)$):** Place the new member into the leftmost blank leaf (or append a new leaf), and seal the current `epochKey` (or current copath seeds) in a single box to the new member.
- **Full-history access (built):** a new device receives only the current epoch key (one box, or its tree leaf); every older epoch key comes from the on-log backward key chain (`prev` = AEAD of K_{N-1} under K_N, bound to the group, both epochs, scopes and commitments). A linked rotation prunes the previous epoch's lockboxes, CAS lockbox set and tree for every holder of the new epoch.

---

## 4. Implementation Summary

All components are live in `@chronolog/crypto`, `@chronolog/materializer`, and `@chronolog/peer-session`:

1. **Structural-sharing CAS Merkle-DAG (`@chronolog/crypto`):** `buildTreeEpochUpdate()`, `openTreeEpoch()`, targeted `openTreeEpochFromCas()`, `writeKeyTreeToCas()`, and `readKeyTreeFromCas()` require `hpke-tree-mlkem768-aes256gcm` for all leaves and internal nodes. Explicit `CasNode.links`, bounded directory pages, copath-box chunks and updater self-recovery boxes preserve the complete retained graph. Targeted opening traverses logarithmic subtree paths plus the box directories/chunks described above.
2. **On-log key groups (`chronolog/groups`):** per-group `distribution: 'flat' | 'tree'`, `policy.autoTreeThreshold` (automatic flat-to-tree switch once member count reaches the threshold), and `policy.history` (`'visible'` default, or `'from-join'` for joins without a backward chain link). Private groups (`chronolog/groups:privateGroups`) are flat only. Also `rotateGroupEpoch` / `createGroup` with a `treeRef` (members derived from the CAS leaf directory, never from caller claims), `needsRotation` (checking `activeMembers ∪ boxes` of every group's latest epoch, reporting `staleGroups`), and `query({ group, member })`.
3. **Unified session API (`@chronolog/peer-session`):** `session.rotateTreeEpoch({ group })`, `session.rotateEpoch({ group })` / `session.removeMember()` / `session.admitMember({ history })` / `session.groups.*` respecting the group's distribution, `autoTreeThreshold`, and `history`, `session.keysNeedsRotation()` (stale members, `staleGroups`, and per-group `maxOpsPerEpoch`), automatic `missingCasDependencies()` + P2P/mirror pull of `treeRef` DAGs, and blind-host per-group `mailboxVerifyKeys` + GC parity.
