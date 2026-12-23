import { keyedMapGet, keyedMapEntries, keyedMapKeys, keyedMapPut, keyedMapFrom } from '../../../../protocol/src/keyed-map.ts';
import { get as casGet } from 'chronolog:cas';
import { sha256, canonicalJson } from 'chronolog:crypto';
import {

/**
 * Standard `chronolog/groups` module: the ONE key-group model for every symmetric key a log
 * distributes. A key group is
 *
 *   { distribution: 'flat' | 'tree', policy, currentEpoch, epochs: { [n]: epoch }, admins?, members? }
 *
 * where a flat epoch carries one write-once HPKE lockbox per recipient (`boxes`, a bucketed keyed
 * map `{ [pk.slice(0, 2)]: { [pk]: box } }`, two-level `{ [pk[0]]: { [pk[1]]: ... } }` beyond 128
 * buckets, per `shared/keyed-map.mjs`; the flat `{ [pk]: box }` form of older states is read as it is and
 * rebuilt on the next grant) and a tree epoch
 * references a public-CAS Key-Tagged TreeKEM DAG (`treeRef`, `chronolog-keytree-dag/v1`). Every epoch
 * commits to its key (`keyCommitment`), names the signed source log that scopes its cryptography
 * (`scopeLogId`), and may publish a derived `mailboxVerifyKey`.
 *
 * Groups live in a registry topic. Two registries share this one rotation / grant / box-validation
 * core (lockbox rules come from `chronolog/keybox`):
 *
 * - `keyGroups` (bound to `$keys`, public): envelope groups. `groups.default` is the log's default
 *   key; every other id is an opaque lowercase 64-hex id, so the blind host learns neither labels nor
 *   which topics a group protects (the topic binding lives in `$reducers.topics[t].group`). Membership
 *   is public: recipients must be `$admission` readers. Grants: an administrator, the member itself,
 *   or the reader recorded as its `admittedBy`; only administrators rotate or `replace`.
 * - `privateGroups` (bound to an encrypted application topic): groups whose existence, membership
 *   (`admins`, `members`) and rotations are sealed inside the encrypted partition. They key row-level
 *   sealed boxes (`chronolog-group-box/v1`) with O(1) member adds and forward-secret removals, and
 *   their recipients must be private-group members. Private groups are flat.
 *
 * `policy` per group: `rotateOnRemove`, `maxOpsPerEpoch` (kernel-enforced per (group, epoch) for
 * envelope groups), `minSuite` (ML-KEM-768), `paddingBucketBytes`, `hideEnvelopeAuthor`,
 * `history` (`'visible'` default | `'from-join'`). Private groups take `minSuite` from the default
 * envelope group's policy.
 *
 * Backward key chain: a rotation to epoch N may carry `prev`, K_{N-1} sealed under K_N
 * (`chronolog-key-chain/v1`, `@chronolog/crypto` `wrapEpochChainLink`; constant size). Holders of
 * the current key derive every older key locally, so a member needs a lockbox for the current epoch
 * only, an admission seals one box, and a linked rotation prunes the previous epoch's per-member
 * material (boxes, CAS lockbox set, tree) for every holder of the new epoch: `$keys` keeps a small
 * header per epoch plus the current epoch's holders. A rotation without `prev` is a chain break
 * whose previous epoch keeps its boxes. `history: 'from-join'` forbids `prev` on a rotation that
 * adds a recipient, so a newcomer never reaches an epoch older than its join.
 */
  HEX32,
  HEX_PUBLIC_KEY,
  CAS_REF,
  SUITE_MLKEM,
  FLAT_SUITES,
  isTreeSuite,
  normalizeSuite,
  suiteAtLeast,
  validateBox,
  validateBoxesMap,
  recipientHoldsSuiteKey,
  parseHexJson,
} from 'chronolog/keybox';
import { getOwn } from '../../../../canonical/src/own-key.ts';



/** @typedef {{ ok: boolean, code?: string, detail?: unknown, [field: string]: any }} Outcome */
export const DEFAULT_GROUP = 'default';
const PRIVATE_GROUP_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}$/;
const DEFAULT_POLICY = { rotateOnRemove: true, minSuite: SUITE_MLKEM, paddingBucketBytes: 0, hideEnvelopeAuthor: false };
const MAX_LEAF_COUNT = 1048576;
const LOCKBOX_SET_FORMAT = 'chronolog-lockbox-set/v1';
const LOCKBOX_BUCKET_FORMAT = 'chronolog-lockboxes/v1';
const BUCKET_KEY = /^[0-9a-f]{2}$/;
/** A grant's boxes in public CAS: `{ format, member, boxes: { [epoch]: box } }` (`grantGroupBoxes.epochBoxesRef`). */
const LOCKBOX_GRANT_FORMAT = 'chronolog-lockbox-grant/v1';

/**
 * Read a flat epoch's lockboxes from a public-CAS lockbox set (`boxesRef`): a root
 * `{ format: 'chronolog-lockbox-set/v1', epoch, buckets: { [pk.slice(0, 2)]: ref } }` linking one
 * node `{ format: 'chronolog-lockboxes/v1', boxes: { [pk]: box } }` per first public-key byte.
 * The op names only the root (content-addressed: it commits to every box), so a rotation over N
 * recipients is O(1) in op bytes; the boxes are validated exactly as inline ones, and a reader
 * finds its own box by reading the root and one bucket. A missing node suspends the op
 * (MissingDependency) until it syncs.
 * @returns {Outcome}
 */
function readLockboxSet(ref, epoch) {
  if (typeof ref !== 'string' || !CAS_REF.test(ref)) return { ok: false, code: 'boxes_ref_invalid' };
  const root = readCasJson(ref);
  if (!root || typeof root !== 'object' || Array.isArray(root) || root.format !== LOCKBOX_SET_FORMAT || root.epoch !== epoch) {
    return { ok: false, code: 'boxes_ref_invalid' };
  }
  const buckets = root.buckets;
  if (!buckets || typeof buckets !== 'object' || Array.isArray(buckets)) return { ok: false, code: 'boxes_ref_invalid' };
  const boxes = {};
  for (const b of Object.keys(buckets).sort()) {
    const bucketRef = buckets[b];
    if (!BUCKET_KEY.test(b) || typeof bucketRef !== 'string' || !CAS_REF.test(bucketRef)) return { ok: false, code: 'boxes_ref_invalid' };
    const node = readCasJson(bucketRef);
    if (!node || node.format !== LOCKBOX_BUCKET_FORMAT || !node.boxes || typeof node.boxes !== 'object' || Array.isArray(node.boxes)) {
      return { ok: false, code: 'boxes_ref_invalid' };
    }
    const keys = Object.keys(node.boxes);
    if (keys.length === 0) return { ok: false, code: 'boxes_ref_invalid' };
    for (const pk of keys) {
      if (!HEX_PUBLIC_KEY.test(pk) || pk.slice(0, 2) !== b) return { ok: false, code: 'boxes_ref_invalid', detail: pk };
      boxes[pk] = node.boxes[pk];
    }
  }
  return { ok: true, boxes };
}

/** Envelope (`$keys`) group ids: `default` or an opaque lowercase 64-hex id. */
export function isPublicGroupId(id) {
  return id === DEFAULT_GROUP || (typeof id === 'string' && HEX32.test(id));
}

export function isPrivateGroupId(id) {
  return typeof id === 'string' && PRIVATE_GROUP_RE.test(id);
}

export function normalizePolicy(raw) {
  const p = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const minSuite = normalizeSuite(p.minSuite, SUITE_MLKEM);
  if (!minSuite || isTreeSuite(minSuite)) return null;
  const paddingBucketBytes = p.paddingBucketBytes === undefined ? 0 : Number(p.paddingBucketBytes);
  if (!Number.isSafeInteger(paddingBucketBytes) || paddingBucketBytes < 0 || paddingBucketBytes > 65536) return null;
  const maxOpsPerEpoch = p.maxOpsPerEpoch === undefined || p.maxOpsPerEpoch === null ? null : Number(p.maxOpsPerEpoch);
  if (maxOpsPerEpoch !== null && (!Number.isSafeInteger(maxOpsPerEpoch) || maxOpsPerEpoch < 1)) return null;
  const autoTreeThreshold = p.autoTreeThreshold === undefined || p.autoTreeThreshold === null ? null : Number(p.autoTreeThreshold);
  if (autoTreeThreshold !== null && (!Number.isSafeInteger(autoTreeThreshold) || autoTreeThreshold < 2 || autoTreeThreshold > MAX_LEAF_COUNT)) return null;
  const history = p.history === undefined || p.history === null ? 'visible' : p.history;
  if (history !== 'visible' && history !== 'from-join') return null;
  return {
    rotateOnRemove: p.rotateOnRemove !== false,
    ...(maxOpsPerEpoch !== null ? { maxOpsPerEpoch } : {}),
    ...(autoTreeThreshold !== null ? { autoTreeThreshold } : {}),
    ...(history !== 'visible' ? { history } : {}),
    minSuite,
    paddingBucketBytes,
    hideEnvelopeAuthor: p.hideEnvelopeAuthor === true,
  };
}

export function normalizeDistribution(raw) {
  if (raw === undefined || raw === null || raw === 'flat') return 'flat';
  return raw === 'tree' ? 'tree' : null;
}

export function emptyGroup(policy, distribution) {
  return { distribution: distribution || 'flat', policy: policy || DEFAULT_POLICY, currentEpoch: -1, epochs: {} };
}

/** A stored group record with a valid policy and distribution (defaults filled in). */
export function groupView(raw) {
  const g = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  return {
    ...g,
    distribution: normalizeDistribution(g.distribution) || 'flat',
    policy: normalizePolicy(g.policy) || DEFAULT_POLICY,
    currentEpoch: Number.isSafeInteger(g.currentEpoch) ? g.currentEpoch : -1,
    epochs: g.epochs && typeof g.epochs === 'object' && !Array.isArray(g.epochs) ? g.epochs : {},
  };
}

/** Every epoch header names its cryptographic log scope and suite explicitly. */
/** @returns {Outcome} */
function epochHeader(input, policy, scopeLogId) {
  if (typeof input.scopeLogId !== 'string' || !HEX32.test(input.scopeLogId)) return { ok: false, code: 'epoch_scope_invalid' };
  if (input.scopeLogId !== scopeLogId) return { ok: false, code: 'epoch_scope_mismatch' };
  if (!HEX32.test(input.keyCommitment || '')) return { ok: false, code: 'key_commitment_invalid' };
  if (input.mailboxVerifyKey !== undefined && !HEX_PUBLIC_KEY.test(input.mailboxVerifyKey || '')) return { ok: false, code: 'mailbox_key_invalid' };
  if (input.recipientKey !== undefined && !/^[0-9a-f]{2368}$/.test(input.recipientKey || '')) return { ok: false, code: 'recipient_key_invalid' };
  if (input.suite === undefined || input.suite === null) return { ok: false, code: 'suite_required' };
  const suite = normalizeSuite(input.suite, null);
  if (!suite) return { ok: false, code: 'suite_invalid' };
  if (!suiteAtLeast(suite, policy.minSuite)) return { ok: false, code: 'suite_below_minimum' };
  return { ok: true, suite };
}

function readCasJson(ref, maxBytes) {
  // casGet trips an uncatchable host-level MissingDependency interrupt when the node has not synced yet.
  const raw = casGet(ref);
  let node;
  try { node = JSON.parse(raw); } catch { return null; }
  if (maxBytes !== undefined && (!node || typeof node.bytesHex !== 'string' || node.bytesHex.length > maxBytes * 2)) return null;
  return node && typeof node === 'object' ? parseHexJson(node.bytesHex) : null;
}

/**
 * Read a Key-Tagged TreeKEM DAG root + leaf directory from public CAS and derive its member set.
 * The full tree (internal nodes, copath boxes) is validated by readers in @chronolog/crypto.
 * @returns {Outcome}
 */
function readTreeMembers(treeRef, epoch, suite) {
  const root = readCasJson(treeRef, 256 * 1024);
  if (!root || typeof root !== 'object' || Array.isArray(root) || root.format !== 'chronolog-keytree-dag/v1') return { ok: false, code: 'tree_invalid' };
  if (root.epoch !== epoch || root.suite !== suite) return { ok: false, code: 'tree_header_mismatch' };
  const leafCount = root.leafCount;
  if (!Number.isSafeInteger(leafCount) || leafCount < 2 || leafCount > MAX_LEAF_COUNT || (leafCount & (leafCount - 1)) !== 0) {
    return { ok: false, code: 'tree_invalid' };
  }
  const maxLeafChunks = Math.ceil(leafCount / 16);
  const maxLeafPages = Math.ceil(maxLeafChunks / 256);
  if (typeof root.treeRootRef !== 'string' || !CAS_REF.test(root.treeRootRef) || !Array.isArray(root.leafDirectoryRefs) ||
      root.leafDirectoryRefs.length < 1 || root.leafDirectoryRefs.length > maxLeafPages || !Array.isArray(root.copathBoxes) || root.copathBoxes.length > leafCount * 2) {
    return { ok: false, code: 'tree_invalid' };
  }
  if (root.copathBoxDirectoryRefs !== undefined) {
    if (root.copathBoxes.length !== 0 || !Array.isArray(root.copathBoxDirectoryRefs) || root.copathBoxDirectoryRefs.length < 1 ||
        root.copathBoxDirectoryRefs.length > Math.ceil(Math.ceil(leafCount * 2 / 16) / 256) ||
        new Set(root.copathBoxDirectoryRefs).size !== root.copathBoxDirectoryRefs.length) return { ok: false, code: 'tree_invalid' };
    for (const ref of root.copathBoxDirectoryRefs) {
      if (typeof ref !== 'string' || !CAS_REF.test(ref)) return { ok: false, code: 'tree_invalid' };
    }
  }
  const slots = new Set();
  const members = [];
  const seen = new Set();
  const pageRefs = new Set();
  const chunkRefs = new Set();
  let previousPage = -1;
  let previousSlot = -1;
  let previousChunkIndex = -1;
  for (const pageRef of root.leafDirectoryRefs) {
    if (typeof pageRef !== 'string' || !CAS_REF.test(pageRef) || pageRefs.has(pageRef)) return { ok: false, code: 'tree_invalid' };
    pageRefs.add(pageRef);
    const page = readCasJson(pageRef, 64 * 1024);
    if (!page || page.format !== 'chronolog-keytree-directory/v1' || page.kind !== 'leaves' ||
        !Number.isSafeInteger(page.index) || page.index <= previousPage || page.index >= maxLeafPages ||
        !Array.isArray(page.refs) || page.refs.length < 1 || page.refs.length > 256) return { ok: false, code: 'tree_invalid' };
    previousPage = page.index;
    for (const ref of page.refs) {
    if (typeof ref !== 'string' || !CAS_REF.test(ref) || chunkRefs.has(ref)) return { ok: false, code: 'tree_invalid' };
    chunkRefs.add(ref);
    if (chunkRefs.size > maxLeafChunks) return { ok: false, code: 'tree_invalid' };
    const chunk = readCasJson(ref, 64 * 1024);
    if (!chunk || chunk.format !== 'chronolog-keytree-leaves/v1' || !Array.isArray(chunk.leaves) || chunk.leaves.length < 1 || chunk.leaves.length > 16) return { ok: false, code: 'tree_invalid' };
    /** @type {any} */
    let chunkIndex;
    for (const entry of chunk.leaves) {
      if (!Array.isArray(entry) || entry.length !== 3) return { ok: false, code: 'tree_invalid' };
      const [slot, member, hash] = entry;
      if (!Number.isSafeInteger(slot) || slot <= previousSlot || slot >= leafCount || slots.has(slot)) return { ok: false, code: 'tree_invalid' };
      const entryChunk = Math.floor(slot / 16);
      if (entryChunk <= previousChunkIndex || Math.floor(entryChunk / 256) !== page.index || (chunkIndex !== undefined && chunkIndex !== entryChunk)) return { ok: false, code: 'tree_invalid' };
      chunkIndex = entryChunk;
      previousSlot = slot;
      if (typeof member !== 'string' || !HEX_PUBLIC_KEY.test(member) || seen.has(member) || typeof hash !== 'string' || !HEX32.test(hash)) {
        return { ok: false, code: 'tree_invalid' };
      }
      slots.add(slot);
      seen.add(member);
      members.push(member);
    }
    previousChunkIndex = chunkIndex;
    }
  }
  if (members.length === 0) return { ok: false, code: 'tree_empty' };
  members.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return { ok: true, leafCount, members };
}

/**
 * Append the next epoch to `group`: a TreeKEM epoch when the input carries `treeRef` (every
 * leaf checked by `treeMember(pk)`), otherwise a flat epoch (`boxes`, every recipient checked by
 * `recipient(pk)`). The group's `distribution` is the kind members author by default; both kinds
 * are accepted so a concurrent rotation authored before a distribution change is never lost.
 * Returns { ok, group, epoch, suite } or { ok: false, code }.
 * @returns {Outcome}
 */
export function rotateGroup(group, input, options) {
  const epoch = input.epoch;
  if (!Number.isSafeInteger(epoch) || epoch !== group.currentEpoch + 1) return { ok: false, code: 'epoch_sequence_invalid' };
  const prevEntry = epoch > 0 ? group.epochs[String(epoch - 1)] || null : null;
  if (input.prev !== undefined && (!prevEntry || !isChainLink(input.prev))) return { ok: false, code: 'chain_link_invalid' };
  let entry;
  let suite;
  if (input.treeRef !== undefined) {
    if (!options.treeMember) return { ok: false, code: 'tree_epoch_unsupported' };
    const header = epochHeader(input, group.policy, options.scopeLogId);
    if (!header.ok) return header;
    if (!isTreeSuite(header.suite)) return { ok: false, code: 'suite_invalid' };
    if (typeof input.treeRef !== 'string' || !CAS_REF.test(input.treeRef)) return { ok: false, code: 'tree_ref_invalid' };
    const tree = readTreeMembers(input.treeRef, epoch, header.suite);
    if (!tree.ok) return tree;
    if (typeof options.prefetch === 'function') options.prefetch(tree.members);
    for (const pk of tree.members) {
      if (!options.treeMember(pk)) return { ok: false, code: 'tree_member_not_eligible', detail: pk };
    }
    const additional=validateBoxesMap(input.boxes || {},{minSuite:group.policy.minSuite,recipient:options.recipient});
    if(!additional.ok)return additional;
    suite = header.suite;
    entry = {
      epoch,
      suite,
      scopeLogId: input.scopeLogId,
      keyCommitment: input.keyCommitment,
      ...(input.mailboxVerifyKey ? { mailboxVerifyKey: input.mailboxVerifyKey } : {}),
      ...(input.recipientKey ? { recipientKey: input.recipientKey } : {}),
      treeRef: input.treeRef,
      leafCount: tree.leafCount,
      activeMembers: tree.members,
      boxes: keyedMapFrom(Object.keys(additional.boxes).sort().map(pk=>[pk,additional.boxes[pk]])),
    };
  } else {
    const header = epochHeader(input, group.policy, options.scopeLogId);
    if (!header.ok) return header;
    if (isTreeSuite(header.suite)) return { ok: false, code: 'suite_invalid' };
    let rawBoxes = input.boxes;
    if (input.boxesRef !== undefined) {
      if (input.boxes !== undefined) return { ok: false, code: 'boxes_ref_invalid' };
      const set = readLockboxSet(input.boxesRef, epoch);
      if (!set.ok) return set;
      rawBoxes = set.boxes;
      if (typeof options.prefetch === 'function') options.prefetch(Object.keys(rawBoxes));
    }
    const boxesRes = validateBoxesMap(rawBoxes, { minSuite: group.policy.minSuite, recipient: options.recipient });
    if (!boxesRes.ok) return boxesRes;
    suite = header.suite;
    entry = {
      epoch,
      suite,
      scopeLogId: input.scopeLogId,
      keyCommitment: input.keyCommitment,
      ...(input.mailboxVerifyKey ? { mailboxVerifyKey: input.mailboxVerifyKey } : {}),
      ...(input.recipientKey ? { recipientKey: input.recipientKey } : {}),
      // A CAS set stays named (hosts keep its nodes: control state references them) and the state
      // records only who holds the epoch (`activeMembers`, sorted); later grants are inline.
      ...(input.boxesRef !== undefined
        ? { boxesRef: input.boxesRef, activeMembers: Object.keys(boxesRes.boxes).sort(), boxes: {} }
        : { boxes: keyedMapFrom(Object.keys(boxesRes.boxes).sort().map(pk => [pk, boxesRes.boxes[pk]])) }),
    };
  }
  const holders = epochHolders(entry);
  const epochs = { ...group.epochs };
  if (input.prev !== undefined) {
    // A newcomer under `history: 'from-join'` must not reach older epochs through the chain.
    if (group.policy.history === 'from-join') {
      const before = epochHolders(prevEntry);
      for (const pk of holders) if (!before.has(pk)) return { ok: false, code: 'history_from_join', detail: pk };
    }
    entry = { ...entry, prev: { nonce: input.prev.nonce, ciphertext: input.prev.ciphertext } };
    epochs[String(epoch - 1)] = pruneEpoch(prevEntry, holders);
  }
  epochs[String(epoch)] = entry;
  return { ok: true, epoch, suite, group: { ...group, currentEpoch: epoch, epochs } };
}

const CHAIN_NONCE = /^[0-9a-f]{48}$/;
const CHAIN_CIPHERTEXT = /^[0-9a-f]{98}$/;
/** A `chronolog-key-chain/v1` link: exactly `{ nonce, ciphertext }` (24-byte salt, 49-byte AEAD of a 32-byte key). */
function isChainLink(link) {
  return Boolean(link) && typeof link === 'object' && !Array.isArray(link) && Object.keys(link).length === 2 &&
    typeof link.nonce === 'string' && CHAIN_NONCE.test(link.nonce) &&
    typeof link.ciphertext === 'string' && CHAIN_CIPHERTEXT.test(link.ciphertext);
}

/**
 * The previous epoch after a linked rotation: its header (commitment, scope, suite, mailbox key,
 * own chain link) plus the per-member material of only those holders that do NOT hold the new
 * epoch (removed or concurrently-missed members keep what they already held; everyone else reaches
 * this epoch through the new epoch's chain link). Old lockbox sets and trees are no longer named
 * once nobody depends on them, so hosts may collect them.
 */
function pruneEpoch(entry, nextHolders) {
  const residualBoxes = keyedMapEntries(entry.boxes).filter(e => !nextHolders.has(e[0]));
  const residualActive = Array.isArray(entry.activeMembers) ? entry.activeMembers.filter(pk => !nextHolders.has(pk)) : [];
  /** @type {Record<string, unknown>} */
  const out = {
    epoch: entry.epoch,
    suite: entry.suite,
    scopeLogId: entry.scopeLogId,
    keyCommitment: entry.keyCommitment,
    ...(entry.mailboxVerifyKey ? { mailboxVerifyKey: entry.mailboxVerifyKey } : {}),
    ...(entry.recipientKey ? { recipientKey: entry.recipientKey } : {}),
    ...(entry.prev ? { prev: entry.prev } : {}),
    boxes: keyedMapFrom(residualBoxes),
  };
  if (residualActive.length > 0) {
    out.activeMembers = residualActive;
    if (entry.treeRef) { out.treeRef = entry.treeRef; out.leafCount = entry.leafCount; }
    if (entry.boxesRef) out.boxesRef = entry.boxesRef;
  }
  return out;
}

/**
 * Write-once lockboxes for `input.member` in existing flat epochs (`input.epochBoxes`).
 * `memberRecord` is the member's wrap-key record (or null when unknown); `allowReplace` lets an
 * administrator overwrite a box.
 * @returns {Outcome}
 */
export function grantGroup(group, input, options) {
  let epochBoxes = input.epochBoxes;
  let stored = null;
  if (input.epochBoxesRef !== undefined) {
    // Boxes in a public-CAS grant node; the state keeps only `{ ref }` per (epoch, member), so
    // admissions into a large group grow `$keys` by ~150 bytes per held epoch, not a box.
    if (input.epochBoxes !== undefined || typeof input.epochBoxesRef !== 'string' || !CAS_REF.test(input.epochBoxesRef)) return { ok: false, code: 'grant_boxes_invalid' };
    const node = readCasJson(input.epochBoxesRef);
    if (!node || node.format !== LOCKBOX_GRANT_FORMAT || node.member !== input.member) return { ok: false, code: 'grant_boxes_invalid' };
    epochBoxes = node.boxes;
    stored = { ref: input.epochBoxesRef };
  }
  if (!HEX_PUBLIC_KEY.test(input.member || '') || !epochBoxes || typeof epochBoxes !== 'object' || Array.isArray(epochBoxes)) {
    return { ok: false, code: 'grant_boxes_invalid' };
  }
  const epochs = { ...group.epochs };
  const skipped = [];
  for (const [epKey, rawBox] of Object.entries(epochBoxes)) {
    const existing = epochs[epKey];
    if (!existing) return { ok: false, code: 'epoch_missing' };
    // The chain reaches older epochs from the current one, so only the current epoch takes boxes.
    // A box for an older epoch (a grant authored before a concurrent rotation) is skipped, not an
    // error, so the admission carrying it still applies; an administrator may still repair one.
    if (existing.epoch !== group.currentEpoch && options.allowHistory !== true) { skipped.push(existing.epoch); continue; }
    // A tree epoch takes write-once flat boxes too (a reader admitted after it, until the next
    // tree rotation adds its leaf): the box seals the same epoch key under the same grant rules.
    const holds = keyedMapGet(existing.boxes, input.member) !== undefined ||
      (Array.isArray(existing.activeMembers) && existing.activeMembers.includes(input.member));
    const res = validateBox(rawBox, group.policy.minSuite);
    if (!res.ok) return res;
    if (!recipientHoldsSuiteKey(options.memberRecord, res.suite)) return { ok: false, code: 'box_recipient_key_missing', detail: input.member };
    // Independent holders seal the same epoch with fresh ML-KEM randomness.
    // Concurrent grants preserve the first box; only an explicit admin repair
    // replaces it. Still validate incoming suites and recipients before skipping.
    if (holds && options.allowReplace !== true) { skipped.push(existing.epoch); continue; }
    epochs[epKey] = { ...existing, boxes: keyedMapPut(existing.boxes, input.member, stored || res.box) };
  }
  return { ok: true, group: { ...group, epochs }, skipped };
}

/** Members holding an epoch (flat box recipients, tree leaves, recipients of a CAS lockbox set). */
export function epochHolders(entry) {
  const out = new Set();
  if (!entry) return out;
  if (Array.isArray(entry.activeMembers)) for (const pk of entry.activeMembers) out.add(pk);
  for (const pk of keyedMapKeys(entry.boxes)) out.add(pk);
  return out;
}

export function latestEpoch(group) {
  return group && group.currentEpoch >= 0 && group.epochs ? group.epochs[String(group.currentEpoch)] || null : null;
}

/** Epochs of `group` addressed to `member` (box, tree leaf, or a box in the epoch's CAS lockbox set). */
export function memberEpochs(group, member) {
  const out = {};
  for (const [ep, entry] of Object.entries(group.epochs || {})) {
    const box = keyedMapGet(entry.boxes, member);
    const hasBox = Boolean(box);
    const inTree = Array.isArray(entry.activeMembers) && entry.activeMembers.includes(member);
    if (hasBox || inTree) {
      out[ep] = {
        epoch: entry.epoch,
        suite: entry.suite,
        scopeLogId: entry.scopeLogId,
        keyCommitment: entry.keyCommitment,
        ...(hasBox ? { box } : {}),
        ...(entry.treeRef ? { treeRef: entry.treeRef } : {}),
        ...(entry.boxesRef && inTree ? { boxesRef: entry.boxesRef } : {}),
      };
    }
  }
  return out;
}

function sortedKeys(list) {
  return Array.from(new Set(list.filter(k => typeof k === 'string' && HEX_PUBLIC_KEY.test(k)))).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

// ---------------------------------------------------------------------------------------------
// Public envelope-group registry (`$keys`).
// ---------------------------------------------------------------------------------------------

function isAdmin(ctx, author) { return ctx.can('administrator', author); }
function isReader(ctx, author) { return ctx.can('reader', author); }
function isGuardian(ctx, author) { return ctx.can('guardian', author); }

/**
 * Reader eligibility + member records (wrap keys, admittedBy) of just the keys an operation names,
 * through `$admission`'s `{ kind: 'members', publicKeys }` query: `publicKeys` are fetched in
 * one read up front, any other key on first use. Never reads the whole roster, so a grant costs
 * O(1) in the roster size.
 */
function rosterOf(ctx, publicKeys, atMs) {
  const cache = new Map();
  const atMsField = typeof atMs === 'number' && Number.isFinite(atMs) ? { atMs } : {};
  const prefetch = (pks) => {
    const want = [];
    for (const pk of pks) if (typeof pk === 'string' && !cache.has(pk) && !want.includes(pk)) want.push(pk);
    if (want.length === 0) return;
    const r = ctx.query('$admission', { kind: 'members', publicKeys: want, ...atMsField });
    if (!r || typeof r !== 'object' || want.some(pk => !Object.prototype.hasOwnProperty.call(r, pk))) {
      // An `$admission` without the per-key query (an older pinned module): read the roster.
      const roster = ctx.query('$admission', { kind: 'roster' });
      const readers = roster && Array.isArray(roster.readers) ? roster.readers : [];
      const list = roster && Array.isArray(roster.members) ? roster.members : [];
      for (const pk of want) {
        const m = list.find(x => x && x.publicKey === pk) || null;
        cache.set(pk, { reader: readers.includes('*') || readers.includes(pk), member: m && typeof m === 'object' ? m : null });
      }
      return;
    }
    for (const pk of want) {
      const e = r[pk];
      cache.set(pk, {
        reader: Boolean(e && e.reader === true),
        member: e && e.member && typeof e.member === 'object' ? e.member : null,
      });
    }
  };
  prefetch(Array.isArray(publicKeys) ? publicKeys : []);
  const entry = (pk) => { prefetch([pk]); return cache.get(pk) || { reader: false, member: null }; };
  return {
    prefetch,
    isReader(pk) { return entry(pk).reader; },
    member(pk) { return entry(pk).member; },
    /** validateBoxesMap recipient callback: readers only. */
    recipient(pk) { const e = entry(pk); return e.reader ? (e.member || true) : null; },
  };
}

function boxKeys(input) {
  return input && input.boxes && typeof input.boxes === 'object' && !Array.isArray(input.boxes) ? Object.keys(input.boxes) : [];
}

/** Who may write grant boxes for `member`: an admin, the member itself, or the reader that admitted it. */
function canGrantFor(ctx, roster, author, member) {
  if (isAdmin(ctx, author)) return true;
  if (!isReader(ctx, author)) return false;
  if (author === member) return true;
  const rec = roster.member(member);
  return Boolean(rec && rec.admittedBy === author);
}

function keysState(state) {
  const s = state && typeof state === 'object' && !Array.isArray(state) ? state : {};
  const groups = s.groups && typeof s.groups === 'object' && !Array.isArray(s.groups) ? s.groups : {};
  return { ...s, groups: groups[DEFAULT_GROUP] ? groups : { ...groups, [DEFAULT_GROUP]: emptyGroup() } };
}

function groupIdOf(input) {
  return input.group === undefined ? DEFAULT_GROUP : input.group;
}

// A followed operation retains its original signed logId. An explicitly admitted historical
// import retains the verified source's cryptographic scope, even though its outer author/time
// belong to the destination. The destination target/role gates still run before this reducer.
function epochScope(tx) { return tx.importedFrom ? tx.importedFrom.logId : tx.logId; }

function receiveBridgeValid(b) {
  const e=b?.sourceRecipient;
  return b && typeof b==='object' && Object.keys(b).sort().join(',')==='groups,id,source,sourceRecipient' && HEX32.test(b.id || '') && HEX32.test(b.source || '') &&
    e && typeof e==='object' && HEX_PUBLIC_KEY.test(e.mailboxVerifyKey || '') && /^[0-9a-f]{2368}$/.test(e.recipientKey || '') &&
    ((Object.keys(e).sort().join(',')==='enrollment,mailboxVerifyKey,recipientKey' && HEX32.test(e.enrollment || '')) ||
     (Object.keys(e).sort().join(',')==='epoch,group,keyCommitment,mailboxVerifyKey,recipientKey,rotateOnRemove,scopeLogId' &&
      isPublicGroupId(e.group) && Number.isSafeInteger(e.epoch) && e.epoch>=0 && HEX32.test(e.scopeLogId || '') && HEX32.test(e.keyCommitment || '') && e.rotateOnRemove===true)) &&
    Array.isArray(b.groups) && b.groups.length>0 && b.groups.length<=8 && b.groups.every((g,i)=>isPublicGroupId(g) && (i===0 || b.groups[i-1]<g));
}
function receiveBridgeLive(row,ctx) {
  if(!row || row.revoked || !ctx.query('$admission',{kind:'authorityPolicy',source:row.bridge.source}))return false;
  const b=row.bridge;
  const projection = b.sourceRecipient.enrollment ? {kind:'query',topic:'$admission',input:{kind:'recoveryRecipient'}} :
    {kind:'query',topic:'$keys',input:{kind:'currentEpoch',group:b.sourceRecipient.group}};
  const r=ctx.observe(b.source,projection);
  return r?.status==='verified' && r.result?.present===true && r.result.value && Object.keys(b.sourceRecipient).every(k=>r.result.value[k]===b.sourceRecipient[k]) && Object.keys(r.result.value).length===Object.keys(b.sourceRecipient).length;
}
function receiveBridgeRecipients(cur,gid,ctx) {
  const result={};
  for(const row of Object.values(cur.receiveBridges || {}))if(row.bridge.groups.includes(gid) && receiveBridgeLive(row,ctx)) {
    const e=row.bridge.sourceRecipient;
    result[e.mailboxVerifyKey]={publicKey:e.mailboxVerifyKey,wrapKey:e.recipientKey};
  }
  return result;
}

export const keyGroups = {
  reduce(state, tx, ctx) {
    const cur = keysState(state);
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };

    if(input.action==='createReceiveBridge' || input.action==='revokeReceiveBridge') {
      if(!isAdmin(ctx,tx.author))return {ok:false,code:'admin_required'};
      const bridges=cur.receiveBridges || {};
      if(input.action==='revokeReceiveBridge') {
        if(!HEX32.test(input.id || '') || !Object.hasOwn(bridges,input.id))return {ok:false,code:'receive_bridge_missing'};
        return {ok:true,state:{...cur,receiveBridges:{...bridges,[input.id]:{...bridges[input.id],revoked:true}}}};
      }
      const b=input.bridge;
      // The administrator records a binding, not an assertion that the source is current.
      // Only live recipient queries below may use it to release keys.
      if(!receiveBridgeValid(b) || b.source===tx.logId)return {ok:false,code:'receive_bridge_invalid'};
      if(Object.hasOwn(bridges,b.id) || Object.keys(bridges).length>=128)return {ok:false,code:'receive_bridge_exists_or_limit'};
      if(Object.values(bridges).some(row=>row.bridge.sourceRecipient.mailboxVerifyKey===b.sourceRecipient.mailboxVerifyKey && row.bridge.sourceRecipient.recipientKey!==b.sourceRecipient.recipientKey && row.bridge.groups.some(g=>b.groups.includes(g))))return {ok:false,code:'receive_bridge_recipient_conflict'};
      if(b.groups.some(g=>!Object.hasOwn(cur.groups, g) || cur.groups[g].policy?.history==='from-join'))return {ok:false,code:'receive_bridge_history_unsupported'};
      return {ok:true,state:{...cur,receiveBridges:{...bridges,[b.id]:{bridge:b,revoked:false}}}};
    }

    if (input.action === 'setPolicy') {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
      const gid = groupIdOf(input);
      if (!isPublicGroupId(gid) || !Object.hasOwn(cur.groups, gid)) return { ok: false, code: 'group_not_found' };
      const group = groupView(cur.groups[gid]);
      const policy = normalizePolicy({ ...group.policy, ...(input.policy || {}) });
      if (!policy) return { ok: false, code: 'invalid_keys_policy' };
      const distribution = input.distribution === undefined ? group.distribution : normalizeDistribution(input.distribution);
      if (!distribution) return { ok: false, code: 'invalid_keys_policy' };
      return {
        ok: true,
        state: { ...cur, groups: { ...cur.groups, [gid]: { ...group, distribution, policy } } },
        events: [{ topic: '$keys.policy_updated', payload: { group: gid, distribution, policy } }],
      };
    }

    if (input.action === 'createGroup') {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
      const gid = input.group;
      if (typeof gid !== 'string' || !HEX32.test(gid)) return { ok: false, code: 'group_id_invalid' };
      if (Object.hasOwn(cur.groups, gid)) return { ok: false, code: 'group_exists' };
      const base = groupView(cur.groups[DEFAULT_GROUP]);
      const policy = input.policy === undefined ? base.policy : normalizePolicy(input.policy);
      if (!policy) return { ok: false, code: 'invalid_keys_policy' };
      const distribution = normalizeDistribution(input.distribution);
      if (!distribution) return { ok: false, code: 'invalid_keys_policy' };
      const roster = rosterOf(ctx, boxKeys(input), tx.authorTimestampMs);
      const rotated = rotateGroup(emptyGroup(policy, distribution), input, { scopeLogId: epochScope(tx), recipient: roster.recipient, treeMember: roster.isReader, prefetch: roster.prefetch });
      if (!rotated.ok) return rotated;
      return {
        ok: true,
        state: { ...cur, groups: { ...cur.groups, [gid]: rotated.group } },
        events: [{ topic: '$keys.group_created', payload: { group: gid, distribution, suite: rotated.suite } }],
      };
    }

    if (input.action === 'suspendGroupEpoch') {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
      const gid = groupIdOf(input), group = getOwn(cur.groups, gid);
      if (!isPublicGroupId(gid) || !group || gid === DEFAULT_GROUP || input.epoch !== group.currentEpoch)
        return { ok: false, code: 'epoch_sequence_invalid' };
      const holders = epochHolders(latestEpoch(group));
      if (!holders.has(input.member) || holders.has(tx.author)) return { ok: false, code: 'rotation_required' };
      return { ok: true, state: { ...cur, groups: { ...cur.groups,
        [gid]: { ...group, minimumWriteEpoch: group.currentEpoch + 1 } } } };
    }

    if (input.action === 'rotateGroupEpoch') {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
      const gid = groupIdOf(input);
      if (!isPublicGroupId(gid) || !Object.hasOwn(cur.groups, gid)) return { ok: false, code: 'group_not_found' };
      const roster = rosterOf(ctx, boxKeys(input), tx.authorTimestampMs);
      const previous = groupView(cur.groups[gid]);
      if (gid !== DEFAULT_GROUP && previous.currentEpoch >= 0 && !epochHolders(latestEpoch(previous)).has(tx.author)) return { ok: false, code: 'group_holder_required' };
      if (previous.minimumWriteEpoch > previous.currentEpoch) {
        const old = latestEpoch(previous);
        if (input.keyCommitment === old.keyCommitment) return { ok: false, code: 'fresh_group_key_required' };
      }
      const required = ctx.query('$publications', {kind:'retainedReleaseKeys', group:gid});
      const ids = [...new Set((Array.isArray(required) ? required : []).map(r => r.epoch + '/' + r.id))].sort();
      const wraps = input.releaseKeys || {};
      if (!wraps || typeof wraps !== 'object' || Array.isArray(wraps) || Object.keys(wraps).sort().join(',') !== ids.join(',') ||
          ids.some(id => !isChainLink(wraps[id]))) return {ok:false, code:'release_key_coverage_mismatch'};
      const bridges=receiveBridgeRecipients(cur,gid,ctx);
      const rotated = rotateGroup(groupView(cur.groups[gid]), input, { scopeLogId: epochScope(tx), recipient: pk=>roster.recipient(pk) || bridges[pk] || null, treeMember: roster.isReader, prefetch: roster.prefetch });
      if (!rotated.ok) return rotated;
      return {
        ok: true,
        state: { ...cur, groups: { ...cur.groups, [gid]: {...rotated.group, releaseKeys:wraps} } },
        events: [{ topic: '$keys.group_rotated', payload: { group: gid, epoch: rotated.epoch, suite: rotated.suite } }],
      };
    }

    if (input.action === 'grantGroupBoxes') {
      const gid = groupIdOf(input);
      if (!isPublicGroupId(gid) || !Object.hasOwn(cur.groups, gid)) return { ok: false, code: 'group_not_found' };
      if (!HEX_PUBLIC_KEY.test(input.member || '')) return { ok: false, code: 'grant_boxes_invalid' };
      const roster = rosterOf(ctx, [input.member], tx.authorTimestampMs);
      const bridge=receiveBridgeRecipients(cur,gid,ctx)[input.member];
      if (!roster.isReader(input.member) && !bridge) return { ok: false, code: 'member_not_authorized' };
      const view = groupView(cur.groups[gid]);
      if (view.minimumWriteEpoch > view.currentEpoch) return { ok: false, code: 'group_rotation_pending' };
      // A reader holding a non-default group's latest epoch may also grant it (it could share the key anyway).
      const holderGrant = gid !== DEFAULT_GROUP && isReader(ctx, tx.author) && epochHolders(latestEpoch(view)).has(tx.author);
      if (bridge ? !isAdmin(ctx,tx.author) : !holderGrant && !canGrantFor(ctx, roster, tx.author, input.member)) return { ok: false, code: 'grant_not_authorized' };
      // Under `history: 'from-join'` a current-epoch box opens the whole chain below it, so only an
      // administrator (trusted to know the member's join) or the member itself may grant one.
      if (view.policy.history === 'from-join' && !isAdmin(ctx, tx.author) && tx.author !== input.member) return { ok: false, code: 'history_from_join' };
      const granted = grantGroup(view, input, {
        memberRecord: bridge || roster.member(input.member),
        allowReplace: input.replace === true && isAdmin(ctx, tx.author),
        allowHistory: isAdmin(ctx, tx.author),
      });
      if (!granted.ok) return granted;
      return {
        ok: true,
        state: { ...cur, groups: { ...cur.groups, [gid]: granted.group } },
        events: [{ topic: '$keys.group_granted', payload: { group: gid, member: input.member, ...(granted.skipped.length > 0 ? { skipped: granted.skipped } : {}) } }],
      };
    }

    if (input.action === 'setRecoveryVault') {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
      const vault = input.vault;
      if (!vault || typeof vault.nonce !== 'string' || typeof vault.ciphertext !== 'string') {
        return { ok: false, code: 'recovery_vault_invalid' };
      }
      if (!input.guardianShares || typeof input.guardianShares !== 'object') {
        return { ok: false, code: 'guardian_shares_invalid' };
      }
      const guardianShares = {};
      for (const [pk, item] of Object.entries(input.guardianShares)) {
        if (!HEX_PUBLIC_KEY.test(pk) || !item || !Number.isSafeInteger(item.index) || item.index < 1 || item.index > 255) {
          return { ok: false, code: 'guardian_share_invalid' };
        }
        const res = validateBox(item.box, SUITE_MLKEM);
        if (!res.ok) return { ok: false, code: 'guardian_share_invalid' };
        guardianShares[pk] = { index: item.index, box: res.box };
      }
      return {
        ok: true,
        state: { ...cur, recovery: { vault: { nonce: vault.nonce, ciphertext: vault.ciphertext }, guardianShares } },
        events: [{ topic: '$keys.recovery_vault_updated', payload: { guardians: Object.keys(guardianShares).length } }],
      };
    }

    if (input.action === 'submitRecoveryShare') {
      if (!isGuardian(ctx, tx.author)) return { ok: false, code: 'guardian_required' };
      const res = validateBox(input.box, SUITE_MLKEM);
      if (!HEX_PUBLIC_KEY.test(input.member || '') || !Number.isSafeInteger(input.index) || input.index < 1 || input.index > 255 || !res.ok) {
        return { ok: false, code: 'recovery_share_invalid' };
      }
      const recoveryGrants = { ...(cur.recoveryGrants || {}) };
      const forMember = { ...(recoveryGrants[input.member] || {}) };
      forMember[tx.author] = { index: input.index, box: res.box };
      recoveryGrants[input.member] = forMember;
      return {
        ok: true,
        state: { ...cur, recoveryGrants },
        events: [{ topic: '$keys.recovery_share_submitted', payload: { member: input.member, guardian: tx.author } }],
      };
    }

    return { ok: false, code: 'unknown_action' };
  },

  query(state, input, ctx) {
    const cur = keysState(state);
    if (!input || typeof input !== 'object') return cur;
    if(input.kind==='receiveBridgeRecipients')return Object.values(receiveBridgeRecipients(cur,groupIdOf(input),ctx));
    if(input.kind==='receiveBridge') {
      const row=getOwn(cur.receiveBridges, input.id);
      if(!row)return null;
      const live=receiveBridgeLive(row,ctx),b=row.bridge,epochs=[];
      for(const gid of b.groups) {
        const group=groupView(cur.groups[gid]),e=latestEpoch(group);
        if (group.minimumWriteEpoch > group.currentEpoch) return null;
        if(!e)continue;
        let box=keyedMapGet(e.boxes,b.sourceRecipient.mailboxVerifyKey);
        if(!box && e.boxesRef)box=readLockboxSet(e.boxesRef,e.epoch).boxes?.[b.sourceRecipient.mailboxVerifyKey];
        const chain=[];
        let chainCommitment=sha256('chronolog/receive-bridge-chain/v1');
        let link=e;
        while(link) {
          if(chain.length>=1024)throw new Error('receive_bridge_chain_limit');
          chain.push({epoch:link.epoch,scopeLogId:link.scopeLogId,keyCommitment:link.keyCommitment,mailboxHash:sha256(link.mailboxVerifyKey),...(link.prev?{prev:link.prev}:{})});
          chainCommitment=sha256(chainCommitment+':'+canonicalJson(chain[chain.length-1]));
          if(!link.prev)break;
          link=group.epochs[String(link.epoch-1)];
          if(!link)throw new Error('receive_bridge_chain_missing');
        }
        epochs.push({group:gid,epoch:e.epoch,scopeLogId:e.scopeLogId,keyCommitment:e.keyCommitment,mailboxVerifyKey:e.mailboxVerifyKey,box:box || null,chainCommitment});
      }
      return {bridge:b,live,capability:ctx.query('$admission',{kind:'authorityPolicy',source:b.source})?.capability || 'member',epochs};
    }
    if (input.kind === 'policy') {
      const gid = groupIdOf(input);
      const g = Object.hasOwn(cur.groups, gid) ? groupView(cur.groups[gid]) : null;
      return g ? { distribution: g.distribution, ...g.policy } : null;
    }
    if (input.kind === 'group') {
      const gid = groupIdOf(input);
      return Object.hasOwn(cur.groups, gid) ? groupView(cur.groups[gid]) : null;
    }
    if (input.kind === 'releaseKeyAvailable') {
      const group = getOwn(cur.groups, groupIdOf(input));
      return !!group && !(group.minimumWriteEpoch > group.currentEpoch) && (group.currentEpoch === input.epoch ||
        Object.hasOwn(group.releaseKeys || {}, input.epoch + '/' + input.id));
    }
    if (input.kind === 'currentEpoch') {
      const gid = groupIdOf(input), g = Object.hasOwn(cur.groups, gid) ? groupView(cur.groups[gid]) : null;
      const epoch = g ? latestEpoch(g) : null;
      return epoch && !(g.minimumWriteEpoch > g.currentEpoch) ? {group:gid,epoch:g.currentEpoch,keyCommitment:epoch.keyCommitment,
        recipientKey:epoch.recipientKey || null,
        mailboxVerifyKey:epoch.mailboxVerifyKey || null,scopeLogId:epoch.scopeLogId,
        rotateOnRemove:g.policy.rotateOnRemove === true} : null;
    }
    if (input.kind === 'groups') return Object.keys(cur.groups).sort();
    if (input.kind === 'needsRotation') {
      // Members still holding a group's latest epoch but no longer readers in $admission.
      const stale = new Set();
      const staleGroups = [];
      for (const gid of Object.keys(cur.groups).sort()) {
        let groupStale = false;
        const epoch = latestEpoch(groupView(cur.groups[gid]));
        const exposed = epoch && typeof ctx.keyExposures === 'function' ? ctx.keyExposures(gid,epoch.keyCommitment,epoch.mailboxVerifyKey) : [];
        const recipients = new Set([...epochHolders(epoch), ...exposed.map(r => r.publicKey)]);
        const roster = rosterOf(ctx,[...recipients]);
        const bridges=receiveBridgeRecipients(cur,gid,ctx);
        const pending = r => r.wrapKey && (bridges[r.publicKey]?.wrapKey===r.wrapKey || ctx.query('$admission',{kind:'receiveAllowed',publicKey:r.publicKey,wrapKey:r.wrapKey,group:gid,
          epoch:epoch.epoch,scopeLogId:epoch.scopeLogId,keyCommitment:epoch.keyCommitment,mailboxVerifyKey:epoch.mailboxVerifyKey})===true);
        for (const r of exposed) {
          const member = roster.member(r.publicKey);
          if (r.wrapKey && (!member || member.wrapKey !== r.wrapKey) && !pending(r)) { stale.add(r.publicKey); groupStale = true; }
        }
        for (const pk of recipients) {
          if (!isReader(ctx, pk) && !exposed.some(r=>r.publicKey===pk && pending(r))) { stale.add(pk); groupStale = true; }
        }
        if (groupStale) staleGroups.push(gid);
      }
      const staleMembers = Array.from(stale).sort();
      return { needsRotation: staleMembers.length > 0, staleMembers, staleGroups };
    }
    if (input.kind === 'mailboxKeys') {
      const out = {};
      for (const [gid, raw] of Object.entries(cur.groups)) {
        const map = {};
        for (const [ep, entry] of Object.entries(groupView(raw).epochs)) {
          if (entry && typeof entry.mailboxVerifyKey === 'string') map[ep] = entry.mailboxVerifyKey;
        }
        out[gid] = map;
      }
      return out;
    }
    if (typeof input.recoveryFor === 'string') {
      const vault = cur.recovery ? cur.recovery.vault : null;
      const shares = getOwn(cur.recoveryGrants, input.recoveryFor) ?? {};
      return { vault, shares };
    }
    if (typeof input.guardianShareFor === 'string') {
      return getOwn(cur.recovery?.guardianShares, input.guardianShareFor) ?? null;
    }
    if (typeof input.member === 'string') {
      const gid = groupIdOf(input);
      const g = Object.hasOwn(cur.groups, gid) ? groupView(cur.groups[gid]) : emptyGroup();
      return { group: gid, currentEpoch: g.currentEpoch, memberEpochs: memberEpochs(g, input.member) };
    }
    return cur;
  },
};

// ---------------------------------------------------------------------------------------------
// Private group registry (an encrypted application topic).
// ---------------------------------------------------------------------------------------------

function privateMinSuite(ctx) {
  try {
    const p = ctx.query('$keys', { kind: 'policy' });
    if (p && typeof p === 'object' && FLAT_SUITES.includes(p.minSuite)) return p.minSuite;
  } catch { /* custom $keys without the policy query */ }
  return SUITE_MLKEM;
}

/** Log member records (wrap keys) of the keys a box check names (`get(pk)`: record or null). */
function logMembers(ctx, publicKeys) {
  const roster = rosterOf(ctx, publicKeys);
  return { get: pk => roster.member(pk) };
}

/** Box recipients must be (next) group members; known log members must hold a key of the box suite. */
function memberRecipient(memberSet, records) {
  return pk => (memberSet.has(pk) ? (records.get(pk) || true) : null);
}

export const privateGroups = {
  reduce(state, tx, ctx) {
    if (!ctx.can('writer')) return { ok: false, code: 'writer_required' };
    const groups = state && typeof state === 'object' && state.groups && typeof state.groups === 'object' ? { ...state.groups } : {};
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const gid = isPrivateGroupId(input.group) ? input.group : null;
    if (!gid) return { ok: false, code: 'group_id_invalid' };
    const minSuite = privateMinSuite(ctx);
    const done = (group, event) => ({ ok: true, state: { groups: { ...groups, [gid]: group } }, events: [event] });

    if (input.action === 'createGroup') {
      if (Object.hasOwn(groups, gid)) return { ok: false, code: 'group_exists' };
      const admins = sortedKeys([tx.author, ...(Array.isArray(input.admins) ? input.admins : [])]);
      const members = sortedKeys([...admins, ...(Array.isArray(input.members) ? input.members : [])]);
      if (input.history !== undefined && input.history !== 'visible' && input.history !== 'from-join') return { ok: false, code: 'invalid_keys_policy' };
      const policy = { ...DEFAULT_POLICY, minSuite, ...(input.history === 'from-join' ? { history: 'from-join' } : {}) };
      const base = { ...emptyGroup(policy, 'flat'), admins, members };
      const rotated = rotateGroup(base, { ...input, epoch: 0 }, { scopeLogId: epochScope(tx), recipient: memberRecipient(new Set(members), logMembers(ctx, boxKeys(input))) });
      if (!rotated.ok) return rotated;
      return done(rotated.group, { topic: 'groups.created', payload: { group: gid, members: members.length } });
    }

    const raw = getOwn(groups, gid);
    if (!raw) return { ok: false, code: 'group_not_found' };
    const group = { ...groupView(raw), policy: { ...groupView(raw).policy, minSuite } };
    const admins = Array.isArray(raw.admins) ? raw.admins : [];
    const members = Array.isArray(raw.members) ? raw.members : [];
    const isGroupAdmin = admins.includes(tx.author);

    if (input.action === 'addMember') {
      if (!isGroupAdmin) return { ok: false, code: 'group_admin_required' };
      if (!HEX_PUBLIC_KEY.test(input.member || '')) return { ok: false, code: 'invalid_member' };
      let next = { ...group, members: sortedKeys([...members, input.member]), admins: input.admin === true ? sortedKeys([...admins, input.member]) : admins };
      if (input.epochBoxes !== undefined && Object.keys(input.epochBoxes || {}).length > 0) {
        // Under 'from-join' a newcomer is keyed by a fresh unlinked epoch, never by a current box.
        if (group.policy.history === 'from-join' && !members.includes(input.member)) return { ok: false, code: 'history_from_join' };
        const granted = grantGroup(next, input, { memberRecord: logMembers(ctx, [input.member]).get(input.member), allowReplace: false, allowHistory: true });
        if (!granted.ok) return granted;
        next = granted.group;
      }
      return done(next, { topic: 'groups.member_added', payload: { group: gid, member: input.member } });
    }

    // Write-once backfill. Only a group admin or the member itself may write a member's boxes, so
    // another member cannot front-run a newcomer with undecryptable garbage.
    if (input.action === 'grantGroupBoxes') {
      if (!isGroupAdmin && !(members.includes(tx.author) && tx.author === input.member)) return { ok: false, code: 'group_admin_required' };
      if (!members.includes(input.member)) return { ok: false, code: 'member_not_in_group' };
      const granted = grantGroup(group, input, { memberRecord: logMembers(ctx, [input.member]).get(input.member), allowReplace: isGroupAdmin && input.replace === true, allowHistory: isGroupAdmin });
      if (!granted.ok) return granted;
      return done(granted.group, { topic: 'groups.boxes_granted', payload: { group: gid, member: input.member } });
    }

    if (input.action === 'removeMember' || input.action === 'rotateGroupEpoch') {
      if (!isGroupAdmin) return { ok: false, code: 'group_admin_required' };
      let nextMembers = members;
      let nextAdmins = admins;
      if (input.action === 'removeMember') {
        if (!HEX_PUBLIC_KEY.test(input.member || '')) return { ok: false, code: 'invalid_member' };
        nextMembers = members.filter(m => m !== input.member);
        nextAdmins = admins.filter(a => a !== input.member);
        if (nextAdmins.length === 0) return { ok: false, code: 'last_group_admin_required' };
      }
      // Every new-epoch lockbox must go to a remaining member (never to a removed or foreign key).
      const rotated = rotateGroup(group, input, { scopeLogId: epochScope(tx), recipient: memberRecipient(new Set(nextMembers), logMembers(ctx, boxKeys(input))) });
      if (!rotated.ok) return rotated;
      return done({ ...rotated.group, admins: nextAdmins, members: nextMembers }, {
        topic: input.action === 'removeMember' ? 'groups.member_removed' : 'groups.rotated',
        payload: { group: gid, epoch: rotated.epoch, ...(input.member ? { member: input.member } : {}) },
      });
    }

    return { ok: false, code: 'unknown_action' };
  },

  query(state, input) {
    const groups = state && typeof state === 'object' && state.groups && typeof state.groups === 'object' ? state.groups : {};
    if (!input || typeof input !== 'object') return { groups };
    if (input.kind === 'list') return Object.keys(groups).sort();
    const g = typeof input.group === 'string' ? getOwn(groups, input.group) : undefined;
    if (input.kind === 'group') return g || null;
    if (input.kind === 'members') return g && Array.isArray(g.members) ? g.members : [];
    if (input.kind === 'canAccess' && typeof input.actor === 'string') return Boolean(g && Array.isArray(g.members) && g.members.includes(input.actor));
    if (input.kind === 'isAdmin' && typeof input.actor === 'string') return Boolean(g && Array.isArray(g.admins) && g.admins.includes(input.actor));
    return { groups };
  },
};

// ---------------------------------------------------------------------------------------------
// Member policy of one envelope group (`g.<id>.members`, inside the group's own partition).
// ---------------------------------------------------------------------------------------------

const MEMBER_SELECTOR = /^(?:owner|agents|home-recovery|role:(?:admin|writer|reader)|account:[A-Za-z0-9._:@+-]{1,128}|pk:[0-9a-f]{3904})$/;
const MAX_POLICY_SELECTORS = 256;

/** A normalized policy `{ label?, members, agents? }` (selectors sorted, deduplicated), or null when invalid. */
export function normalizeMemberPolicy(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (raw.label !== undefined && (typeof raw.label !== 'string' || raw.label.length < 1 || raw.label.length > 64)) return null;
  if (!Array.isArray(raw.members) || raw.members.length > MAX_POLICY_SELECTORS) return null;
  for (const m of raw.members) if (typeof m !== 'string' || !MEMBER_SELECTOR.test(m)) return null;
  if (raw.agents !== undefined && typeof raw.agents !== 'boolean') return null;
  const members = Array.from(new Set(raw.members)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return { ...(raw.label === undefined ? {} : { label: raw.label }), members, ...(raw.agents === false ? { agents: false } : {}) };
}

/**
 * Who a key group is meant for, kept encrypted under the group itself so only its members read
 * it (the label and the selectors never reach the public log). Selectors: `owner` (the owner
 * accounts), `role:admin|writer|reader` (members holding at least that role), `account:<id>`,
 * `agents` (agent members) and `pk:<hex>`; `agents: false` keeps every agent out except by
 * `pk:`. Peer-session `group-policy.ts` resolves them.
 * Administrators write it (`setPolicy`, last writer wins in canonical
 * order); admitting members evaluate it to grant the group's key (`session.admitMember`).
 */
export const memberPolicy = {
  reduce(state, tx, ctx) {
    if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
    const input = tx.payload;
    if (!input || typeof input !== 'object' || input.action !== 'setPolicy') return { ok: false, code: 'unknown_action' };
    const policy = normalizeMemberPolicy(input.policy);
    if (!policy) return { ok: false, code: 'member_policy_invalid' };
    const revision = (state && Number.isSafeInteger(state.revision) ? state.revision : -1) + 1;
    return { ok: true, state: { ...policy, revision }, events: [{ topic: 'groups.policy_set', payload: { revision } }] };
  },
  query(state) {
    return state && typeof state === 'object' ? state : null;
  },
};

/**
 * Pending key-group work for members who hold (or are meant to hold) a group, written by an
 * administrator that must not learn the group's key (a page agent excluded from it): each request
 * is a `chronolog-sealed/v1` box addressed to the devices that can act on it (`put`), removed once
 * done (`resolve`). Bound to an encrypted default-group topic; ids are opaque 64-hex.
 */
export const groupRequests = {
  reduce(state, tx, ctx) {
    if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
    const input = tx.payload;
    const requests = state && typeof state === 'object' && state.requests && typeof state.requests === 'object' ? { ...state.requests } : {};
    if (!input || typeof input !== 'object' || !HEX32.test(input.id || '')) return { ok: false, code: 'invalid_input' };
    if (input.action === 'put') {
      const box = input.box;
      if (!box || typeof box !== 'object' || Array.isArray(box) || box.format !== 'chronolog-sealed/v1' || !box.boxes || typeof box.boxes !== 'object') {
        return { ok: false, code: 'request_box_invalid' };
      }
      requests[input.id] = { box, author: tx.author, atMs: Number(tx.authorTimestampMs) };
      return { ok: true, state: { requests }, events: [{ topic: 'groups.request_put', payload: { id: input.id } }] };
    }
    if (input.action === 'resolve') {
      if (!requests[input.id]) return { ok: true, state: { requests }, events: [] };
      delete requests[input.id];
      return { ok: true, state: { requests }, events: [{ topic: 'groups.request_resolved', payload: { id: input.id } }] };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state) {
    return state && typeof state === 'object' && state.requests && typeof state.requests === 'object' ? state.requests : {};
  },
};
