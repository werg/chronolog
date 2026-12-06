import { SIGNING_PUBLIC_KEY_HEX as HEX_PUBLIC_KEY, SIGNATURE_HEX as HEX_SIGNATURE, WRAP_KEY_HEX as HEX_MLKEM, HOST_ATTESTATION_DOMAIN, HOST_ATTESTATION_MAX_AGE_MS, HOST_ATTESTATION_SKEW_MS, HOST_PASS_CAPABILITIES, HOST_PASS_DEFAULT_MAX_AGE_MS, HOST_PASS_MAX_MAX_AGE_MS, HOST_PASS_SATISFIES } from '../../../../protocol/src/standard-constants.ts';
import { authorizeLogTarget, normalizeLogTargets } from './shared/log-targets.mjs';
export { authorizeLogTarget };
import { keyedMapGet, keyedMapKeys, keyedMapValues, keyedMapSome, keyedMapPut, keyedMapDelete, keyedMapFrom } from '../../../../protocol/src/keyed-map.ts';
import { normalizePartitionOrNull as normalizePartition, partitionKey, partitionsOverlap } from '../../../../protocol/src/partition.ts';
import { reducersUpdate } from './shared/reducers-state.mjs';
import { verifyMLDSA65, canonicalJson, sha256 } from 'chronolog:crypto';

/**
 * Unified `chronolog/admission` standard module: ONE state-defined `$admission` topic combining
 * - `reduce(state, tx, ctx)`: membership/roles/scopes/invites/guardians/multisig/open-mode,
 *   time-scoped history admission rules (`open`, `signed-frontier`, `threshold-quorum`,
 *   `member-quorum`, `optimistic-challenge`, `merkle-anchor`, `pinned-checkpoint`),
 *   signal/relay rules, and per-topic access declarations.
 * - `authorize(state, tx, ctx)`: kernel-enforced fail-closed global authorization gate
 *   (local topic reducers can only monotonically tighten, never weaken).
 * - `authorizeLogTarget(state, tx, ctx)`: independent target precondition for all operations,
 *   including admission-only changes and verified imports; defaults to this log alone.
 * - `admit(state, { logId, ops, evidence, pinnedFrontier }, ctx)`: pure read-only history
 *   admission over candidate operations and external evidence (checkpoints, quorum seals,
 *   fraud proofs, Merkle/L1 anchors, surgical descent checkpoints).
 * - `query(state, input, ctx)`: universal `{ kind: 'can' | 'members' | 'roster' | 'signals' | 'schedule' | 'minClientVersion' | 'logTargets' | 'guardians' }` API
 *   (`{ kind: 'signals', author }` resolves the first-match signal rules that apply to one author;
 *   `{ kind: 'members', publicKeys }` returns `{ [publicKey]: { member, reader } }` for just those keys).
 *
 * State shape: `members` is a bucketed keyed map (`shared/keyed-map.mjs`): `{ [pk.slice(0, 2)]: { [pk]:
 * record } }` while it spans at most 128 buckets, `{ [pk[0]]: { [pk[1]]: { [pk]: record } } }`
 * beyond (attested and open records also name their `publicKey`), in all three presets, so
 * checking, admitting or updating one member reads one record and rewrites one bucket plus at most
 * 128 (one level) or 32 (two levels) index entries. The roster query still lists members sorted by
 * public key. Older shapes are read as they are: the flat keyed map (`{ [publicKey]: record }`, a
 * genesis document or an older pinned module) and the array form of logs created before members
 * were keyed. The next write stores the bucketed form.
 *
 * All three presets (`attestedAdmission`, `openAdmission`, `multisigAdmission`) are built by
 * `defineAdmission(model)` from one shared core (rotateWrapKey, common admin control actions,
 * authorize, admit, roster/query). `createAdmission({ base, ... })` overlays custom hooks on any preset.
 *
 * The attested policy (`$admission.admission`) is set at genesis and then changed only field by
 * field (`setMode`, `setOwnerGrant`, `setAgentGrant`, `pinHostKey`, `setPasses`, `addAccount`/`removeAccount`,
 * `createInvite`/`revokeInvite`, `removeMember`, `setGroupPolicy`), so concurrent edits of
 * different fields by offline administrators compose in canonical order instead of overwriting
 * each other. Single-valued fields are last-writer-wins registers in canonical order; set-valued
 * fields (`accounts`, `invites`, `removed`) change only through add/remove actions.
 *
 * Security rules enforced here:
 * - An attestation-backed admission by a non-administrator reader grants exactly the role the
 *   on-log policy pre-authorizes for the attested subject (`grant` for an owner account,
 *   `agentGrant` for an agent of one, for another device of an account that is already a member
 *   the role of its highest-ranked member device, the invite's role for an invite), administrator included:
 *   the authority comes from the policy plus the host attestation, never from the admitter. The
 *   member's `subject` must equal the attested one (`subject: 'agent'` is the `agent` capability).
 * - Invite caps are kernel-enforced: `invites[i].uses` counts the new members admitted under the
 *   invite in canonical order, and a non-administrator admission beyond `maxUses` is rejected
 *   (`invite_exhausted`); one authored at or after an invite's `expiresAtMs` is rejected
 *   (`invite_expired`).
 * - Host attestations (`setMember` + `attestation`) are `chronolog/host-attestation/v2` signatures over
 *   a payload whose `logId` must equal `ctx.logId` and whose `expiresAtMs` must exceed the admitting
 *   operation's `authorTimestampMs`, and its `issuedAt` must satisfy
 *   `issuedAt - HOST_ATTESTATION_SKEW_MS <= authorTimestampMs <= issuedAt + HOST_ATTESTATION_MAX_AGE_MS`
 *   (`@chronolog/protocol`; 2 min and 1 h); attested `wrapKey` must match the member record.
 * - Host passes: a host-attestation/v2 record with `grant: 'pass'`, `capabilities` and
 *   `expiresAtMs`, carried in `OperationCore.attestation` (`tx.attestation`), lets its `publicKey`
 *   act as a writer without becoming a member, when the policy's `passes`
 *   (`{ maxAgeMs, minIssuedAtMs?, capabilities }`, `capabilities` a subset of `['writer']`; set at
 *   genesis or by an administrator's `setPasses`, `null` disables) is on, the pass is signed by
 *   `admission.hostKey`, and `issuedAt - skew <= authorTimestampMs < expiresAtMs`,
 *   `authorTimestampMs <= issuedAt + maxAgeMs`, `issuedAt >= minIssuedAtMs`. A pass satisfies only
 *   `writer`, `member` and `reader` (never administrator, publisher, guardian or a scope), is
 *   ignored in paranoid mode and for blocked authors, and never admits a member (`setMember`
 *   refuses any record whose `grant` is not `member`, `attestation_grant_mismatch`). The kernel
 *   rejects every op carrying an attestation on a private log (`attestation_private_log`).
 * - Every admitted member records `admittedBy` (the admitting operation's author), which
 *   `chronolog/groups` uses to restrict who may write the member's write-once lockboxes.
 * - With `$keys.groups[g].policy.rotateOnRemove` (default), removing a reader (or revoking its `reader` flag)
 *   is rejected unless an earlier update of the same operation already rotated every `$keys` key
 *   group whose latest epoch the member holds (`rotation_required`).
 */

const HEX32 = /^[0-9a-f]{64}$/;




function sortedKeys(list) {
  return Array.from(new Set(list)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function byPublicKey(a, b) {
  return a.publicKey < b.publicKey ? -1 : a.publicKey > b.publicKey ? 1 : 0;
}

const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function isPlainMap(v) { return Boolean(v) && typeof v === 'object' && !Array.isArray(v); }

/**
 * `canonicalJson(value)` without a host call for the small, printable-ASCII JSON a signed message
 * is (a host attestation payload): the exact text the `chronolog:crypto` builtin returns. Only
 * values whose encoding cannot differ between engines take the local path (null, booleans, safe
 * integers, printable-ASCII strings and keys, arrays and plain objects, well inside the builtin's
 * node, depth and size limits); anything else goes to the builtin, which also keeps its errors.
 */
const CANONICAL_PRINTABLE = /^[ -~]*$/;
function canonicalText(value) {
  let nodes = 0;
  const visit = (v, depth) => {
    if (depth > 16 || ++nodes > 1024) return null;
    if (v === null) return 'null';
    const t = typeof v;
    if (t === 'string') return CANONICAL_PRINTABLE.test(v) ? JSON.stringify(v) : null;
    if (t === 'boolean') return v ? 'true' : 'false';
    if (t === 'number') return Number.isSafeInteger(v) ? String(v) : null;
    if (t !== 'object') return null;
    if (Array.isArray(v)) {
      let out = '[';
      for (let i = 0; i < v.length; i++) {
        const s = visit(v[i], depth + 1);
        if (s === null) return null;
        out += (i === 0 ? '' : ',') + s;
      }
      return out + ']';
    }
    const proto = Object.getPrototypeOf(v);
    if (proto !== Object.prototype && proto !== null) return null;
    const keys = Object.keys(v).sort();
    let out = '{';
    for (let i = 0; i < keys.length; i++) {
      if (!CANONICAL_PRINTABLE.test(keys[i])) return null;
      const s = visit(v[keys[i]], depth + 1);
      if (s === null) return null;
      out += (i === 0 ? '' : ',') + JSON.stringify(keys[i]) + ':' + s;
    }
    return out + '}';
  };
  const text = visit(value, 0);
  return text !== null && text.length <= 8192 ? text : canonicalJson(value);
}

/** The signed message of a `chronolog/host-attestation/v2` payload. */
function hostAttestationMessage(payload) {
  return canonicalText([HOST_ATTESTATION_DOMAIN, payload]);
}





/**
 * Member records live in a bucketed keyed map (`members`, one or two index levels, see the
 * keyed-map helpers above), so admitting, checking or updating one member copies one bucket and
 * its index path: a control op costs O(change), not O(roster). Lists (roster,
 * history admission) are built on demand, sorted by public key.
 */
function memberIn(map, pk) {
  const m = keyedMapGet(map, pk);
  return m === undefined ? null : m;
}
function putMember(map, record) {
  return keyedMapPut(map, record.publicKey, record);
}
function memberList(map) {
  return keyedMapValues(map);
}

/**
 * The members map of a state. Bucketed and flat keyed maps are read as they are (lookups handle
 * both; the first write stores the bucketed form). The array form of logs created before members
 * were keyed (their genesis is immutable) is rebuilt: each record under its own publicKey, later
 * entries winning, entries without a valid publicKey dropped.
 */
function membersMap(raw) {
  if (Array.isArray(raw)) {
    const byKey = new Map();
    for (const m of raw) if (m && typeof m === 'object' && HEX_PUBLIC_KEY.test(m.publicKey || '')) byKey.set(m.publicKey, m);
    return keyedMapFrom([...byKey.entries()]);
  }
  return isPlainMap(raw) ? raw : {};
}

/**
 * The `attested` record of a member (P2): the host attestation its admission op carried, kept so
 * any replica can re-verify it against `admission.hostKey`. Null when absent or malformed.
 */
function attestedRecord(raw, publicKey) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const att = raw.attestation;
  if (typeof raw.accountId !== 'string' || raw.accountId.length < 1 || raw.accountId.length > 256) return null;
  if (typeof raw.subject !== 'string' || raw.subject.length < 1 || raw.subject.length > 64) return null;
  if (!att || typeof att !== 'object' || !HEX_SIGNATURE.test(att.signature || '') || !att.payload || typeof att.payload !== 'object' || Array.isArray(att.payload)) return null;
  if (att.payload.publicKey !== publicKey || att.payload.accountId !== raw.accountId) return null;
  return { accountId: raw.accountId, subject: raw.subject, attestation: { payload: att.payload, signature: att.signature } };
}

/** `attested` for a member admitted with a verified host attestation (subject `device` when unnamed). */
function attestedFrom(attestation, publicKey) {
  const p = attestation && attestation.payload;
  if (!p || typeof p.accountId !== 'string') return null;
  const subject = typeof p.subject === 'string' && p.subject.length > 0 ? p.subject : 'device';
  return attestedRecord({ accountId: p.accountId, subject, attestation }, publicKey);
}

/**
 * A member record. `keepAttested` carries an existing `attested` record forward (wrap-key
 * rotation); it is otherwise dropped, so no input can set it: only `setMember` with a verified host
 * attestation records one.
 */
function normalizeMember(m, keepAttested) {
  if (!m || typeof m !== 'object' || !HEX_PUBLIC_KEY.test(m.publicKey || '') || m.pqWrapKey !== undefined ||
      (m.wrapKey !== undefined && m.wrapKey !== null && !HEX_MLKEM.test(m.wrapKey))) {
    throw new Error('INVALID_MEMBER');
  }
  const scopes = Array.isArray(m.scopes)
    ? sortedKeys(m.scopes.filter(s => typeof s === 'string' && s.length > 0 && s.length <= 128))
    : undefined;
  const expiresAtMs = m.expiresAtMs !== undefined && m.expiresAtMs !== null && Number.isSafeInteger(m.expiresAtMs)
    ? m.expiresAtMs
    : undefined;
  return {
    publicKey: m.publicKey,
    ...(m.observation === undefined ? {} : {observation:normalizeObservation(m.observation)}),
    ...(m.wrapKey ? { wrapKey: m.wrapKey } : {}),
    ...(typeof m.label === 'string' && m.label.length > 0 ? { label: m.label } : {}),
    ...(typeof m.subject === 'string' && m.subject.length > 0 ? { subject: m.subject } : {}),
    ...(scopes && scopes.length > 0 ? { scopes } : {}),
    ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
    ...(typeof m.admittedBy === 'string' && HEX_PUBLIC_KEY.test(m.admittedBy) ? { admittedBy: m.admittedBy } : {}),
    ...(keepAttested === true && typeof m.accountId==='string' ? {accountId:m.accountId} : {}),
    ...(keepAttested === true && typeof m.membershipId==='string' ? {membershipId:m.membershipId} : {}),
    ...(keepAttested === true && attestedRecord(m.attested, m.publicKey) ? { attested: attestedRecord(m.attested, m.publicKey) } : {}),
    reader: Boolean(m.reader),
    writer: Boolean(m.writer),
    administrator: Boolean(m.administrator),
    publisher: Boolean(m.publisher),
  };
}

// A maintained condition (1-hop or bounded N-hop via 'require', up to 4 delegation links) is independently verified by the kernel on every replay.
const MAX_DELEGATION_DEPTH = 4;
function singleObservationSatisfied(c, ctx) {
  if (!c || !ctx) return false;
  if (c.source === ctx.logId && c.projection?.kind === 'authority') {
    if (c.exportName || typeof ctx.query !== 'function') return false;
    const { kind, ...args } = c.projection.query;
    const value = ctx.query('$authority', { query: kind, arguments: args });
    return canonicalJson(value) === canonicalJson(c.expected);
  }
  if (typeof ctx.observe !== 'function') return false;
  const o = ctx.observe(c.source, c.projection);
  return o.status === 'verified' && o.result && o.result.present &&
    canonicalJson(o.result.value) === canonicalJson(c.expected) &&
    (!c.exportName || (o.disclosures || []).some(d => d.permitted && d.target === ctx.logId && d.exportName === c.exportName));
}
function observationSatisfied(member, ctx) {
  // A printed Home recovery credential must stop receiving fresh keys as soon as
  // its native authorization is disabled or its controller epoch is replaced.
  if (member?.subject === 'keyring' && member.scopes?.includes('keyring:recovery')) {
    if (!ctx || typeof ctx.query !== 'function') return false;
    const authority = ctx.query('$authority', { query: 'view', arguments: {} });
    const policy = ctx.query('$authority', { query: 'controllers', arguments: {} });
    if (!authority?.available || !authority.recovery || authority.recovery.key !== member.publicKey || authority.recovery.epoch !== policy?.epoch) return false;
  }
  const c = member && member.observation;
  if (!c) return true;
  if (!singleObservationSatisfied(c, ctx)) return false;
  if (Array.isArray(c.require)) {
    for (const extra of c.require) {
      if (!singleObservationSatisfied(extra, ctx)) return false;
    }
  }
  return true;
}
function normalizeSingleObservation(c) {
  const p = c && c.projection;
  if (!c || !HEX32.test(c.source || '') || !p || c.expected === undefined ||
      (c.exportName !== undefined && !/^[a-z][a-z0-9_-]{0,63}$/.test(c.exportName))) throw new Error('INVALID_MEMBER_OBSERVATION');
  let projection;
  if (p.kind === 'authority' && p.query?.kind === 'authorized' && HEX32.test(p.query.generation || '') && HEX_PUBLIC_KEY.test(p.query.publicKey || '') && HEX_MLKEM.test(p.query.wrapKey || '') && HEX32.test(p.query.target || '') && /^[a-z][a-z0-9:_-]{0,63}$/.test(p.query.capability || ''))
    projection = { kind: 'authority', query: { kind: 'authorized', generation: p.query.generation, publicKey: p.query.publicKey, wrapKey: p.query.wrapKey, target: p.query.target, capability: p.query.capability } };
  else if (p.kind === 'authority' && p.query?.kind === 'delegated' && HEX32.test(p.query.generation || '') && HEX32.test(p.query.delegateLogId || '') && HEX32.test(p.query.target || '') && /^[a-z][a-z0-9:_-]{0,63}$/.test(p.query.capability || '') &&
      (p.query.delegateCapability === undefined || /^[a-z][a-z0-9:_-]{0,63}$/.test(p.query.delegateCapability)) &&
      (p.query.minMaxDepth === undefined || (typeof p.query.minMaxDepth === 'number' && Number.isInteger(p.query.minMaxDepth) && p.query.minMaxDepth >= 1 && p.query.minMaxDepth <= MAX_DELEGATION_DEPTH)))
    projection = {
      kind: 'authority',
      query: {
        kind: 'delegated',
        generation: p.query.generation,
        delegateLogId: p.query.delegateLogId,
        target: p.query.target,
        capability: p.query.capability,
        ...(p.query.delegateCapability === undefined ? {} : { delegateCapability: p.query.delegateCapability }),
        ...(p.query.minMaxDepth === undefined ? {} : { minMaxDepth: p.query.minMaxDepth }),
      },
    };
  else if (typeof p.topic === 'string' && p.kind === 'json-path' && Array.isArray(p.path) && p.path.length <= 32 && p.path.every(k => typeof k === 'string' && k.length <= 256))
    projection = { kind: p.kind, topic: p.topic, path: p.path };
  else if (typeof p.topic === 'string' && p.kind === 'query' && p.input !== undefined && JSON.stringify(p.input).length <= 16384)
    projection = { kind: p.kind, topic: p.topic, input: p.input };
  else throw new Error('INVALID_MEMBER_OBSERVATION');
  return { source: c.source, projection, expected: c.expected, ...(c.exportName === undefined ? {} : { exportName: c.exportName }) };
}
function normalizeObservation(c) {
  const base = normalizeSingleObservation(c);
  if (c.require === undefined) return base;
  if (!Array.isArray(c.require) || c.require.length === 0 || c.require.length > MAX_DELEGATION_DEPTH) throw new Error('INVALID_MEMBER_OBSERVATION');
  return { ...base, require: c.require.map(normalizeSingleObservation) };
}

function isMemberExpired(member, atMs) {
  if (!member || member.expiresAtMs === undefined || member.expiresAtMs === null) return false;
  if (!Number.isSafeInteger(atMs) || atMs <= 0) return false;
  return atMs > member.expiresAtMs;
}

function queryMembersList(members, role) {
  if (role === 'members') return members;
  if (role === 'readers') return sortedKeys(members.filter(m => m.reader === true).map(m => m.publicKey));
  if (role === 'writers') return sortedKeys(members.filter(m => m.writer === true || m.administrator === true).map(m => m.publicKey));
  if (role === 'administrators') return sortedKeys(members.filter(m => m.administrator === true).map(m => m.publicKey));
  if (role === 'publishers') return sortedKeys(members.filter(m => m.publisher === true || m.administrator === true).map(m => m.publicKey));
  return [];
}

/**
 * The one capability grammar shared by reducers (`ctx.can(capability, actor?)`), SQL
 * (`chronolog_can(capability[, actor])`), sessions (`session.can`), signal rules and the
 * `{ kind: 'can' }` query: `'reader' | 'writer' | 'administrator' | 'publisher' | 'member' |
 * 'guardian' | 'agent' | 'scope:<name>'`. `agent` holds for a member whose `subject` is
 * `'agent'` (administrators do not imply it). Returns { capability, scope } or null otherwise.
 */
export function parseCapability(raw) {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 134) return null;
  if (raw.startsWith('scope:')) {
    const scope = raw.slice(6);
    return scope.length > 0 && scope.length <= 128 ? { capability: 'scope', scope } : null;
  }
  return { capability: raw, scope: null };
}

/** Does member record `m` (or null) hold `capabilityString` at `options.atMs`? */
function memberHasCapability(m, capabilityString, options) {
  const parsed = parseCapability(capabilityString);
  if (!parsed) return false;
  if (!m) return false;
  const atMs = options && Number.isSafeInteger(options.atMs) ? options.atMs : 0;
  if (isMemberExpired(m, atMs)) return false;
  const capability = parsed.capability;
  if (capability === 'scope') {
    if (m.administrator === true) return true;
    if (!Array.isArray(m.scopes)) return false;
    return m.scopes.includes('*') || m.scopes.includes(parsed.scope);
  }
  if (capability === 'reader') return m.reader === true;
  if (capability === 'writer') return m.writer === true || m.administrator === true;
  if (capability === 'administrator') return m.administrator === true;
  if (capability === 'publisher') return m.publisher === true || m.administrator === true;
  if (capability === 'agent') return m.subject === 'agent';
  if (capability === 'member') return true;
  return false;
}

function normalizeSchedule(raw) {
  if (!Array.isArray(raw) || raw.length === 0) {
    return [{ effectiveAfterMs: -1, policy: { kind: 'open' } }];
  }
  return raw;
}

function validHistoryPolicy(policy) {
  if (!policy || typeof policy !== 'object') return false;
  if (policy.kind === 'open') return true;
  if (policy.kind === 'signed-frontier') return typeof policy.signer === 'string' && HEX_PUBLIC_KEY.test(policy.signer);
  if (policy.kind === 'threshold-quorum') {
    const threshold = Number(policy.threshold);
    if (!Number.isFinite(threshold) || threshold < 1) return false;
    if (Array.isArray(policy.validators)) {
      return policy.validators.length > 0 && policy.validators.every(v => typeof v === 'string' && HEX_PUBLIC_KEY.test(v)) && threshold <= policy.validators.length;
    }
    if (policy.validators && typeof policy.validators === 'object') {
      const entries = Object.entries(policy.validators);
      return entries.length > 0 && entries.every(([k, w]) => HEX_PUBLIC_KEY.test(k) && typeof w === 'number' && Number.isFinite(w) && w > 0);
    }
    return false;
  }
  if (policy.kind === 'member-quorum') {
    // Signers: administrators, or (with a scope) members holding that scope (administrators hold every scope).
    return policy.role === undefined &&
      (policy.scope === undefined || (typeof policy.scope === 'string' && policy.scope.length > 0 && policy.scope.length <= 128)) &&
      Number.isSafeInteger(policy.threshold) && policy.threshold >= 1;
  }
  if (policy.kind === 'optimistic-challenge') {
    return Array.isArray(policy.proposers) && policy.proposers.length > 0 &&
      policy.proposers.every(v => typeof v === 'string' && HEX_PUBLIC_KEY.test(v)) &&
      Number.isFinite(Number(policy.challengeWindowMs)) && Number(policy.challengeWindowMs) >= 0;
  }
  if (policy.kind === 'merkle-anchor') {
    const hasSigners = Array.isArray(policy.anchorSigners) && policy.anchorSigners.every(v => typeof v === 'string' && HEX_PUBLIC_KEY.test(v));
    const hasRoots = Array.isArray(policy.trustedRoots) && policy.trustedRoots.every(v => typeof v === 'string' && HEX32.test(v));
    return hasSigners || hasRoots;
  }
  if (policy.kind === 'pinned-checkpoint') {
    return Number.isSafeInteger(policy.closedThroughMs) &&
      typeof policy.stateRoot === 'string' && HEX32.test(policy.stateRoot) &&
      typeof policy.historyDigest === 'string' && HEX32.test(policy.historyDigest) &&
      Array.isArray(policy.includedOpIds);
  }
  return false;
}

function scopeIdForEntry(logId, entry) {
  return sha256(canonicalJson(['chronolog/admission-epoch/v1', logId, entry.effectiveAfterMs, entry.policy]));
}

function canonicalCheckpointMessage(payload) {
  const derivation = payload && payload.derivation;
  if (!derivation || typeof derivation !== 'object' || Array.isArray(derivation) ||
      typeof derivation.drvRef !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/.test(derivation.drvRef) ||
      typeof derivation.outputRef !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/.test(derivation.outputRef) ||
      typeof derivation.runtime !== 'string' || derivation.runtime.length === 0 || derivation.runtime.length > 256) return null;
  return 'chronolog/attestation/v1:' + canonicalJson({
    format: 'chronolog-attestation/v1', kind: 'checkpoint',
    drvRef: derivation.drvRef, outputRef: derivation.outputRef, runtime: derivation.runtime,
    context: payload,
  });
}

function verifyCheckpointSig(entry, payload) {
  if (!entry || typeof entry !== 'object') return false;
  if (typeof entry.signer !== 'string' || !HEX_PUBLIC_KEY.test(entry.signer)) return false;
  if (typeof entry.signature !== 'string' || !HEX_SIGNATURE.test(entry.signature)) return false;
  const message = canonicalCheckpointMessage(payload);
  return message !== null && verifyMLDSA65(entry.signer, message, entry.signature);
}

function verifyEvidenceForRule(rule, ev, membersOf) {
  const payload = ev && ev.payload;
  const data = ev && ev.data && typeof ev.data === 'object' ? ev.data : {};
  if (!payload || typeof payload !== 'object') return { ok: false, signers: [] };

  if (rule.kind === 'signed-frontier') {
    const sigs = Array.isArray(data.signatures) ? data.signatures : (data.signer ? [data] : []);
    for (const s of sigs) {
      if (s && s.signer === rule.signer && verifyCheckpointSig(s, payload)) {
        return { ok: true, signers: [rule.signer] };
      }
    }
    return { ok: false, signers: [] };
  }

  if (rule.kind === 'threshold-quorum') {
    const weights = {};
    if (Array.isArray(rule.validators)) {
      for (const v of rule.validators) weights[v] = 1;
    } else if (rule.validators && typeof rule.validators === 'object') {
      for (const [k, w] of Object.entries(rule.validators)) weights[k] = Number(w);
    }
    const sigs = Array.isArray(data.signatures) ? data.signatures : [];
    const seen = new Set();
    let total = 0;
    for (const s of sigs) {
      if (!s || typeof s.signer !== 'string' || !Object.prototype.hasOwnProperty.call(weights, s.signer) || seen.has(s.signer)) continue;
      if (verifyCheckpointSig(s, payload)) {
        seen.add(s.signer);
        total += weights[s.signer];
      }
    }
    return { ok: total >= Number(rule.threshold || 1), signers: Array.from(seen) };
  }

  if (rule.kind === 'member-quorum') {
    const members = membersOf();
    const eligible = new Set(
      typeof rule.scope === 'string'
        ? members.filter(m => memberHasCapability(m, 'scope:' + rule.scope, {})).map(m => m.publicKey)
        : queryMembersList(members, 'administrators'),
    );
    const sigs = Array.isArray(data.signatures) ? data.signatures : [];
    const seen = new Set();
    for (const s of sigs) {
      if (!s || typeof s.signer !== 'string' || !eligible.has(s.signer) || seen.has(s.signer)) continue;
      if (verifyCheckpointSig(s, payload)) seen.add(s.signer);
    }
    return { ok: seen.size >= Number(rule.threshold || 1), signers: Array.from(seen) };
  }

  if (rule.kind === 'optimistic-challenge') {
    const proposers = Array.isArray(rule.proposers) ? rule.proposers : [];
    const challengers = Array.isArray(rule.challengers) ? rule.challengers : proposers;
    const windowMs = Number(rule.challengeWindowMs || 0);
    const closedMs = Number(payload.closedThroughMs || 0);
    const observedMs = Number(data.observedAtMs || 0);
    if (!Number.isFinite(observedMs) || observedMs < closedMs + windowMs) return { ok: false, signers: [] };
    const proposal = data.proposal;
    if (!proposal || !proposers.includes(proposal.signer) || !verifyCheckpointSig(proposal, payload)) {
      return { ok: false, signers: [] };
    }
    const challenges = Array.isArray(data.challenges) ? data.challenges : [];
    for (const ch of challenges) {
      if (!ch || !challengers.includes(ch.signer) || !HEX_SIGNATURE.test(ch.signature || '')) continue;
      const chMsg = canonicalJson(['chronolog/admission-challenge/v1', {
        logId: payload.logId,
        epochId: payload.epochId || null,
        closedThroughMs: payload.closedThroughMs,
        reason: ch.reason || 'fraud',
      }]);
      if (verifyMLDSA65(ch.signer, chMsg, ch.signature)) {
        return { ok: false, signers: [] };
      }
    }
    return { ok: true, signers: [proposal.signer] };
  }

  if (rule.kind === 'merkle-anchor') {
    const root = data.root;
    const proof = Array.isArray(data.proof) ? data.proof : null;
    if (typeof root !== 'string' || !HEX32.test(root) || !proof || proof.length > 64) return { ok: false, signers: [] };
    const message = canonicalCheckpointMessage(payload);
    if (message === null) return { ok: false, signers: [] };
    let cur = sha256(message);
    for (const step of proof) {
      if (!step || typeof step.sibling !== 'string' || !HEX32.test(step.sibling)) return { ok: false, signers: [] };
      cur = step.position === 'left' ? sha256(step.sibling + cur) : sha256(cur + step.sibling);
    }
    if (cur !== root) return { ok: false, signers: [] };
    const trustedRoots = Array.isArray(rule.trustedRoots) ? rule.trustedRoots : [];
    if (trustedRoots.includes(root)) return { ok: true, signers: [] };
    const signers = Array.isArray(rule.anchorSigners) ? rule.anchorSigners : [];
    const anchorSig = data.anchorSignature;
    if (anchorSig && signers.includes(anchorSig.signer) && HEX_SIGNATURE.test(anchorSig.signature || '')) {
      const msg = canonicalJson(['chronolog/merkle-anchor/v1', root]);
      if (verifyMLDSA65(anchorSig.signer, msg, anchorSig.signature)) {
        return { ok: true, signers: [anchorSig.signer] };
      }
    }
    return { ok: false, signers: [] };
  }

  return { ok: false, signers: [] };
}

/**
 * Evaluate time-scoped history admission + pinned checkpoint descent + equivocation detection.
 * `membersOf()` lists the members (sorted by public key); only a member-quorum rule checking
 * evidence reads it, once.
 */
function evaluateHistoryAdmission(schedule, membersOf, input) {
  let memberCache = null;
  const members = () => (memberCache === null ? (memberCache = membersOf()) : memberCache);
  const logId = String((input && input.logId) || '');
  const ops = Array.isArray(input && input.ops) ? input.ops : [];
  const evidence = Array.isArray(input && input.evidence) ? input.evidence : [];
  const pinnedFrontier = input && input.pinnedFrontier ? input.pinnedFrontier : null;

  const entries = normalizeSchedule(schedule).map((entry, index) => ({
    index,
    entry,
    epochId: scopeIdForEntry(logId, entry),
  }));
  const byScope = new Map(entries.map(e => [e.epochId, e]));

  const includedSet = new Set();
  const verifiedIndices = [];
  const verifiedRecords = [];
  const closedByScopeIndex = new Map();
  let highestClosed = null;
  let latestCheckpointIndex = null;

  // Apply any pinned-checkpoint entries baked into the schedule (surgical descent)
  for (const item of entries) {
    if (item.entry.policy && item.entry.policy.kind === 'pinned-checkpoint') {
      const p = item.entry.policy;
      for (const id of p.includedOpIds || []) includedSet.add(id);
      const c = Number(p.closedThroughMs);
      closedByScopeIndex.set(item.index, c);
      if (highestClosed === null || c > highestClosed) highestClosed = c;
    }
  }

  // Sort evidence chronologically by checkpoint closedThroughMs while keeping original indices
  const indexed = evidence
    .map((ev, origIdx) => ({ ev, origIdx, closedMs: ev && ev.payload && typeof ev.payload === 'object' ? Number(ev.payload.closedThroughMs) : NaN }))
    .filter(x => x.ev && x.ev.payload && typeof x.ev.payload === 'object' && x.ev.payload.logId === logId && Number.isSafeInteger(x.closedMs))
    .sort((a, b) => a.closedMs - b.closedMs || a.origIdx - b.origIdx);

  for (const item of indexed) {
    const ev = item.ev;
    const p = ev.payload;
    let scope = typeof p.epochId === 'string' ? byScope.get(p.epochId) : undefined;
    if (!scope) {
      // If epochId omitted, match the latest active schedule entry <= closedThroughMs
      for (const cand of entries) {
        if (cand.entry.effectiveAfterMs <= item.closedMs) scope = cand;
      }
    }
    if (!scope || !scope.entry.policy || scope.entry.policy.kind === 'open') continue;
    if (item.closedMs < scope.entry.effectiveAfterMs) continue;

    // Enforce monotonic P_{i-1} -> P_i handoff (skip static open & pinned-checkpoint anchors)
    if (scope.index > 0) {
      const prev = entries[scope.index - 1];
      if (prev && prev.entry.policy && prev.entry.policy.kind !== 'open' && prev.entry.policy.kind !== 'pinned-checkpoint') {
        const prevClosed = closedByScopeIndex.get(prev.index);
        if (prevClosed === undefined || prevClosed < scope.entry.effectiveAfterMs) continue;
      }
    }

    // The runtime resolves each checkpoint's public coverageRef and checks it against
    // includedSetDigest; unresolved coverage (missing CAS) leaves the evidence unverified.
    const opIds = input.resolvedCoverage ? input.resolvedCoverage[item.origIdx] : null;
    if (!Array.isArray(opIds)) continue;
    const res = verifyEvidenceForRule(scope.entry.policy, ev, members);
    if (!res.ok) continue;

    for (const id of opIds) includedSet.add(id);
    const prevClosed = closedByScopeIndex.get(scope.index);
    if (prevClosed === undefined || item.closedMs > prevClosed) closedByScopeIndex.set(scope.index, item.closedMs);
    if (highestClosed === null || item.closedMs > highestClosed) {
      highestClosed = item.closedMs;
      latestCheckpointIndex = item.origIdx;
    }
    verifiedIndices.push(item.origIdx);
    verifiedRecords.push({ ev, index: item.origIdx, opIds, epochId: scope.epochId, signers: res.signers, closedMs: item.closedMs });
  }

  // Honor locally pinned frontier (descent anchor)
  if (pinnedFrontier && Number.isSafeInteger(pinnedFrontier.closedThroughMs)) {
    for (const id of pinnedFrontier.includedOpIds || []) includedSet.add(id);
    if (highestClosed === null || pinnedFrontier.closedThroughMs > highestClosed) {
      highestClosed = pinnedFrontier.closedThroughMs;
    }
  }

  // Exclude any op <= highestClosed that is not in includedSet
  const excludedOpIds = [];
  if (highestClosed !== null) {
    for (const op of ops) {
      if (op && Number(op.authorTimestampMs) <= highestClosed && !includedSet.has(op.opId)) {
        excludedOpIds.push(op.opId);
      }
    }
  }

  // Equivocation detection across verified checkpoints by the same signer within a scope
  const equivocations = [];
  const bySignerScope = new Map();
  for (const rec of verifiedRecords) {
    for (const signer of rec.signers) {
      const key = signer + ':' + rec.epochId;
      let list = bySignerScope.get(key);
      if (!list) { list = []; bySignerScope.set(key, list); }
      list.push(rec);
    }
  }
  const supersededSet = new Set();
  for (const [key, list] of bySignerScope) {
    const sep = key.indexOf(':');
    const signer = key.slice(0, sep);
    const epochId = key.slice(sep + 1);
    // Records are in closedThroughMs order. Equality and inclusion are transitive, so comparing
    // neighbours finds every signer/scope that equivocates in O(total coverage), not O(K^2 N).
    const before = equivocations.length;
    const contained = [];
    for (let i = 0; i + 1 < list.length; i++) {
      const a = list[i].ev.payload;
      const b = list[i + 1].ev.payload;
      if (a.closedThroughMs === b.closedThroughMs) {
        if (a.includedSetDigest !== b.includedSetDigest || a.stateRoot !== b.stateRoot || a.historyDigest !== b.historyDigest) {
          equivocations.push({ signer, epochId, reason: 'conflicting_checkpoint_at_frontier' });
        }
        continue;
      }
      let dropped = false;
      if (a.includedSetDigest !== b.includedSetDigest) {
        const bOps = new Set(list[i + 1].opIds);
        for (const opId of list[i].opIds) {
          if (!bOps.has(opId)) {
            equivocations.push({ signer, epochId, reason: 'dropped_prior_inclusion', detail: opId });
            dropped = true;
            break;
          }
        }
      }
      if (!dropped) contained.push([list[i], list[i + 1]]);
    }
    // A record a later record of the same scope contains, signed by at least its signers, adds
    // nothing to the included set, the closed frontier or the scope handoff: it is superseded.
    // Never for a signer/scope that equivocates, whose records stay as proof.
    if (equivocations.length === before) {
      for (const [a, b] of contained) {
        if (a.signers.every(s => b.signers.includes(s))) supersededSet.add(a.index);
      }
    }
  }
  for (const [key, list] of bySignerScope) {
    if (equivocations.some(e => e.signer + ':' + e.epochId === key)) for (const rec of list) supersededSet.delete(rec.index);
  }

  return {
    closedThroughMs: highestClosed,
    includedOpIds: Array.from(includedSet),
    excludedOpIds,
    verifiedEvidenceIndices: verifiedIndices,
    latestCheckpointIndex,
    equivocations,
    supersededEvidenceIndices: Array.from(supersededSet).filter(i => i !== latestCheckpointIndex).sort((x, y) => x - y),
  };
}

/**
 * Is the attested policy paranoid? A state written before the rename stores `mode: 'strict'`; it is
 * read as paranoid (normalized on read), though `setMode` accepts only the new name.
 */
function isParanoid(adm) {
  return adm.mode === 'paranoid' || adm.mode === 'strict';
}

const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

function validClientVersion(v) {
  return typeof v === 'string' && v.length > 0 && v.length <= 64 && SEMVER_RE.test(v);
}

/** Preserve the advisory client version across preset normalization. */
function keepClientVersion(state, cur) {
  if (!cur || typeof cur !== 'object' || !state || typeof state !== 'object') return cur;
  return validClientVersion(state.minClientVersion) ? { ...cur, minClientVersion: state.minClientVersion } : cur;
}

function minClientVersionOf(cur) {
  return validClientVersion(cur.minClientVersion) ? cur.minClientVersion : null;
}

function collectConsensusPartitions(cur) {
  const out = {};
  if (cur.consensusPartitions && typeof cur.consensusPartitions === 'object' && !Array.isArray(cur.consensusPartitions)) {
    for (const [k, v] of Object.entries(cur.consensusPartitions)) out[k] = v;
  }
  return out;
}

function applyCommonAdminControlActions(cur, input, tx, mode, ctx) {
  if (input.action === 'setLogTargets') {
    const logTargets = normalizeLogTargets(input.policy);
    if (logTargets === null) return { ok: false, code: 'invalid_log_targets' };
    return {
      ok: true,
      state: { ...cur, logTargets },
      events: [{ topic: '$admission.log_targets_set', payload: { policy: logTargets } }],
    };
  }

  // Advisory outer-shell minimum Chronolog SemVer (last writer wins; null clears).
  if (input.action === 'setMinClientVersion') {
    if (input.version !== null && !validClientVersion(input.version)) {
      return { ok: false, code: 'invalid_client_version' };
    }
    const next = { ...cur };
    if (input.version === null) delete next.minClientVersion;
    else next.minClientVersion = input.version;
    return {
      ok: true,
      state: next,
      events: [{ topic: '$admission.min_client_version_set', payload: { version: input.version } }],
    };
  }

  if (input.action === 'activateConsensus') {
    const c = input.consensus;
    const scope = c && typeof c === 'object' ? normalizePartition(c.partition) : null;
    if (!c || typeof c !== 'object' || Array.isArray(c) ||
        c.format !== 'chronolog-consensus-contract/v1' ||
        c.epoch !== 0 ||
        scope === null ||
        !c.verifier || typeof c.verifier !== 'object' || Array.isArray(c.verifier) ||
        typeof c.verifier.module !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/.test(c.verifier.module) ||
        typeof c.verifier.export !== 'string' || !/^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/.test(c.verifier.export) ||
        !Object.prototype.hasOwnProperty.call(c, 'config')) {
      return { ok: false, code: 'invalid_consensus_contract' };
    }
    if (Object.keys(c).length !== 5 || Object.keys(c.verifier).length !== 2) {
      return { ok: false, code: 'invalid_consensus_contract' };
    }
    const keysTopic = ctx && typeof ctx.topic === 'function' ? ctx.topic('$keys') : null;
    const retentionTopic = ctx && typeof ctx.topic === 'function' ? ctx.topic('$retention') : null;
    const isPrivateLog = (keysTopic && typeof keysTopic === 'object' && keysTopic.groups && keysTopic.groups.default && typeof keysTopic.groups.default.currentEpoch === 'number' && keysTopic.groups.default.currentEpoch >= 0) || (retentionTopic !== null && retentionTopic !== undefined);
    if (typeof scope === 'object' && scope.kind === 'topics' && isPrivateLog) {
      return { ok: false, code: 'consensus_private_topic_partition_forbidden' };
    }
    const existingScopes = collectConsensusPartitions(cur);
    const nextKey = partitionKey(scope);
    if (hasOwn(existingScopes, nextKey)) {
      return { ok: false, code: 'consensus_already_active' };
    }
    for (const prev of Object.values(existingScopes)) {
      const prevScope = prev && typeof prev === 'object' ? normalizePartition(prev.partition) : null;
      if (prevScope !== null && partitionsOverlap(prevScope, scope)) {
        return { ok: false, code: 'consensus_partition_overlap' };
      }
    }
    const normalized = {
      format: c.format,
      epoch: 0,
      partition: scope,
      verifier: { module: c.verifier.module, export: c.verifier.export },
      config: c.config,
    };
    const nextScopes = { ...existingScopes, [nextKey]: normalized };
    const nextState = { ...cur, consensusPartitions: nextScopes };
    return {
      ok: true,
      state: nextState,
      events: [{ topic: '$admission.consensus_activated', payload: { epoch: 0, partition: scope } }],
    };
  }

  if (input.action === 'schedulePolicy') {
    if (!validHistoryPolicy(input.policy)) return { ok: false, code: 'invalid_admission_policy' };
    const schedule = normalizeSchedule(cur.schedule);
    const effectiveAfterMs = input.effectiveAfterMs;
    const last = schedule[schedule.length - 1];
    if (!Number.isSafeInteger(effectiveAfterMs) || effectiveAfterMs <= last.effectiveAfterMs) {
      return { ok: false, code: 'admission_activation_not_monotonic' };
    }
    if (effectiveAfterMs < tx.authorTimestampMs) {
      return { ok: false, code: 'admission_activation_in_past' };
    }
    const nextSchedule = schedule.concat([{ effectiveAfterMs, policy: input.policy }]);
    return {
      ok: true,
      state: { ...cur, schedule: nextSchedule },
      events: [{ topic: '$admission.policy_scheduled', payload: { effectiveAfterMs, kind: input.policy.kind } }],
    };
  }

  if (input.action === 'pinCheckpoint') {
    const policy = {
      kind: 'pinned-checkpoint',
      closedThroughMs: input.closedThroughMs,
      stateRoot: input.stateRoot,
      historyDigest: input.historyDigest,
      includedOpIds: Array.isArray(input.includedOpIds) ? sortedKeys(input.includedOpIds) : [],
    };
    if (!validHistoryPolicy(policy)) return { ok: false, code: 'invalid_checkpoint_pin' };
    const schedule = normalizeSchedule(cur.schedule);
    const last = schedule[schedule.length - 1];
    const effectiveAfterMs = Math.max(Number(input.closedThroughMs), last.effectiveAfterMs + 1);
    const nextSchedule = schedule.concat([{ effectiveAfterMs, policy }]);
    return {
      ok: true,
      state: { ...cur, schedule: nextSchedule },
      events: [{ topic: '$admission.checkpoint_pinned', payload: { closedThroughMs: policy.closedThroughMs, stateRoot: policy.stateRoot } }],
    };
  }

  if (input.action === 'setSignalPolicy') {
    const rules = normalizeSignalRules(input.rules);
    if (rules === null) return { ok: false, code: 'invalid_signal_policy' };
    return {
      ok: true,
      state: { ...cur, signals: { rules } },
      events: [{ topic: '$admission.signals_updated', payload: { count: rules.length } }],
    };
  }

  if (input.action === 'setTopicAccess') {
    if (typeof input.topic !== 'string' || input.topic.length === 0 || input.topic.startsWith('$')) {
      return { ok: false, code: 'invalid_topic_access' };
    }
    const topicAccess = { ...(cur.topicAccess || {}) };
    if (input.rule === null) {
      delete topicAccess[input.topic];
    } else if (input.rule && typeof input.rule === 'object') {
      topicAccess[input.topic] = {
        ...(input.rule.allowPublicWrite === undefined ? {} : { allowPublicWrite: Boolean(input.rule.allowPublicWrite) }),
        ...(typeof input.rule.requiredCapability === 'string' ? { requiredCapability: input.rule.requiredCapability } : {}),
        ...(typeof input.rule.requiredScope === 'string' ? { requiredScope: input.rule.requiredScope } : {}),
      };
    } else {
      return { ok: false, code: 'invalid_topic_access' };
    }
    return {
      ok: true,
      state: { ...cur, topicAccess },
      events: [{ topic: '$admission.topic_access_updated', payload: { topic: input.topic } }],
    };
  }

  // The host attestation key and the pass policy live in the attested policy object
  // (`$admission.admission`) on every preset; each is a last-writer-wins register.
  if (input.action === 'pinHostKey') {
    if (typeof input.hostKey !== 'string' || !HEX_PUBLIC_KEY.test(input.hostKey)) return { ok: false, code: 'invalid_host_key' };
    return setPolicyField(cur, 'hostKey', input.hostKey, { hostKey: input.hostKey }, mode);
  }

  if (input.action === 'setPasses') {
    const passes = input.passes === null ? null : normalizePasses(input.passes);
    if (passes === undefined) return { ok: false, code: 'invalid_passes' };
    return setPolicyField(cur, 'passes', passes, { enabled: passes !== null }, mode);
  }

  return null;
}

/**
 * A normalized `passes` policy `{ maxAgeMs, minIssuedAtMs?, capabilities }`, null when absent or
 * disabled, undefined when malformed. `capabilities` is a non-empty subset of
 * HOST_PASS_CAPABILITIES (`writer`): a pass can never carry administrator, publisher, guardian or a scope.
 */
function normalizePasses(raw) {
  if (raw === null || raw === undefined) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  if (Object.keys(raw).some(k => k !== 'maxAgeMs' && k !== 'minIssuedAtMs' && k !== 'capabilities')) return undefined;
  const maxAgeMs = raw.maxAgeMs === undefined ? HOST_PASS_DEFAULT_MAX_AGE_MS : raw.maxAgeMs;
  if (!Number.isSafeInteger(maxAgeMs) || maxAgeMs <= 0 || maxAgeMs > HOST_PASS_MAX_MAX_AGE_MS) return undefined;
  if (raw.minIssuedAtMs !== undefined && (!Number.isSafeInteger(raw.minIssuedAtMs) || raw.minIssuedAtMs < 0)) return undefined;
  if (!Array.isArray(raw.capabilities) || raw.capabilities.length === 0 || raw.capabilities.length > HOST_PASS_CAPABILITIES.length) return undefined;
  if (raw.capabilities.some(c => !HOST_PASS_CAPABILITIES.includes(c))) return undefined;
  return {
    maxAgeMs,
    ...(raw.minIssuedAtMs === undefined ? {} : { minIssuedAtMs: raw.minIssuedAtMs }),
    capabilities: sortedKeys(raw.capabilities),
  };
}

/**
 * Does host pass `att` give `actor` `capability` at `atMs` (the op's authorTimestampMs)? A pass is
 * a `chronolog/host-attestation/v2` record with `grant: 'pass'` signed by `admission.hostKey`,
 * honoured only under the policy's `passes` (not in paranoid mode) and only for
 * HOST_PASS_SATISFIES capabilities: `issuedAt - skew <= atMs < expiresAtMs`,
 * `atMs <= issuedAt + passes.maxAgeMs` and `issuedAt >= passes.minIssuedAtMs`. `memo` (one per
 * invocation, so for one `att` and one `admission.hostKey`) keeps the signature verdict, so an
 * operation whose updates check several capabilities verifies its pass once.
 */
function passGrants(cur, att, capability, actor, atMs, ctx, memo) {
  if (!HOST_PASS_SATISFIES.includes(capability)) return false;
  const adm = cur.admission;
  if (!adm || typeof adm !== 'object' || Array.isArray(adm) || isParanoid(adm)) return false;
  const passes = normalizePasses(adm.passes);
  if (!passes || !HEX_PUBLIC_KEY.test(adm.hostKey || '')) return false;
  if (!att || typeof att !== 'object' || !HEX_SIGNATURE.test(att.signature || '') || !ctx || typeof ctx.logId !== 'string') return false;
  const p = att.payload;
  if (!p || typeof p !== 'object' || Array.isArray(p) || p.grant !== 'pass') return false;
  if (p.logId !== ctx.logId || p.publicKey !== actor) return false;
  if (Object.values(adm.observationSources || {}).some(row=>row.accountId===p.accountId)) return false;
  if (!Array.isArray(p.capabilities) || p.capabilities.length === 0 || p.capabilities.length > 8) return false;
  const carried = p.capabilities.filter(c => passes.capabilities.includes(c));
  if (!(carried.includes(capability) || ((capability === 'member' || capability === 'reader') && carried.includes('writer')))) return false;
  const t = Number(atMs || 0);
  if (!Number.isSafeInteger(p.expiresAtMs) || !(p.expiresAtMs > t)) return false;
  if (!Number.isSafeInteger(p.issuedAt) || p.issuedAt <= 0 || !(p.issuedAt < p.expiresAtMs)) return false;
  if (passes.minIssuedAtMs !== undefined && p.issuedAt < passes.minIssuedAtMs) return false;
  if (t < p.issuedAt - HOST_ATTESTATION_SKEW_MS || t > p.issuedAt + passes.maxAgeMs) return false;
  if (memo && memo.att === att && memo.hostKey === adm.hostKey) return memo.ok;
  const ok = verifyMLDSA65(adm.hostKey, hostAttestationMessage(p), att.signature);
  if (memo) { memo.att = att; memo.hostKey = adm.hostKey; memo.ok = ok; }
  return ok;
}

function defaultAuthorizeOp(canFn, state, tx) {
  const actor = tx.author;
  const atMs = Number(tx.authorTimestampMs || 0);
  const updates = Array.isArray(tx.updates) ? tx.updates : [];
  if (updates.length === 0 && tx.historyInclusion !== undefined) {
    const inclusion = tx.historyInclusion;
    if (!inclusion || typeof inclusion !== 'object' || Array.isArray(inclusion) ||
        Object.keys(inclusion).some(k => k !== 'historyRef' && k !== 'opIds') ||
        typeof inclusion.historyRef !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/.test(inclusion.historyRef) ||
        (inclusion.opIds !== undefined && (!Array.isArray(inclusion.opIds) || inclusion.opIds.length > 10000 ||
          inclusion.opIds.some(id => typeof id !== 'string' || !HEX32.test(id))))) return { ok: false, code: 'invalid_history_inclusion' };
    if (canFn('blocked', actor, { atMs })) return { ok: false, code: 'author_blocked' };
    return canFn('writer', actor, { atMs }) || canFn('administrator', actor, { atMs })
      ? { ok: true } : { ok: false, code: 'writer_required' };
  }
  if (updates.length === 0) return { ok: false, code: 'invalid_input' };
  const topicAccess = (state && state.topicAccess && typeof state.topicAccess === 'object') ? state.topicAccess : {};

  for (const u of updates) {
    const topic = u.topic;
    if (topic === '$admission') continue;
    if (topic === '$branches') {
      if (canFn('blocked', actor, { atMs })) return { ok: false, code: 'author_blocked' };
      if (!canFn('member', actor, { atMs }) && !canFn('administrator', actor, { atMs })) {
        return { ok: false, code: 'member_required' };
      }
      continue;
    }
    if (topic === '$keys') {
      if (!canFn('administrator', actor, { atMs }) && !canFn('reader', actor, { atMs }) && !canFn('guardian', actor, { atMs })) {
        return { ok: false, code: 'keys_access_denied' };
      }
      continue;
    }
    if (topic === '$publications') {
      if (!canFn('publisher', actor, { atMs }) && !canFn('administrator', actor, { atMs }) && !canFn('writer', actor, { atMs })) {
        return { ok: false, code: 'publisher_required' };
      }
      continue;
    }
    if (topic === '$seals') {
      if (!canFn('administrator', actor, { atMs })) {
        return { ok: false, code: 'admin_required' };
      }
      continue;
    }
    if (topic === '$reducers' || topic === '$mounts' || topic === '$builders') {
      if (!canFn('writer', actor, { atMs }) && !canFn('administrator', actor, { atMs })) {
        return { ok: false, code: 'admin_required' };
      }
      continue;
    }
    const rule = topicAccess[topic];
    if (rule && rule.allowPublicWrite === true) {
      if (canFn('blocked', actor, { atMs })) return { ok: false, code: 'author_blocked' };
      continue;
    }
    if (rule && typeof rule.requiredCapability === 'string') {
      if (!canFn(rule.requiredCapability, actor, { atMs })) {
        return { ok: false, code: rule.requiredCapability + '_required' };
      }
    } else if (!canFn('writer', actor, { atMs }) && !canFn('administrator', actor, { atMs })) {
      return { ok: false, code: 'writer_required' };
    }
    if (rule && typeof rule.requiredScope === 'string') {
      if (!canFn('scope:' + rule.requiredScope, actor, { atMs })) {
        return { ok: false, code: 'scope_required', detail: rule.requiredScope };
      }
    }
  }
  return { ok: true };
}

// ---- signal rules -------------------------------------------------------------------------
// A rule is { topicPattern, effect: 'allow' | 'deny', authors: matcher[], maxTtlMs?, allowRelay? }.
// topicPattern: an exact topic, '*', or a 'prefix*' glob. A matcher is '*' (anyone), an ML-DSA-65 public key
// public key (one subject), a capability of the shared grammar, or an array of those (all must
// hold). Rules are evaluated in order; the first rule whose topic AND authors match decides, and
// a signal no rule matches is denied.

const SIGNAL_CAPABILITIES = new Set(['reader', 'writer', 'administrator', 'publisher', 'member', 'guardian', 'agent']);
const DEFAULT_SIGNAL_RULES = [{ topicPattern: '*', effect: 'allow', authors: ['reader'], maxTtlMs: 30000, allowRelay: true }];

function validSignalTerm(term) {
  if (typeof term !== 'string') return false;
  if (HEX_PUBLIC_KEY.test(term)) return true;
  const parsed = parseCapability(term);
  return parsed !== null && (parsed.capability === 'scope' || SIGNAL_CAPABILITIES.has(parsed.capability));
}

function validSignalMatcher(m) {
  if (m === '*') return true;
  if (Array.isArray(m)) return m.length > 0 && m.length <= 8 && m.every(validSignalTerm);
  return validSignalTerm(m);
}

function normalizeSignalRule(r) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return null;
  const pattern = r.topicPattern;
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > 256) return null;
  if (pattern.includes('*') && pattern.indexOf('*') !== pattern.length - 1) return null; // only a trailing '*'
  if (r.effect !== 'allow' && r.effect !== 'deny') return null;
  if (!Array.isArray(r.authors) || r.authors.length > 64 || !r.authors.every(validSignalMatcher)) return null;
  if (r.maxTtlMs !== undefined && (!Number.isSafeInteger(r.maxTtlMs) || r.maxTtlMs < 1 || r.maxTtlMs > 60000)) return null;
  if (r.allowRelay !== undefined && typeof r.allowRelay !== 'boolean') return null;
  return {
    topicPattern: pattern,
    effect: r.effect,
    authors: r.authors.map(m => (Array.isArray(m) ? m.slice() : m)),
    maxTtlMs: r.maxTtlMs === undefined ? 30000 : r.maxTtlMs,
    allowRelay: r.allowRelay !== false,
  };
}

/** Normalized rule list, or null when any rule is malformed (a policy is never partially applied). */
function normalizeSignalRules(raw) {
  if (!Array.isArray(raw) || raw.length > 64) return null;
  const rules = [];
  for (const r of raw) {
    const n = normalizeSignalRule(r);
    if (n === null) return null;
    rules.push(n);
  }
  return rules;
}

/** Stored rules (genesis or setSignalPolicy); a malformed stored policy denies every signal. */
function signalRulesOf(state) {
  if (state && state.signals && typeof state.signals === 'object' && state.signals.rules !== undefined) {
    return normalizeSignalRules(state.signals.rules) || [];
  }
  return DEFAULT_SIGNAL_RULES;
}

/** The rules whose authors match `author`, in order, for first-match topic evaluation by the verifier. */
function resolveSignalRules(rules, author, can) {
  if (typeof author !== 'string' || !HEX_PUBLIC_KEY.test(author)) return [];
  const term = t => (HEX_PUBLIC_KEY.test(t) ? t === author : can(t, author));
  const matches = m => m === '*' || (Array.isArray(m) ? m.every(term) : term(m));
  return rules
    .filter(r => r.authors.some(matches))
    .map(r => ({ topicPattern: r.topicPattern, effect: r.effect, maxTtlMs: r.maxTtlMs, allowRelay: r.allowRelay }));
}

function sameScopes(memberScopes, allowedScopes) {
  const m = Array.isArray(memberScopes) ? sortedKeys(memberScopes.filter(s => typeof s === 'string' && s.length > 0)) : [];
  const a = Array.isArray(allowedScopes) ? sortedKeys(allowedScopes.filter(s => typeof s === 'string' && s.length > 0)) : [];
  if (m.length !== a.length) return false;
  for (let i = 0; i < m.length; i++) if (m[i] !== a[i]) return false;
  return true;
}

// ---- attested policy: grants, invites, pre-authorized admission ----------------------------

const OWNER_GRANT_DEFAULT = { reader: true, writer: true, administrator: true, publisher: true };
const AGENT_GRANT_DEFAULT = { reader: true, writer: true, administrator: false, publisher: false };
const INVITE_ROLE_GRANTS = {
  admin: { reader: true, writer: true, administrator: true, publisher: true },
  writer: { reader: true, writer: true, administrator: false, publisher: false },
  reader: { reader: true, writer: false, administrator: false, publisher: false },
};
const GRANT_FLAGS = ['reader', 'writer', 'administrator', 'publisher'];

function validScopeList(scopes) {
  return Array.isArray(scopes) && scopes.length <= 64 && scopes.every(s => typeof s === 'string' && s.length > 0 && s.length <= 128);
}

/** A role grant with every flag explicit; an unset `publisher` follows `administrator`. */
function normalizeGrant(raw, defaults) {
  const g = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const flag = k => (typeof g[k] === 'boolean' ? g[k] : defaults[k]);
  const administrator = flag('administrator');
  const scopes = validScopeList(g.scopes) ? sortedKeys(g.scopes) : [];
  return {
    reader: flag('reader'),
    writer: flag('writer'),
    administrator,
    publisher: typeof g.publisher === 'boolean' ? g.publisher : administrator,
    ...(scopes.length > 0 ? { scopes } : {}),
  };
}

/** Grant input of setOwnerGrant / setAgentGrant: an object of boolean flags plus optional scopes. */
function validGrantInput(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  for (const k of Object.keys(raw)) {
    if (k === 'scopes') { if (!validScopeList(raw.scopes)) return false; continue; }
    if (!GRANT_FLAGS.includes(k) || typeof raw[k] !== 'boolean') return false;
  }
  return true;
}

function grantMatches(member, grant) {
  return Boolean(member.reader) === grant.reader &&
    Boolean(member.writer) === grant.writer &&
    Boolean(member.administrator) === grant.administrator &&
    Boolean(member.publisher) === grant.publisher &&
    sameScopes(member.scopes, grant.scopes);
}

function inviteGrant(inv) {
  const base = INVITE_ROLE_GRANTS[inv.role] || INVITE_ROLE_GRANTS.writer;
  return normalizeGrant({
    ...(typeof inv.publisher === 'boolean' ? { publisher: inv.publisher } : {}),
    ...(validScopeList(inv.scopes) ? { scopes: inv.scopes } : {}),
  }, base);
}

/** An invite with `expiresAtMs` admits only under ops authored before it (canonical time, never a clock). */
function inviteExpired(inv, tx) {
  return Number.isSafeInteger(inv.expiresAtMs) && !(Number(tx.authorTimestampMs) < inv.expiresAtMs);
}

function inviteExhausted(inv) {
  return Number.isSafeInteger(inv.maxUses) && (Number.isSafeInteger(inv.uses) ? inv.uses : 0) >= inv.maxUses;
}

/**
 * The single role the on-log policy pre-authorizes for a host-attested newcomer, whoever admits
 * it: the owner `grant` for an attested owner account, `agentGrant` for an agent of one, or the
 * role of a live, unexhausted invite the attestation redeems. Returns { ok: true, grant } or a rejection.
 */
function preauthorizedGrant(cur, attPayload, member, tx) {
  const adm = cur.admission;
  if (!adm || typeof adm !== 'object' || isParanoid(adm)) return { ok: false, code: 'attestation_policy_mismatch' };
  if (Array.isArray(adm.removed) && adm.removed.includes(member.publicKey)) return { ok: false, code: 'member_removed' };
  if (memberIn(cur.members, member.publicKey)) return { ok: false, code: 'attestation_policy_mismatch' };
  if (Object.values(adm.observationSources || {}).some(p=>p.accountId===attPayload.accountId) && attPayload.subject!=='agent') return {ok:false,code:'observation_required'};
  const attestedSubject = typeof attPayload.subject === 'string' && attPayload.subject.length > 0 ? attPayload.subject : null;
  if ((member.subject || null) !== attestedSubject) return { ok: false, code: 'attestation_subject_mismatch' };
  const accounts = Array.isArray(adm.accounts) ? adm.accounts : [];
  const email = typeof attPayload.email === 'string' ? attPayload.email.toLowerCase() : null;
  const keyring = memberIn(cur.members, tx.author)?.subject === 'keyring';
  if (keyring && (attestedSubject !== 'device' || typeof attPayload.inviteId === 'string' || !(accounts.includes(attPayload.accountId) ||
      (email !== null && accounts.includes('email:' + email))))) return { ok: false, code: 'keyring_owner_device_required' };
  if (accounts.includes(attPayload.accountId) || (email !== null && accounts.includes('email:' + email))) {
    return {
      ok: true,
      grant: attestedSubject === 'agent' ? normalizeGrant(adm.agentGrant, AGENT_GRANT_DEFAULT) : normalizeGrant(adm.grant, OWNER_GRANT_DEFAULT),
    };
  }
  // An account that is already a member: another device of it joins with that account's role.
  if (attestedSubject === null || attestedSubject === 'device') {
    const own = accountDeviceGrant(cur.members, attPayload.accountId);
    if (own) return { ok: true, grant: own };
  }
  if (typeof attPayload.inviteId === 'string' && Array.isArray(adm.invites)) {
    const inv = adm.invites.find(i => i.inviteId === attPayload.inviteId && !i.revoked);
    if (!inv) return { ok: false, code: 'invite_not_found' };
    if (inv.binding && inv.binding.kind === 'email' && email !== inv.binding.email) return { ok: false, code: 'invite_binding_mismatch' };
    if (inviteExpired(inv, tx)) return { ok: false, code: 'invite_expired' };
    if (inviteExhausted(inv)) return { ok: false, code: 'invite_exhausted' };
    return { ok: true, grant: inviteGrant(inv) };
  }
  return { ok: false, code: 'attestation_policy_mismatch' };
}

const GRANT_RANK = m => (m.administrator ? 3 : m.writer ? 2 : m.reader ? 1 : 0);

/**
 * The role an account already holds through its admitted devices, or null: the grant of its
 * highest-ranked member device (administrator > writer > reader; then publisher; then public key,
 * so the choice is deterministic). Only devices whose recorded host attestation names the account
 * count, so a new device never gains more than the account's current role, and an account whose
 * devices were all removed holds none.
 */
function accountDeviceGrant(members, accountId) {
  if (typeof accountId !== 'string' || accountId.length < 1) return null;
  // Only records whose `attested` names the account are candidates; they are ranked in public-key
  // order of their map entries (as the full sorted member list was), without sorting the roster.
  const candidates = [];
  keyedMapSome(membersMap(members), (m, pk) => {
    const raw = m.attested;
    if (raw && typeof raw === 'object' && raw.accountId === accountId) candidates.push([pk, m]);
    return false;
  });
  candidates.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  let best = null;
  for (const [, m] of candidates) {
    const rec = attestedRecord(m.attested, m.publicKey);
    if (!rec || rec.accountId !== accountId || rec.subject !== 'device' || (m.subject || 'device') !== 'device') continue;
    if (!m.reader) continue;
    if (!best || GRANT_RANK(m) > GRANT_RANK(best) || (GRANT_RANK(m) === GRANT_RANK(best) &&
        (Boolean(m.publisher) > Boolean(best.publisher) || (Boolean(m.publisher) === Boolean(best.publisher) && m.publicKey < best.publicKey)))) best = m;
  }
  if (!best) return null;
  return {
    reader: true, writer: Boolean(best.writer), administrator: Boolean(best.administrator), publisher: Boolean(best.publisher),
    ...(validScopeList(best.scopes) && best.scopes.length > 0 ? { scopes: sortedKeys(best.scopes) } : {}),
  };
}

/** Count one use of the invite a newcomer's attestation redeems (canonical order makes it deterministic). */
function countInviteUse(admission, attPayload) {
  if (!admission || typeof admission !== 'object' || !Array.isArray(admission.invites) || typeof attPayload.inviteId !== 'string') return admission;
  if (!admission.invites.some(i => i.inviteId === attPayload.inviteId)) return admission;
  return {
    ...admission,
    invites: admission.invites.map(i => (i.inviteId === attPayload.inviteId
      ? { ...i, uses: (Number.isSafeInteger(i.uses) ? i.uses : 0) + 1 }
      : i)),
  };
}

/**
 * Verify a host attestation bound to this log and to the admitting operation's time.
 * Returns null when valid, otherwise a rejection.
 */
function verifyHostAttestation(cur, att, member, tx, ctx) {
  const hostKey = cur.admission && cur.admission.hostKey;
  if (!hostKey || !HEX_PUBLIC_KEY.test(hostKey) || !att || typeof att !== 'object' || !HEX_SIGNATURE.test(att.signature || '')) {
    return { ok: false, code: 'attestation_invalid' };
  }
  const p = att.payload;
  if (!p || typeof p !== 'object' || Array.isArray(p)) return { ok: false, code: 'attestation_invalid' };
  // A pass (or any other grant) never admits a member.
  if (p.grant !== undefined && p.grant !== 'member') return { ok: false, code: 'attestation_grant_mismatch' };
  if (typeof ctx.logId !== 'string' || !HEX32.test(ctx.logId) || p.logId !== ctx.logId) {
    return { ok: false, code: 'attestation_log_mismatch' };
  }
  const atMs = Number(tx.authorTimestampMs);
  if (!Number.isSafeInteger(p.expiresAtMs) || !(p.expiresAtMs > atMs)) {
    return { ok: false, code: 'attestation_expired' };
  }
  // Issue time, against the op's own timestamp only: an admission cannot be dated before the
  // host issued the attestation (beyond a small skew), nor long after it.
  if (!Number.isSafeInteger(p.issuedAt) || p.issuedAt <= 0 || !(p.issuedAt < p.expiresAtMs)) {
    return { ok: false, code: 'attestation_issued_invalid' };
  }
  if (atMs < p.issuedAt - HOST_ATTESTATION_SKEW_MS) return { ok: false, code: 'attestation_not_yet_valid' };
  if (atMs > p.issuedAt + HOST_ATTESTATION_MAX_AGE_MS) return { ok: false, code: 'attestation_stale' };
  if (!verifyMLDSA65(hostKey, hostAttestationMessage(p), att.signature)) {
    return { ok: false, code: 'attestation_signature_invalid' };
  }
  if (!member || p.publicKey !== member.publicKey) return { ok: false, code: 'attestation_subject_mismatch' };
  if (p.wrapKey !== undefined && p.wrapKey !== null && p.wrapKey !== member.wrapKey) {
    return { ok: false, code: 'attestation_wrap_key_mismatch' };
  }
  if (p.groups !== undefined && !attestedGroupsValid(p.groups)) return { ok: false, code: 'attestation_groups_invalid' };
  return null;
}

/**
 * `groups` of a host attestation: the account's verified org groups when the host signed it
 * (branch reads by `read.groups` use only these). Canonical: at most 256 distinct lowercase ids,
 * sorted, so one membership has one signed form.
 */
function attestedGroupsValid(groups) {
  if (!Array.isArray(groups) || groups.length > 256) return false;
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i];
    if (typeof g !== 'string' || !/^[a-z0-9][a-z0-9_.:/-]{0,191}$/.test(g)) return false;
    if (i > 0 && !(groups[i - 1] < g)) return false;
  }
  return true;
}

function epochHolds(entry, pk) {
  if (!entry || typeof entry !== 'object') return false;
  if (keyedMapGet(entry.boxes, pk) !== undefined) return true;
  return Array.isArray(entry.activeMembers) && entry.activeMembers.includes(pk);
}

/**
 * Per-group $keys.groups[g].policy.rotateOnRemove: a reader may only lose read access in an
 * operation whose earlier updates already rotated every key group whose latest epoch it holds.
 */
function rotationRequired(ctx, pk) {
  const keys = ctx.topic('$keys');
  if (!keys || typeof keys !== 'object' || !keys.groups || typeof keys.groups !== 'object') return null;
  for (const gid of Object.keys(keys.groups).sort()) {
    const group = keys.groups[gid];
    if (!group || typeof group !== 'object') continue;
    if (group.policy && group.policy.rotateOnRemove === false) continue;
    const latest = Number.isSafeInteger(group.currentEpoch) && group.currentEpoch >= 0 && group.epochs
      ? group.epochs[String(group.currentEpoch)]
      : null;
    if (epochHolds(latest, pk) && !(group.minimumWriteEpoch > group.currentEpoch)) return { ok: false, code: 'rotation_required', detail: gid };
  }
  return null;
}

/** Reject losing read access (removal or reader -> non-reader) without the required rotation. */
function checkReaderLoss(ctx, before, after, pk) {
  if (!before || before.reader !== true) return null;
  if (after && after.reader === true) return null;
  return rotationRequired(ctx, pk);
}

function validWrapKeyInput(input) {
  if (typeof input.wrapKey !== 'string' || !HEX_MLKEM.test(input.wrapKey)) return { ok: false, code: 'invalid_wrap_key' };
  return null;
}

function emptyRoster(mode) {
  return {
    mode,
    members: [],
    readers: [],
    writers: [],
    administrators: [],
    publishers: [],
    openReaders: false,
    openWriters: false,
    blockedAuthors: [],
    removedMembers: [],
    admission: null,
    guardians: null,
    recoveryRequests: {},
    multisig: null,
  };
}

/**
 * Build a complete $admission module from a preset model:
 * - normalize(state) -> cur
 * - member(cur, publicKey) -> that member's normalized record or null (O(1); every per-op check uses it)
 * - members(cur) -> every normalized member record, sorted by publicKey (rosters and history admission only)
 * - can?(cur, member, capability, actor, opts) -> boolean (default: guardians + member capabilities)
 * - setWrapKeys(cur, author, keys, atMs) -> next state | null (author may not rotate)
 * - reduce?(env) -> result | null: preset actions with their own authorization (before the control gate)
 * - controls(env) -> boolean: may the author run common admin control actions / control()
 * - control?(env) -> result | null: preset admin-only actions (after the control gate)
 * - roster?(cur, members) -> roster field overrides (members: the sorted list)
 */
export function defineAdmission(model) {
  { const own = model.normalize; model = { ...model, normalize: state => keepClientVersion(state, own(state)) }; }
  const canOf = (cur, capability, actor, opts) => {
    const o = opts || {};
    const base = typeof model.can === 'function'
      ? model.can(cur, (pk) => model.member(cur, pk), capability, actor, o) === true
      : capability === 'guardian'
        ? Boolean(cur.guardians && Array.isArray(cur.guardians.members) && cur.guardians.members.some(g => g.publicKey === actor))
        : memberHasCapability(model.member(cur, actor), capability, o);
    if (base) return observationSatisfied(model.member(cur, actor), o.ctx);
    if (model.member(cur, actor)?.observation) return false;
    if (o.attestation && HOST_PASS_SATISFIES.includes(capability) && !canOf(cur, 'blocked', actor, { atMs: o.atMs })) {
      return passGrants(cur, o.attestation, capability, actor, o.atMs, o.ctx, o.passMemo);
    }
    return false;
  };
  /**
   * The roster a host checks without running this program: each role list holds exactly the
   * members `canOf` grants it (the preset's own `can`, scopes and observation conditions included),
   * ignoring expiry, and `expiresAtMs` names when each expiring member's grants lapse. A host grants
   * a role to `key` at `nowMs` iff the list holds it and `nowMs <= expiresAtMs[key]` when present.
   */
  const rosterOf = (cur, members, ctx) => {
    const base = emptyRoster(model.mode);
    const granted = role => sortedKeys(members.filter(m => canOf(cur, role, m.publicKey, { ctx })).map(m => m.publicKey));
    const expiresAtMs = {};
    for (const m of members) if (Number.isSafeInteger(m.expiresAtMs)) expiresAtMs[m.publicKey] = m.expiresAtMs;
    const computed = {
      readers: granted('reader'),
      writers: granted('writer'),
      administrators: granted('administrator'),
      publishers: granted('publisher'),
    };
    return {
      ...base,
      members,
      ...computed,
      expiresAtMs,
      ...(typeof model.roster === 'function' ? model.roster(cur, members, computed) : {}),
    };
  };

  return {
    reduce(state, tx, ctx) {
      const cur = model.normalize(state);
      const input = tx.payload;
      if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
      const atMs = Number(tx.authorTimestampMs || 0);
      const env = {
        cur,
        input,
        tx,
        ctx,
        atMs,
        member: pk => model.member(cur, pk),
        // An atomic history inclusion authorizes its importer once against the pre-inclusion
        // capability view. State predicates (last admin, key rotations, proposal thresholds)
        // still observe the evolving transaction state.
        can: (capability, actor, opts) => tx.historyInclusion !== undefined
          ? ctx.can(capability, actor)
          : canOf(cur, capability, actor, { atMs, ...(opts || {}), ctx }),
      };

      if (input.action === 'rotateWrapKey') {
        if (!canOf(cur, 'member', tx.author, {atMs,ctx}) || model.member(cur,tx.author)?.observation) return {ok:false,code:'member_required'};
        const invalid = validWrapKeyInput(input);
        if (invalid) return invalid;
        const keys = {
          ...(input.wrapKey !== undefined ? { wrapKey: input.wrapKey } : {}),
        };
        const next = model.setWrapKeys(cur, tx.author, keys, atMs);
        if (!next) return { ok: false, code: 'member_required' };
        return { ok: true, state: next, events: [{ topic: '$admission.wrap_key_rotated', payload: { publicKey: tx.author } }] };
      }

      if (typeof model.reduce === 'function') {
        const own = model.reduce(env);
        if (own) return own;
      }
      if (!model.controls(env)) return { ok: false, code: model.controlDeniedCode || 'admin_required' };
      const common = applyCommonAdminControlActions(cur, input, tx, model.mode, ctx);
      if (common !== null) return common;
      if (typeof model.control === 'function') {
        const own = model.control(env);
        if (own) return own;
      }
      return { ok: false, code: 'unknown_action' };
    },

    authorizeLogTarget,

    authorize(state, tx, ctx) {
      const cur = model.normalize(state);
      const passMemo = {};
      const canFn = (capability, actor, opts) => canOf(cur, capability, actor, {
        ...(opts || {}),
        ...(actor === tx.author && tx.attestation ? { attestation: tx.attestation } : {}),
        ctx,
        passMemo,
      });
      const base = defaultAuthorizeOp(canFn, cur, tx);
      if (!base.ok) return base;
      if (typeof model.authorize === 'function') {
        const extra = model.authorize(cur, tx, ctx, canFn);
        if (extra && !extra.ok) return extra;
      }
      return base;
    },

    admit(state, input) {
      const cur = model.normalize(state);
      // A genesis-pinned sovereign verifier uses the same admission/result boundary.
      // Custom admission compositions may further restrict this verified input decision.
      if (input && input.settlement) return input.settlement;
      return evaluateHistoryAdmission(cur.schedule, () => model.members(cur), input);
    },

    query(state, input, ctx) {
      const cur = model.normalize(state);
      if (input && typeof input === 'object') {
        if (input.kind==='authorityPolicy') return cur.admission?.observationSources?.[input.source] || null;
        if (input.kind==='authorityDevice') return HEX32.test(input.source || '') && HEX32.test(input.generation || '') && HEX_PUBLIC_KEY.test(input.publicKey || '') && HEX_MLKEM.test(input.wrapKey || '') && receivePermitLive(cur,input,ctx);
        if (input.kind==='receivePermit') {
          const row=cur.admission?.receivePermits?.[input.id];
          return row ? {permit:row.permit,live:!row.revoked && receivePermitLive(cur,row.permit,ctx)} : null;
        }
        if (input.kind==='receiveAllowed') {
          return Object.values(cur.admission?.receivePermits || {}).some(row=>!row.revoked && row.permit.publicKey===input.publicKey && row.permit.wrapKey===input.wrapKey &&
            row.permit.epochs.some(e=>receiveEpochMatches(e,input)) && receivePermitLive(cur,row.permit,ctx));
        }
        if (input.kind === 'can') return canOf(cur, input.capability, input.actor, { atMs: input.atMs, attestation: input.attestation, ctx });
        // Per-key lookups for reducers that need a few members (wrap keys, reader eligibility)
        // without reading the whole roster: { [publicKey]: { member: record | null, reader } }.
        if (input.kind === 'recoveryRecipient') {
          const kit = ctx.query('$authority', { query: 'view', arguments: {} })?.recovery;
          const member = kit && model.member(cur, kit.key);
          if (!member || member.subject !== 'keyring' || !member.scopes?.includes('keyring:recovery') ||
              !canOf(cur, 'reader', kit.key, {ctx})) return null;
          return {enrollment:kit.enrollment, mailboxVerifyKey:kit.key, recipientKey:member.wrapKey};
        }
        if (input.kind === 'members' && Array.isArray(input.publicKeys)) {
          const out = {};
          for (const pk of input.publicKeys) {
            if (typeof pk !== 'string' || hasOwn(out, pk)) continue;
            out[pk] = { member: model.member(cur, pk), reader: canOf(cur, 'reader', pk, {ctx}) };
          }
          return out;
        }
        if (input.kind === 'roster') {
          const roster = rosterOf(cur, model.members(cur).map(m => observationSatisfied(m,ctx) ? m : {...m,reader:false,writer:false,administrator:false,publisher:false,scopes:[]}), ctx);
          if (typeof input.role === 'string') {
            if (input.role === 'guardians') return roster.guardians && Array.isArray(roster.guardians.members) ? roster.guardians.members.map(g => g.publicKey) : [];
            const value = Object.prototype.hasOwnProperty.call(roster, input.role) ? roster[input.role] : null;
            return Array.isArray(value) ? value : [];
          }
          return roster;
        }
        if (input.kind === 'signals') {
          const rules = signalRulesOf(cur);
          if (input.author === undefined) return { rules };
          const atMs = Number.isSafeInteger(input.atMs) ? input.atMs : 0;
          return { rules: resolveSignalRules(rules, input.author, (capability, actor) => canOf(cur, capability, actor, { atMs,ctx })) };
        }
        if (input.kind === 'schedule') return normalizeSchedule(cur.schedule);
        if (input.kind === 'consensusPartitions') return collectConsensusPartitions(cur);
        if (input.kind === 'consensus') {
          const allScopes = collectConsensusPartitions(cur);
          if (input.partition !== undefined) {
            const norm = normalizePartition(input.partition);
            if (norm === null) return null;
            const k = partitionKey(norm);
            return hasOwn(allScopes, k) ? allScopes[k] : null;
          }
          const values = Object.values(allScopes);
          if (values.length === 1) return values[0];
          if (hasOwn(allScopes, 'log')) return allScopes.log;
          if (hasOwn(allScopes, 'public')) return allScopes.public;
          return null;
        }
        if (input.kind === 'minClientVersion') return minClientVersionOf(cur);
        if (input.kind === 'logTargets') return normalizeLogTargets(cur.logTargets === undefined ? { sources: [] } : cur.logTargets);
        if (input.kind === 'guardians') return { guardians: cur.guardians ?? null, recoveryRequests: cur.recoveryRequests ?? {} };
        if (input.publicKey) return model.member(cur, input.publicKey);
      }
      return cur;
    },
  };
}

// ---------------------------------------------------------------------------------------------
// attested: explicit member list, host-attested auto-admission by readers, guardians, invites.
// ---------------------------------------------------------------------------------------------

function normalizeAttested(state) {
  const s = state && typeof state === 'object' ? state : {};
  return { ...s, members: membersMap(s.members), admission: s.admission ?? null };
}

function policyOf(cur) {
  return cur.admission && typeof cur.admission === 'object' && !Array.isArray(cur.admission) ? cur.admission : { mode: 'attested' };
}

function receivePermitValid(p) {
  if (!p || typeof p!=='object' || Array.isArray(p) || Object.keys(p).sort().join(',')!=='epochs,generation,id,publicKey,source,wrapKey' ||
      ![p.id,p.source,p.generation].every(v=>typeof v==='string' && HEX32.test(v)) || !HEX_PUBLIC_KEY.test(p.publicKey || '') || !HEX_MLKEM.test(p.wrapKey || '') ||
      !Array.isArray(p.epochs) || p.epochs.length<1 || p.epochs.length>8) return false;
  return p.epochs.every((e,i)=>e && typeof e==='object' && Object.keys(e).sort().join(',')==='epoch,group,keyCommitment,mailboxVerifyKey,scopeLogId' &&
    (e.group==='default' || HEX32.test(e.group || '')) && Number.isSafeInteger(e.epoch) && e.epoch>=0 && HEX32.test(e.scopeLogId || '') &&
    HEX32.test(e.keyCommitment || '') && HEX_PUBLIC_KEY.test(e.mailboxVerifyKey || '') && (i===0 || p.epochs[i-1].group<e.group));
}
function receivePermitLive(cur,p,ctx) {
  const policy=cur.admission?.observationSources?.[p.source];
  if (!policy || (cur.admission?.removed || []).includes(p.publicKey)) return false;
  const member=memberIn(cur.members,p.publicKey);
  if (member && member.wrapKey!==p.wrapKey) return false;
  const projection={kind:'authority',query:{kind:'authorized',generation:p.generation,publicKey:p.publicKey,wrapKey:p.wrapKey,target:ctx.logId,capability:policy.capability || 'member'}};
  return observationSatisfied({observation:{source:p.source,projection,expected:true}},ctx);
}
function receiveEpochMatches(a,b) {
  return a.group===b.group && a.epoch===b.epoch && a.scopeLogId===b.scopeLogId && a.keyCommitment===b.keyCommitment && a.mailboxVerifyKey===b.mailboxVerifyKey;
}

/** Is `input` an action paranoid mode reserves for an owner's device (P2)? */
function paranoidGated(cur, input) {
  if (!input || typeof input !== 'object') return false;
  const adm = policyOf(cur);
  if (input.action === 'setMode') return isParanoid(adm) && input.mode !== 'paranoid';
  if (!isParanoid(adm)) return false;
  if (input.action === 'setPasses') return input.passes !== null;
  return input.action === 'pinHostKey' || input.action === 'addAccount' || input.action === 'removeAccount';
}

/**
 * Is `actor` an owner's device: a member whose recorded host attestation verifies against the
 * current `admission.hostKey` for this log, names an account in `admission.accounts`, and is
 * subject `device` (not an agent)? Re-verified here, so a forged record proves nothing.
 */
function ownerDevice(cur, actor, ctx) {
  const m = memberIn(cur.members, actor);
  const rec = m ? attestedRecord(m.attested, actor) : null;
  if (!rec || rec.subject !== 'device') return false;
  const adm = policyOf(cur);
  if (!Array.isArray(adm.accounts) || !adm.accounts.includes(rec.accountId)) return false;
  const p = rec.attestation.payload;
  if (p.grant !== undefined && p.grant !== 'member') return false;
  if ((typeof p.subject === 'string' && p.subject.length > 0 ? p.subject : 'device') !== 'device') return false;
  if (typeof ctx.logId !== 'string' || p.logId !== ctx.logId) return false;
  const hostKey = adm.hostKey;
  if (!hostKey || !HEX_PUBLIC_KEY.test(hostKey)) return false;
  return verifyMLDSA65(hostKey, hostAttestationMessage(p), rec.attestation.signature);
}

/** Last-writer-wins (canonical order) update of one single-valued attested policy field. */
function setPolicyField(cur, field, value, eventPayload, mode = 'attested') {
  const base = cur.admission && typeof cur.admission === 'object' && !Array.isArray(cur.admission)
    ? cur.admission
    : mode === 'attested' ? { mode: 'attested' } : {};
  return {
    ok: true,
    state: { ...cur, admission: { ...base, [field]: value } },
    events: [{ topic: '$admission.policy_field_set', payload: { field, ...eventPayload } }],
  };
}

export const attestedAdmission = defineAdmission({
  mode: 'attested',
  normalize: normalizeAttested,
  member: (cur, pk) => memberIn(cur.members, pk),
  members: cur => memberList(cur.members),
  setWrapKeys(cur, author, keys, atMs) {
    const existing = memberIn(cur.members, author);
    if (!existing || isMemberExpired(existing, atMs)) return null;
    return { ...cur, members: putMember(cur.members, normalizeMember({ ...existing, ...keys }, true)) };
  },
  roster: cur => ({
    removedMembers: cur.admission && Array.isArray(cur.admission.removed) ? cur.admission.removed : [],
    admission: cur.admission ?? null,
    guardians: cur.guardians ?? null,
    recoveryRequests: cur.recoveryRequests ?? {},
  }),
  controls: env => env.can('administrator', env.tx.author),

  reduce(env) {
    const { cur, input, tx, ctx, atMs } = env;
    // An admission rewrites the members index, reading every key of it: read them all now, so the
    // lookups before (the author's record, the newcomer's) find a filled map instead of each
    // crossing to the host on its own.
    if (input.action === 'setMember') Object.keys(cur.members);
    const authorIsAdmin = env.can('administrator', tx.author);

    if (input.action==='createReceivePermit' || input.action==='revokeReceivePermit') {
      if (!authorIsAdmin) return {ok:false,code:'admin_required'};
      const permits=cur.admission?.receivePermits || {};
      if (input.action==='revokeReceivePermit') {
        if (!HEX32.test(input.id || '') || !hasOwn(permits,input.id)) return {ok:false,code:'receive_permit_missing'};
        return setPolicyField(cur,'receivePermits',{...permits,[input.id]:{...permits[input.id],revoked:true}},{id:input.id});
      }
      const p=input.permit;
      if (!receivePermitValid(p) || !receivePermitLive(cur,p,ctx)) return {ok:false,code:'receive_permit_invalid'};
      if (hasOwn(permits,p.id)) return {ok:false,code:'receive_permit_exists'};
      if (Object.keys(permits).length>=128) return {ok:false,code:'receive_permit_limit'};
      const groups=ctx.topic('$keys')?.groups || {};
      for (const e of p.epochs) {
        const group=groups[e.group],epoch=group?.epochs?.[String(e.epoch)];
        if (!group || group.policy?.history==='from-join' || group.currentEpoch!==e.epoch || !epoch || !receiveEpochMatches(e,{...epoch,group:e.group})) return {ok:false,code:'receive_epoch_invalid'};
      }
      return setPolicyField(cur,'receivePermits',{...permits,[p.id]:{permit:p,revoked:false}},{id:p.id});
    }

    // P2: under paranoid, leaving it (setMode) and changing who the host vouches
    // for (pinHostKey / addAccount / removeAccount) take an administrator that is an owner's device.
    if (authorIsAdmin && paranoidGated(cur, input) && !ownerDevice(cur, tx.author, ctx)) {
      return { ok: false, code: 'paranoid_downgrade_forbidden' };
    }

    if (input.action === 'setObservationSource') {
      if (!authorIsAdmin) return {ok:false,code:'admin_required'};
      if (!HEX32.test(input.source || '')) return {ok:false,code:'observation_source_invalid'};
      const sources={...(cur.admission?.observationSources || {})};
      const normalizeCapRule = r => {
        if (!r || typeof r!=='object' || Array.isArray(r) || Object.keys(r).some(k=>!['accountId','writer','administrator','publisher','scopes'].includes(k)) ||
            !Array.isArray(r.scopes || []) || (r.scopes || []).some(x=>typeof x!=='string' || x.length>128)) return null;
        return {
          ...(typeof r.accountId==='string' && r.accountId.length>0 && r.accountId.length<=128 ? {accountId:r.accountId} : {}),
          reader: true,
          writer: r.writer===true,
          administrator: r.administrator===true,
          publisher: r.publisher===true,
          scopes: sortedKeys(r.scopes || []),
        };
      };
      if (input.policy===null) delete sources[input.source];
      else {
        const p=input.policy;
        if (!p || typeof p!=='object' || Array.isArray(p) || Object.keys(p).some(k=>!['capability','capabilities','maxDelegationDepth','accountId','writer','administrator','publisher','scopes'].includes(k)) || !/^[a-z][a-z0-9:_-]{0,63}$/.test(p.capability || 'member') ||
            !Array.isArray(p.scopes || []) || (p.scopes || []).some(x=>typeof x!=='string' || x.length>128)) return {ok:false,code:'observation_policy_invalid'};
        if (p.maxDelegationDepth !== undefined && (typeof p.maxDelegationDepth !== 'number' || !Number.isInteger(p.maxDelegationDepth) || p.maxDelegationDepth < 0 || p.maxDelegationDepth > MAX_DELEGATION_DEPTH)) {
          return {ok:false,code:'observation_policy_invalid'};
        }
        let normalizedCaps;
        if (p.capabilities !== undefined) {
          if (!p.capabilities || typeof p.capabilities!=='object' || Array.isArray(p.capabilities)) return {ok:false,code:'observation_policy_invalid'};
          const entries = Object.entries(p.capabilities);
          if (entries.length === 0 || entries.length > 16) return {ok:false,code:'observation_policy_invalid'};
          normalizedCaps = {};
          for (const [capName, rule] of entries.sort(([a],[b])=>a<b?-1:a>b?1:0)) {
            if (!/^[a-z][a-z0-9:_-]{0,63}$/.test(capName)) return {ok:false,code:'observation_policy_invalid'};
            const norm = normalizeCapRule(rule);
            if (!norm) return {ok:false,code:'observation_policy_invalid'};
            normalizedCaps[capName] = norm;
          }
        }
        if (!hasOwn(sources,input.source) && Object.keys(sources).length>=64) return {ok:false,code:'observation_source_limit'};
        sources[input.source]={
          ...(typeof p.accountId==='string' && p.accountId.length>0 && p.accountId.length<=128?{accountId:p.accountId}:{}),
          capability:p.capability || 'member',
          reader:true,writer:p.writer===true,administrator:p.administrator===true,publisher:p.publisher===true,scopes:sortedKeys(p.scopes || []),
          ...(normalizedCaps ? {capabilities:normalizedCaps} : {}),
          ...(p.maxDelegationDepth !== undefined ? {maxDelegationDepth:p.maxDelegationDepth} : {}),
        };
      }
      if (input.replaceDevices!==undefined && (!Array.isArray(input.replaceDevices) || input.replaceDevices.length>1024 || input.replaceDevices.some(pk=>!HEX_PUBLIC_KEY.test(pk || '')))) return {ok:false,code:'observation_migration_invalid'};
      if (input.policy===null && input.replaceDevices?.length) return {ok:false,code:'observation_migration_invalid'};
      let members=cur.members;
      for (const pk of input.replaceDevices || []) members=keyedMapDelete(members,pk);
      // Source policy is a maintained target decision, not just an enrollment rule.
      // Re-map existing native memberships; removing a source/capability withdraws them.
      const policy=sources[input.source];
      for(const member of memberList(members)){
        const condition=member.observation;
        if(condition?.source!==input.source||condition.projection?.kind!=='authority')continue;
        const capability=condition.projection.query?.capability;
        const role=policy?.capabilities
          ? (hasOwn(policy.capabilities,capability)?policy.capabilities[capability]:null)
          : policy&&(policy.capability||'member')===capability?policy:null;
        const tooDeep=Array.isArray(condition.require)&&condition.require.length>(policy?.maxDelegationDepth??MAX_DELEGATION_DEPTH);
        if(!role||tooDeep){members=keyedMapDelete(members,member.publicKey);continue;}
        const next={...member,reader:true,writer:role.writer===true,administrator:role.administrator===true,publisher:role.publisher===true,scopes:role.scopes||[]};
        if(role.accountId)next.accountId=role.accountId;else delete next.accountId;
        members=putMember(members,next);
      }
      // Explicit target-admin handover removes old grants permanently. Source admission can
      // restore them under a fresh maintained condition, including via a reader custodian.
      return setPolicyField({...cur,members},'observationSources',sources,{source:input.source});
    }
    if (input.action === 'admitObserved') {
      const p=cur.admission?.observationSources?.[input.source];
      const m=input.member;
      if (!p || !m || !HEX32.test(input.generation || '') || !HEX_PUBLIC_KEY.test(m.publicKey || '') || !HEX_MLKEM.test(m.wrapKey || '') || Object.keys(m).length!==2) return {ok:false,code:'observed_grant_invalid'};
      if (tx.author!==m.publicKey && !env.can('reader',tx.author)) return {ok:false,code:'observed_grant_author_invalid'};
      if (Array.isArray(cur.admission?.removed) && cur.admission.removed.includes(m.publicKey)) return {ok:false,code:'author_blocked'};
      // Resolve multi-capability role mapping (falls back cleanly to top-level single capability).
      const requestedCap = typeof input.capability === 'string' && input.capability.length > 0 ? input.capability : (p.capability || 'member');
      if (!/^[a-z][a-z0-9:_-]{0,63}$/.test(requestedCap)) return {ok:false,code:'observed_grant_invalid'};
      let effectiveRole;
      if (p.capabilities && hasOwn(p.capabilities, requestedCap)) effectiveRole = p.capabilities[requestedCap];
      else if (!p.capabilities && (p.capability || 'member') === requestedCap) effectiveRole = p;
      else return {ok:false,code:'observed_capability_not_trusted'};
      // An existing ordinary membership is never silently replaced by a foreign condition.
      const previous=memberIn(cur.members,m.publicKey);
      if(previous && !previous.observation)return {ok:false,code:'member_requires_authority_handover'};
      if (previous && !authorIsAdmin && tx.author!==m.publicKey && (!previous.observation || previous.observation.source!==input.source || observationSatisfied(previous,ctx))) return {ok:false,code:'member_exists'};
      let observation;
      if (input.delegate !== undefined && input.delegates !== undefined) return {ok:false,code:'observed_grant_invalid'};
      const chain = input.delegates !== undefined ? input.delegates : (input.delegate !== undefined ? [input.delegate] : null);
      if (chain !== null) {
        // Bounded N-hop authority delegation (1..=MAX_DELEGATION_DEPTH links, e.g. Org -> Team -> Personal Home -> Device).
        // Each link i verifies authority[i] delegates to authority[i+1] with maxDepth >= remaining links after i+1;
        // the leaf authority authorizes (publicKey, wrapKey) for this target.
        if (!Array.isArray(chain) || chain.length === 0 || chain.length > MAX_DELEGATION_DEPTH) return {ok:false,code:'observed_grant_invalid'};
        const policyMaxDepth = typeof p.maxDelegationDepth === 'number' ? p.maxDelegationDepth : MAX_DELEGATION_DEPTH;
        if (chain.length > policyMaxDepth) return {ok:false,code:'observed_delegation_depth_exceeded'};
        const hops = [{ source: input.source, generation: input.generation, capability: requestedCap }];
        const seenLogs = new Set([input.source]);
        for (const d of chain) {
          if (!d || typeof d !== 'object' || Array.isArray(d) || !HEX32.test(d.source || '') || !HEX32.test(d.generation || '') || seenLogs.has(d.source)) {
            return {ok:false,code:'observed_grant_invalid'};
          }
          const delegateCap = typeof d.capability === 'string' && d.capability.length > 0 ? d.capability : 'member';
          if (!/^[a-z][a-z0-9:_-]{0,63}$/.test(delegateCap)) return {ok:false,code:'observed_grant_invalid'};
          seenLogs.add(d.source);
          hops.push({ source: d.source, generation: d.generation, capability: delegateCap });
        }
        const conditions = [];
        for (let i = 0; i < chain.length; i++) {
          const curHop = hops[i];
          const nextHop = hops[i + 1];
          const remaining = chain.length - 1 - i;
          conditions.push({
            source: curHop.source,
            projection: {
              kind: 'authority',
              query: {
                kind: 'delegated',
                generation: curHop.generation,
                delegateLogId: nextHop.source,
                target: ctx.logId,
                capability: curHop.capability,
                delegateCapability: nextHop.capability,
                ...(remaining > 0 ? { minMaxDepth: remaining } : {}),
              },
            },
            expected: true,
          });
        }
        const leaf = hops[hops.length - 1];
        conditions.push({
          source: leaf.source,
          projection: {
            kind: 'authority',
            query: {
              kind: 'authorized',
              generation: leaf.generation,
              publicKey: m.publicKey,
              wrapKey: m.wrapKey,
              target: ctx.logId,
              capability: leaf.capability,
            },
          },
          expected: true,
        });
        observation = { ...conditions[0], require: conditions.slice(1) };
      } else {
        const projection={kind:'authority',query:{kind:'authorized',generation:input.generation,publicKey:m.publicKey,wrapKey:m.wrapKey,target:ctx.logId,capability:requestedCap}};
        observation={source:input.source,projection,expected:true};
      }
      const next={...normalizeMember({...m,...effectiveRole,subject:'device',observation,admittedBy:tx.author}),membershipId:tx.opId,...(effectiveRole.accountId ? {accountId:effectiveRole.accountId} : {})};
      if(!observationSatisfied(next,ctx))return {ok:false,code:'observed_grant_unavailable'};
      return {ok:true,state:{...cur,members:putMember(cur.members,next)},events:[{topic:'$admission.member',payload:{publicKey:next.publicKey}}]};
    }

    if (input.action === 'setMember') {
      // An administrator admits anyone. Any other reader admits only a host-attested newcomer, and
      // only with exactly the grant the on-log policy pre-authorizes for it (administrator included).
      if (!authorIsAdmin && (!env.can('reader', tx.author) || !input.attestation)) return { ok: false, code: 'admin_required' };
      if (!input.member || typeof input.member !== 'object') return { ok: false, code: 'invalid_member' };
      if (!authorIsAdmin && input.member.observation !== undefined) return {ok:false,code:'admin_required'};
      let next = normalizeMember({ ...input.member, admittedBy: tx.author });
      const prev = memberIn(cur.members, next.publicKey);
      next={...next,membershipId:prev ? prev.membershipId || 'genesis' : tx.opId,...(prev?.accountId && next.observation?.source===prev.observation?.source ? {accountId:prev.accountId} : {})};
      if (!authorIsAdmin && prev?.observation) return {ok:false,code:'observed_member_requires_admin'};
      if (input.attestation) {
        const rejected = verifyHostAttestation(cur, input.attestation, input.member, tx, ctx);
        if (rejected) return rejected;
        if (!authorIsAdmin) {
          const pre = preauthorizedGrant(cur, input.attestation.payload, next, tx);
          if (!pre.ok) return pre;
          if (!grantMatches(next, pre.grant)) return { ok: false, code: 'attestation_policy_mismatch' };
        }
      }
      // `attested` comes only from a verified host attestation; a later role change keeps it.
      const attested = input.attestation ? attestedFrom(input.attestation, next.publicKey) : prev ? attestedRecord(prev.attested, next.publicKey) : null;
      if (attested) next = { ...next, attested };
      const nextMembers = putMember(cur.members, next);
      if (prev && prev.administrator && !next.administrator && !keyedMapSome(nextMembers, m => m.administrator)) {
        return { ok: false, code: 'last_admin_required' };
      }
      const lost = checkReaderLoss(ctx, prev, next, next.publicKey);
      if (lost) return lost;
      let admission = cur.admission;
      if (authorIsAdmin && admission && Array.isArray(admission.removed) && admission.removed.includes(next.publicKey)) {
        admission = { ...admission, removed: admission.removed.filter(k => k !== next.publicKey) };
      }
      if (input.attestation && !prev) admission = countInviteUse(admission, input.attestation.payload);
      return { ok: true, state: { ...cur, members: nextMembers, admission }, events: [{ topic: '$admission.member', payload: { publicKey: next.publicKey } }] };
    }

    if (input.action === 'refreshAttestation') {
      // A newer host attestation for an existing member (its verified org `groups` changed, or
      // it simply expired): only `attested` changes, never a role. The member itself or an
      // administrator submits it; it must be newer than the recorded one, for the same account and
      // subject, so an older attestation can never be replayed to restore groups.
      const pk = input.attestation && input.attestation.payload ? input.attestation.payload.publicKey : null;
      const prev = typeof pk === 'string' ? memberIn(cur.members, pk) : null;
      if (!prev) return { ok: false, code: 'member_required' };
      if (!authorIsAdmin && tx.author !== prev.publicKey) return { ok: false, code: 'admin_required' };
      const rejected = verifyHostAttestation(cur, input.attestation, prev, tx, ctx);
      if (rejected) return rejected;
      const next = attestedFrom(input.attestation, prev.publicKey);
      if (!next) return { ok: false, code: 'attestation_invalid' };
      const recorded = attestedRecord(prev.attested, prev.publicKey);
      if (recorded) {
        if (recorded.accountId !== next.accountId || recorded.subject !== next.subject) return { ok: false, code: 'attestation_subject_mismatch' };
        if (!(next.attestation.payload.issuedAt > recorded.attestation.payload.issuedAt)) return { ok: false, code: 'attestation_not_newer' };
      }
      return {
        ok: true,
        state: { ...cur, members: putMember(cur.members, { ...prev, attested: next }) },
        events: [{ topic: '$admission.member', payload: { publicKey: prev.publicKey } }],
      };
    }

    if (input.action === 'requestRecovery') {
      const guardians = cur.guardians;
      if (!guardians || !Array.isArray(guardians.members) || guardians.members.length === 0) {
        return { ok: false, code: 'guardians_not_configured' };
      }
      if (!HEX_PUBLIC_KEY.test(input.newPublicKey || '')) return { ok: false, code: 'invalid_recovery_key' };
      if (typeof input.newWrapKey !== 'string' || !HEX_MLKEM.test(input.newWrapKey)) return { ok: false, code: 'invalid_recovery_key' };
      if (tx.author !== input.newPublicKey && !authorIsAdmin) return { ok: false, code: 'recovery_author_mismatch' };
      const requestId = typeof input.requestId === 'string' && input.requestId.length > 0 && input.requestId.length <= 128 ? input.requestId : tx.opId;
      const requests = { ...(cur.recoveryRequests || {}) };
      if (Object.prototype.hasOwnProperty.call(requests, requestId)) {
        return { ok: false, code: 'recovery_request_exists' };
      }
      const pendingKeys = Object.keys(requests).filter(k => requests[k] && requests[k].status === 'pending');
      if (pendingKeys.length >= 64) {
        return { ok: false, code: 'recovery_requests_limit' };
      }
      requests[requestId] = {
        requestId,
        newPublicKey: input.newPublicKey,
        newWrapKey: input.newWrapKey,
        label: typeof input.label === 'string' ? input.label.slice(0, 80) : 'Recovered device',
        verificationCode: typeof input.verificationCode === 'string' ? input.verificationCode.slice(0, 32) : '',
        approvals: [],
        status: 'pending',
        createdAtMs: atMs,
      };
      return {
        ok: true,
        state: { ...cur, recoveryRequests: requests },
        events: [{ topic: '$admission.recovery_requested', payload: { requestId, newPublicKey: input.newPublicKey } }],
      };
    }

    if (input.action === 'approveRecovery') {
      const guardians = cur.guardians;
      const activeGuardians = new Set((guardians && Array.isArray(guardians.members) ? guardians.members : []).map(g => g.publicKey));
      if (!activeGuardians.has(tx.author)) {
        return { ok: false, code: 'guardian_required' };
      }
      const requests = { ...(cur.recoveryRequests || {}) };
      const req = Object.prototype.hasOwnProperty.call(requests, input.requestId) ? requests[input.requestId] : null;
      if (!req || req.status !== 'pending') return { ok: false, code: 'recovery_request_not_found' };
      if (typeof input.expectedNewPublicKey === 'string' && input.expectedNewPublicKey !== req.newPublicKey) {
        return { ok: false, code: 'recovery_key_mismatch' };
      }
      const approvals = sortedKeys((req.approvals || []).filter(g => activeGuardians.has(g)).concat([tx.author]));
      const completed = approvals.length >= guardians.threshold;
      requests[input.requestId] = { ...req, approvals, status: completed ? 'completed' : 'pending' };
      let members = cur.members;
      if (completed) {
        members = putMember(cur.members, {...normalizeMember({
          publicKey: req.newPublicKey,
          ...(req.newWrapKey ? { wrapKey: req.newWrapKey } : {}),
          label: req.label,
          admittedBy: tx.author,
          reader: true,
          writer: true,
          administrator: true,
          publisher: true,
        }),membershipId:tx.opId});
      }
      return {
        ok: true,
        state: { ...cur, members, recoveryRequests: requests },
        events: [{ topic: completed ? '$admission.recovery_completed' : '$admission.recovery_approved', payload: { requestId: input.requestId, guardian: tx.author, approvals: approvals.length, threshold: guardians.threshold } }],
      };
    }

    return null;
  },

  control(env) {
    const { cur, input, ctx } = env;

    if (input.action === 'setGuardians') {
      if (input.guardians === null) {
        return { ok: true, state: { ...cur, guardians: null }, events: [{ topic: '$admission.guardians_cleared', payload: {} }] };
      }
      const g = input.guardians;
      if (!g || typeof g !== 'object' || !Array.isArray(g.members) || g.members.length === 0) {
        return { ok: false, code: 'invalid_guardians' };
      }
      const cleaned = [];
      const seen = new Set();
      for (const item of g.members) {
        const hasWrap = typeof item?.wrapKey === 'string' && HEX_MLKEM.test(item.wrapKey);
        if (
          !item ||
          !HEX_PUBLIC_KEY.test(item.publicKey || '') ||
          !hasWrap ||
          seen.has(item.publicKey)
        ) {
          return { ok: false, code: 'invalid_guardian' };
        }
        seen.add(item.publicKey);
        cleaned.push({
          publicKey: item.publicKey,
          wrapKey: item.wrapKey,
          ...(typeof item.label === 'string' && item.label.length > 0 ? { label: item.label.slice(0, 80) } : {}),
        });
      }
      cleaned.sort(byPublicKey);
      const threshold = Number(g.threshold);
      if (!Number.isSafeInteger(threshold) || threshold < 1 || threshold > cleaned.length) {
        return { ok: false, code: 'invalid_guardian_threshold' };
      }
      return {
        ok: true,
        state: { ...cur, guardians: { threshold, members: cleaned } },
        events: [{ topic: '$admission.guardians_updated', payload: { threshold, count: cleaned.length } }],
      };
    }

    if (input.action === 'removeMember') {
      if (!HEX_PUBLIC_KEY.test(input.publicKey || '')) return { ok: false, code: 'invalid_member' };
      const members = keyedMapDelete(cur.members, input.publicKey);
      if (!keyedMapSome(members, m => m.administrator)) return { ok: false, code: 'last_admin_required' };
      const lost = checkReaderLoss(ctx, memberIn(cur.members, input.publicKey), null, input.publicKey);
      if (lost) return lost;
      let admission = cur.admission;
      if (admission && typeof admission === 'object') {
        const prevRemoved = Array.isArray(admission.removed) ? admission.removed : [];
        admission = { ...admission, removed: sortedKeys(prevRemoved.concat([input.publicKey])).slice(-512) };
      }
      return { ok: true, state: { ...cur, members, admission }, events: [{ topic: '$admission.removed', payload: { publicKey: input.publicKey } }] };
    }

    if (input.action === 'createInvite') {
      const inv = input.invite;
      if (!inv || typeof inv !== 'object' || Array.isArray(inv) || typeof inv.inviteId !== 'string' || inv.inviteId.length < 1 || inv.inviteId.length > 128) {
        return { ok: false, code: 'invalid_invite' };
      }
      if ((inv.role !== undefined && !Object.prototype.hasOwnProperty.call(INVITE_ROLE_GRANTS, inv.role)) ||
          (inv.maxUses !== undefined && (!Number.isSafeInteger(inv.maxUses) || inv.maxUses < 1)) ||
          (inv.expiresAtMs !== undefined && (!Number.isSafeInteger(inv.expiresAtMs) || inv.expiresAtMs < 1)) ||
          (inv.publisher !== undefined && typeof inv.publisher !== 'boolean') ||
          (inv.scopes !== undefined && !validScopeList(inv.scopes))) {
        return { ok: false, code: 'invalid_invite' };
      }
      const admission = policyOf(cur);
      const existing = Array.isArray(admission.invites) ? admission.invites : [];
      // An invite id is created once: re-creating it would un-revoke it or reset its use count.
      if (existing.some(i => i.inviteId === inv.inviteId)) return { ok: false, code: 'invite_exists' };
      const { revoked: _revoked, uses: _uses, ...fields } = inv;
      const invites = existing.concat([{ ...fields, role: inv.role || 'writer', revoked: false, uses: 0 }]).slice(-128);
      return { ok: true, state: { ...cur, admission: { ...admission, invites } }, events: [{ topic: '$admission.invite_created', payload: { inviteId: inv.inviteId } }] };
    }

    if (input.action === 'revokeInvite') {
      if (typeof input.inviteId !== 'string' || !input.inviteId) return { ok: false, code: 'invalid_invite' };
      const admission = cur.admission && typeof cur.admission === 'object' ? cur.admission : null;
      if (!admission || !Array.isArray(admission.invites)) return { ok: false, code: 'invite_not_found' };
      let found = false;
      const invites = admission.invites.map(i => {
        if (i.inviteId !== input.inviteId) return i;
        found = true;
        return { ...i, revoked: true };
      });
      if (!found) return { ok: false, code: 'invite_not_found' };
      return { ok: true, state: { ...cur, admission: { ...admission, invites } }, events: [{ topic: '$admission.invite_revoked', payload: { inviteId: input.inviteId } }] };
    }

    if (input.action === 'setGroupPolicy') {
      const gp = input.groupPolicy;
      if (gp !== null && (!gp || typeof gp !== 'object' || !Array.isArray(gp.rules) || gp.rules.length > 32)) {
        return { ok: false, code: 'invalid_group_policy' };
      }
      const admission = policyOf(cur);
      return {
        ok: true,
        state: { ...cur, admission: { ...admission, groupPolicy: gp } },
        events: [{ topic: '$admission.group_policy_updated', payload: { rules: gp ? gp.rules.length : 0 } }],
      };
    }

    // Single-valued policy fields: each action rewrites one field over the merged state.
    if (input.action === 'setMode') {
      if (input.mode !== 'attested' && input.mode !== 'paranoid') return { ok: false, code: 'invalid_admission_mode' };
      return setPolicyField(cur, 'mode', input.mode, { mode: input.mode });
    }

    if (input.action === 'setOwnerGrant' || input.action === 'setAgentGrant') {
      if (!validGrantInput(input.grant)) return { ok: false, code: 'invalid_grant' };
      const owner = input.action === 'setOwnerGrant';
      const grant = normalizeGrant(input.grant, owner ? OWNER_GRANT_DEFAULT : AGENT_GRANT_DEFAULT);
      return setPolicyField(cur, owner ? 'grant' : 'agentGrant', grant, { administrator: grant.administrator });
    }

    // Set-valued `accounts`: add/remove one principal.
    if (input.action === 'addAccount' || input.action === 'removeAccount') {
      if (typeof input.account !== 'string' || input.account.length < 1 || input.account.length > 256) return { ok: false, code: 'invalid_account' };
      const admission = policyOf(cur);
      const prev = Array.isArray(admission.accounts) ? admission.accounts : [];
      const adding = input.action === 'addAccount';
      if (adding && !prev.includes(input.account) && prev.length >= 256) return { ok: false, code: 'accounts_limit' };
      const accounts = adding ? sortedKeys(prev.concat([input.account])) : prev.filter(a => a !== input.account);
      return {
        ok: true,
        state: { ...cur, admission: { ...admission, accounts } },
        events: [{ topic: adding ? '$admission.account_added' : '$admission.account_removed', payload: {} }],
      };
    }

    return null;
  },
});

// ---------------------------------------------------------------------------------------------
// open: zero-OAuth public pages (open read/write unless blocked; optional vouching).
// ---------------------------------------------------------------------------------------------

function keySetHas(set, pk) {
  if (!HEX_PUBLIC_KEY.test(pk || '')) return false;
  if (Array.isArray(set)) return set.includes(pk);
  return keyedMapGet(set, pk) === true;
}

function keySetKeys(set) {
  if (Array.isArray(set)) return sortedKeys(set.filter(k => HEX_PUBLIC_KEY.test(k || '')));
  return keyedMapKeys(set).filter(k => keyedMapGet(set, k) === true);
}

function keySetToMap(set) {
  if (Array.isArray(set)) {
    let out = {};
    for (const k of set) if (HEX_PUBLIC_KEY.test(k || '')) out = keyedMapPut(out, k, true);
    return out;
  }
  return set && typeof set === 'object' ? set : {};
}

function normalizeOpen(state) {
  const s = state && typeof state === 'object' ? state : {};
  return {
    admins: Array.isArray(s.admins) ? sortedKeys(s.admins.filter(k => HEX_PUBLIC_KEY.test(k || ''))) : [],
    ...(Array.isArray(s.moderators) && s.moderators.length > 0 ? { moderators: sortedKeys(s.moderators.filter(k => HEX_PUBLIC_KEY.test(k || ''))) } : {}),
    members: membersMap(s.members),
    openRead: s.openRead !== false,
    openWrite: s.openWrite !== false,
    blockedAuthors: Array.isArray(s.blockedAuthors) ? sortedKeys(s.blockedAuthors.filter(k => HEX_PUBLIC_KEY.test(k || ''))) : keySetToMap(s.blockedAuthors),
    vouchedAuthors: Array.isArray(s.vouchedAuthors) ? sortedKeys(s.vouchedAuthors.filter(k => HEX_PUBLIC_KEY.test(k || ''))) : keySetToMap(s.vouchedAuthors),
    antiSpam: s.antiSpam && typeof s.antiSpam === 'object' ? s.antiSpam : null,
    admission: s.admission ?? null,
    ...(s.schedule === undefined ? {} : { schedule: s.schedule }),
    ...(s.consensusPartitions === undefined ? {} : { consensusPartitions: s.consensusPartitions }),
    ...(s.signals === undefined ? {} : { signals: s.signals }),
    ...(s.topicAccess === undefined ? {} : { topicAccess: s.topicAccess }),
    ...(s.logTargets === undefined ? {} : { logTargets: s.logTargets }),
  };
}

/** An explicit member, or the synthesized record of an admin or moderator. */
function openMember(cur, pk) {
  const existing = memberIn(cur.members, pk);
  const isAdmin = cur.admins.includes(pk);
  const isModerator = Array.isArray(cur.moderators) && cur.moderators.includes(pk);
  if (!isAdmin && !isModerator) return existing;
  return {
    publicKey: pk,
    ...(existing && existing.wrapKey ? { wrapKey: existing.wrapKey } : {}),
    ...(existing && existing.membershipId ? {membershipId:existing.membershipId} : {}),
    ...(existing && existing.observation ? {observation:existing.observation} : {}),
    ...(existing && existing.admittedBy ? { admittedBy: existing.admittedBy } : {}),
    ...(existing && typeof existing.label === 'string' ? { label: existing.label } : {}),
    ...(existing && typeof existing.subject === 'string' ? { subject: existing.subject } : {}),
    ...(existing && Array.isArray(existing.scopes) && existing.scopes.length > 0 ? { scopes: existing.scopes } : {}),
    reader: true,
    writer: true,
    administrator: isAdmin,
    publisher: isAdmin || Boolean(existing && existing.publisher),
  };
}

/** Explicit members plus synthesized records for every admin and moderator. */
function openMembers(cur) {
  return sortedKeys(
    keyedMapKeys(cur.members).concat(cur.admins, Array.isArray(cur.moderators) ? cur.moderators : []),
  ).map(pk => openMember(cur, pk));
}

export const openAdmission = defineAdmission({
  mode: 'open',
  normalize: normalizeOpen,
  member: openMember,
  members: openMembers,
  can(cur, member, capability, actor, opts) {
    if (!HEX_PUBLIC_KEY.test(actor || '')) return false;
    const admin = cur.admins.includes(actor);
    const moderator = Array.isArray(cur.moderators) && cur.moderators.includes(actor);
    const blocked = keySetHas(cur.blockedAuthors, actor);
    if (capability === 'blocked') return blocked;
    if (capability === 'administrator') return admin;
    if (capability === 'scope:moderate') return admin || (!blocked && (moderator || memberHasCapability(member(actor), 'scope:moderate', opts)));
    if (capability === 'publisher') return admin || memberHasCapability(member(actor), 'publisher', opts);
    if (capability === 'writer') {
      if (blocked) return false;
      if (admin || moderator || memberHasCapability(member(actor), 'writer', opts)) return true;
      if (!cur.openWrite) return false;
      if (cur.antiSpam && cur.antiSpam.requireVouch === true) {
        const m = member(actor);
        if (m && isMemberExpired(m, opts?.atMs)) return false;
        return keySetHas(cur.vouchedAuthors, actor);
      }
      return true;
    }
    if (capability === 'reader') {
      if (blocked) return false;
      return cur.openRead || admin || moderator || memberHasCapability(member(actor), 'reader', opts);
    }
    if (capability === 'member') return cur.openWrite || cur.openRead || admin || moderator || memberHasCapability(member(actor), 'member', opts);
    return memberHasCapability(member(actor), capability, opts);
  },
  authorize(cur, tx, ctx, canFn) {
    const antiSpam = cur.antiSpam;
    if (!antiSpam || typeof antiSpam !== 'object') return { ok: true };
    const atMs = Number(tx.authorTimestampMs || 0);
    if (canFn('administrator', tx.author, { atMs })) return { ok: true };
    if (Number.isSafeInteger(antiSpam.maxPayloadBytes) && antiSpam.maxPayloadBytes > 0) {
      if (canonicalText(tx.updates).length > antiSpam.maxPayloadBytes) {
        return { ok: false, code: 'quota:payload_too_large' };
      }
    }
    if (!canFn('scope:moderate', tx.author, { atMs }) && Number.isSafeInteger(antiSpam.minIntervalMs) && antiSpam.minIntervalMs > 0 && ctx && typeof ctx.authorLastOpTime === 'function') {
      const prevMs = ctx.authorLastOpTime(tx.author);
      if (prevMs !== null && atMs - prevMs < antiSpam.minIntervalMs) {
        return { ok: false, code: 'quota:rate_limited' };
      }
    }
    return { ok: true };
  },
  setWrapKeys(cur, author, keys, atMs) {
    const existing = memberIn(cur.members, author);
    const isAdmin = cur.admins.includes(author);
    if ((!existing || isMemberExpired(existing, atMs)) && !isAdmin) return null;
    const base = existing || { publicKey: author, reader: true, writer: true, administrator: isAdmin, publisher: isAdmin };
    return { ...cur, members: putMember(cur.members, normalizeMember({ ...base, ...keys },true)) };
  },
  roster: (cur, _members, computed) => {
    const requireVouch = Boolean(cur.antiSpam && cur.antiSpam.requireVouch === true);
    const openWriters = cur.openWrite && !requireVouch;
    const vouchedWriters = cur.openWrite && requireVouch
      ? sortedKeys(computed.writers.concat(keySetKeys(cur.vouchedAuthors).filter(pk => !keySetHas(cur.blockedAuthors, pk))))
      : undefined;
    return {
      ...(cur.openRead ? { readers: ['*'] } : {}),
      ...(openWriters ? { writers: ['*'] } : vouchedWriters !== undefined ? { writers: vouchedWriters } : {}),
      openReaders: cur.openRead,
      openWriters,
      blockedAuthors: keySetKeys(cur.blockedAuthors),
      admission: cur.admission,
    };
  },
  controls: env => env.can('administrator', env.tx.author),

  reduce(env) {
    const { cur, input, tx } = env;
    if (input.action === 'vouchAuthor') {
      const canVouch = env.can('administrator', tx.author) || env.can('scope:moderate', tx.author) || keySetHas(cur.vouchedAuthors, tx.author);
      if (!canVouch) return { ok: false, code: 'vouch_permission_required' };
      if (!HEX_PUBLIC_KEY.test(input.publicKey || '')) return { ok: false, code: 'invalid_member' };
      if (keySetHas(cur.blockedAuthors, input.publicKey)) return { ok: false, code: 'author_blocked' };
      const vouchedAuthors = keyedMapPut(keySetToMap(cur.vouchedAuthors), input.publicKey, true);
      return { ok: true, state: { ...cur, vouchedAuthors }, events: [{ topic: '$admission.author_vouched', payload: { publicKey: input.publicKey, by: tx.author } }] };
    }
    if (input.action === 'blockAuthor') {
      if (!env.can('administrator', tx.author) && !env.can('scope:moderate', tx.author)) return { ok: false, code: 'moderator_required' };
      if (!HEX_PUBLIC_KEY.test(input.publicKey || '')) return { ok: false, code: 'invalid_member' };
      if (cur.admins.includes(input.publicKey)) return { ok: false, code: 'cannot_block_admin' };
      const blockedAuthors = keyedMapPut(keySetToMap(cur.blockedAuthors), input.publicKey, true);
      return {
        ok: true,
        state: { ...cur, blockedAuthors },
        events: [{ topic: '$admission.author_blocked', payload: { publicKey: input.publicKey, ...(typeof input.reason === 'string' && input.reason ? { reason: input.reason.slice(0, 160) } : {}) } }],
      };
    }
    if (input.action === 'unblockAuthor') {
      if (!env.can('administrator', tx.author) && !env.can('scope:moderate', tx.author)) return { ok: false, code: 'moderator_required' };
      if (!HEX_PUBLIC_KEY.test(input.publicKey || '')) return { ok: false, code: 'invalid_member' };
      const blockedAuthors = keyedMapDelete(keySetToMap(cur.blockedAuthors), input.publicKey);
      return { ok: true, state: { ...cur, blockedAuthors }, events: [{ topic: '$admission.author_unblocked', payload: { publicKey: input.publicKey } }] };
    }
    return null;
  },

  control(env) {
    const { cur, input, tx, ctx } = env;

    if (input.action === 'setAntiSpam') {
      if (input.antiSpam === null) return { ok: true, state: { ...cur, antiSpam: null } };
      const cfg = input.antiSpam;
      if (!cfg || typeof cfg !== 'object') return { ok: false, code: 'invalid_antispam' };
      const next = {
        requireVouch: Boolean(cfg.requireVouch),
        ...(Number.isSafeInteger(cfg.maxOpsPerWindow) && cfg.maxOpsPerWindow > 0 ? { maxOpsPerWindow: cfg.maxOpsPerWindow } : {}),
        ...(Number.isSafeInteger(cfg.windowMs) && cfg.windowMs > 0 ? { windowMs: cfg.windowMs } : {}),
        ...(Number.isSafeInteger(cfg.minIntervalMs) && cfg.minIntervalMs > 0 ? { minIntervalMs: cfg.minIntervalMs } : {}),
        ...(Number.isSafeInteger(cfg.maxPayloadBytes) && cfg.maxPayloadBytes > 0 ? { maxPayloadBytes: cfg.maxPayloadBytes } : {}),
      };
      return { ok: true, state: { ...cur, antiSpam: next }, events: [{ topic: '$admission.antispam_updated', payload: next }] };
    }

    if (input.action === 'setModerator') {
      if (!HEX_PUBLIC_KEY.test(input.publicKey || '')) return { ok: false, code: 'invalid_member' };
      const existing = Array.isArray(cur.moderators) ? cur.moderators : [];
      const moderators = input.enabled === false ? existing.filter(k => k !== input.publicKey) : sortedKeys(existing.concat([input.publicKey]));
      const next = { ...cur };
      if (moderators.length > 0) next.moderators = moderators;
      else delete next.moderators;
      return { ok: true, state: next, events: [{ topic: '$admission.moderator', payload: { publicKey: input.publicKey, enabled: input.enabled !== false } }] };
    }

    if (input.action === 'setAdmin') {
      if (!HEX_PUBLIC_KEY.test(input.publicKey || '')) return { ok: false, code: 'invalid_member' };
      const admins = input.enabled === false ? cur.admins.filter(k => k !== input.publicKey) : sortedKeys(cur.admins.concat([input.publicKey]));
      if (admins.length === 0) return { ok: false, code: 'last_admin_required' };
      const blockedAuthors = input.enabled === false ? cur.blockedAuthors : keyedMapDelete(keySetToMap(cur.blockedAuthors), input.publicKey);
      return { ok: true, state: { ...cur, admins, blockedAuthors,members:putMember(cur.members,{...(memberIn(cur.members,input.publicKey)||{publicKey:input.publicKey,reader:false,writer:false}),membershipId:tx.opId}) }, events: [{ topic: '$admission.admin', payload: { publicKey: input.publicKey, enabled: input.enabled !== false } }] };
    }

    if (input.action === 'setOpen') {
      return {
        ok: true,
        state: {
          ...cur,
          ...(input.openRead === undefined ? {} : { openRead: Boolean(input.openRead) }),
          ...(input.openWrite === undefined ? {} : { openWrite: Boolean(input.openWrite) }),
        },
      };
    }

    if (input.action === 'setMember') {
      if (!input.member || typeof input.member !== 'object') return { ok: false, code: 'invalid_member' };
      const normalized = normalizeMember({ ...input.member, admittedBy: tx.author });
      const previous=memberIn(cur.members,normalized.publicKey);
      const next={...normalized,membershipId:previous ? previous.membershipId || 'genesis' : tx.opId};
      const lost = checkReaderLoss(ctx, memberIn(cur.members, next.publicKey), next, next.publicKey);
      if (lost) return lost;
      const admins = next.administrator ? sortedKeys(cur.admins.concat([next.publicKey])) : cur.admins;
      const blockedAuthors = next.administrator ? keyedMapDelete(keySetToMap(cur.blockedAuthors), next.publicKey) : cur.blockedAuthors;
      return { ok: true, state: { ...cur, admins, members: putMember(cur.members, next), blockedAuthors }, events: [{ topic: '$admission.member', payload: { publicKey: next.publicKey } }] };
    }

    return null;
  },
});

// ---------------------------------------------------------------------------------------------
// multisig: M-of-N signers approve every membership/policy change via proposals.
// ---------------------------------------------------------------------------------------------

function normalizeMultisigState(state) {
  const s = state && typeof state === 'object' ? state : {};
  const signers = sortedKeys(Array.isArray(s.signers) ? s.signers.filter(k => HEX_PUBLIC_KEY.test(k || '')) : []);
  const threshold = Number.isSafeInteger(s.threshold) && s.threshold >= 1 ? Math.min(s.threshold, Math.max(1, signers.length)) : 1;
  const members = membersMap(s.members);
  const proposals = s.proposals && typeof s.proposals === 'object' && !Array.isArray(s.proposals) ? { ...s.proposals } : {};
  return {
    threshold,
    signers,
    members,
    proposals,
    ...(s.admission === undefined ? {} : { admission: s.admission }),
    ...(s.schedule === undefined ? {} : { schedule: s.schedule }),
    ...(s.consensusPartitions === undefined ? {} : { consensusPartitions: s.consensusPartitions }),
    ...(s.signals === undefined ? {} : { signals: s.signals }),
    ...(s.topicAccess === undefined ? {} : { topicAccess: s.topicAccess }),
    ...(s.logTargets === undefined ? {} : { logTargets: s.logTargets }),
  };
}

function multisigMemberRecord(cur, pk) {
  if (typeof pk !== 'string' || !HEX_PUBLIC_KEY.test(pk)) return null;
  const entry = memberIn(cur.members, pk);
  const signer = cur.signers.includes(pk);
  if (!entry || typeof entry !== 'object') {
    return signer ? { publicKey: pk, reader: true, writer: true, administrator: true, publisher: true } : null;
  }
  return {
    publicKey: pk,
    ...(entry.membershipId ? {membershipId:entry.membershipId} : {}),
    ...(entry.observation ? {observation:entry.observation} : {}),
    ...(entry.wrapKey ? { wrapKey: entry.wrapKey } : {}),
    ...(typeof entry.label === 'string' && entry.label.length > 0 ? { label: entry.label } : {}),
    ...(typeof entry.subject === 'string' && entry.subject.length > 0 ? { subject: entry.subject } : {}),
    ...(Array.isArray(entry.scopes) && entry.scopes.length > 0 ? { scopes: entry.scopes } : {}),
    // A member's grants lapse at its expiry; a signer's never do.
    ...(!signer && Number.isSafeInteger(entry.expiresAtMs) ? { expiresAtMs: entry.expiresAtMs } : {}),
    reader: Boolean(entry.reader),
    writer: Boolean(entry.writer),
    administrator: signer,
    publisher: Boolean(entry.publisher) || signer,
  };
}

function multisigMemberRecords(cur) {
  return sortedKeys(keyedMapKeys(cur.members).concat(cur.signers)).map(pk => multisigMemberRecord(cur, pk)).filter(Boolean);
}

function viaCommon(cur, action, tx, fallbackCode, ctx) {
  const res = applyCommonAdminControlActions(cur, action, tx, undefined, ctx);
  if (!res || !res.ok) return res || { ok: false, code: fallbackCode };
  return { ok: true, state: res.state, event: res.events[0] };
}

function applyMultisigProposal(cur, prop, tx, ctx) {
  const records = multisigMemberRecords(cur);
  if (prop.kind === 'setMember') {
    const m = normalizeMember(prop.member);
    const lost = checkReaderLoss(ctx, records.find(r => r.publicKey === m.publicKey), m, m.publicKey);
    if (lost) return lost;
    const previous=records.find(r=>r.publicKey===m.publicKey);
    const nextMembers = keyedMapPut(cur.members, m.publicKey, {
      membershipId:previous ? previous.membershipId || 'genesis' : tx.opId,
      ...(m.observation ? {observation:m.observation} : {}),
      ...(m.wrapKey ? { wrapKey: m.wrapKey } : {}),
      ...(m.label ? { label: m.label } : {}),
      ...(m.subject ? { subject: m.subject } : {}),
      ...(m.scopes ? { scopes: m.scopes } : {}),
      ...(m.expiresAtMs === undefined ? {} : { expiresAtMs: m.expiresAtMs }),
      reader: m.reader,
      writer: m.writer,
      publisher: m.publisher,
    });
    const nextSigners = m.administrator
      ? sortedKeys(cur.signers.concat([m.publicKey]))
      : cur.signers.filter(k => k !== m.publicKey);
    if (nextSigners.length === 0 || nextSigners.length < cur.threshold) return { ok: false, code: 'threshold_unsatisfiable' };
    return { ok: true, state: { ...cur, signers: nextSigners, members: nextMembers }, event: { topic: '$admission.member', payload: { publicKey: m.publicKey } } };
  }
  if (prop.kind === 'removeMember') {
    if (!HEX_PUBLIC_KEY.test(prop.publicKey || '')) return { ok: false, code: 'invalid_member' };
    const lost = checkReaderLoss(ctx, records.find(r => r.publicKey === prop.publicKey), null, prop.publicKey);
    if (lost) return lost;
    const nextMembers = keyedMapDelete(cur.members, prop.publicKey);
    const nextSigners = cur.signers.filter(k => k !== prop.publicKey);
    if (nextSigners.length === 0 || nextSigners.length < cur.threshold) return { ok: false, code: 'threshold_unsatisfiable' };
    return { ok: true, state: { ...cur, signers: nextSigners, members: nextMembers }, event: { topic: '$admission.removed', payload: { publicKey: prop.publicKey } } };
  }
  if (prop.kind === 'setThreshold') {
    const t = prop.threshold;
    if (!Number.isSafeInteger(t) || t < 1 || t > cur.signers.length) return { ok: false, code: 'invalid_threshold' };
    return { ok: true, state: { ...cur, threshold: t }, event: { topic: '$admission.threshold', payload: { threshold: t } } };
  }
  if (prop.kind === 'schedulePolicy') {
    return viaCommon(cur, { action: 'schedulePolicy', effectiveAfterMs: prop.effectiveAfterMs, policy: prop.policy }, tx, 'invalid_admission_policy');
  }
  if (prop.kind === 'activateConsensus') {
    return viaCommon(cur, { action: 'activateConsensus', consensus: prop.consensus }, tx, 'invalid_consensus_contract', ctx);
  }
  if (prop.kind === 'pinCheckpoint') {
    return viaCommon(cur, {
      action: 'pinCheckpoint',
      closedThroughMs: prop.closedThroughMs,
      stateRoot: prop.stateRoot,
      historyDigest: prop.historyDigest,
      includedOpIds: prop.includedOpIds,
    }, tx, 'invalid_checkpoint_pin');
  }
  if (prop.kind === 'setSignalPolicy') {
    return viaCommon(cur, { action: 'setSignalPolicy', rules: prop.rules }, tx, 'invalid_signal_policy');
  }
  if (prop.kind === 'setLogTargets') {
    return viaCommon(cur, { action: 'setLogTargets', policy: prop.policy }, tx, 'invalid_log_targets');
  }
  if (prop.kind === 'setTopicAccess') {
    return viaCommon(cur, { action: 'setTopicAccess', topic: prop.topic, rule: prop.rule }, tx, 'invalid_topic_access');
  }
  if (prop.kind === 'setGroupPolicy') {
    const gp = prop.groupPolicy;
    if (gp !== null && (!gp || typeof gp !== 'object' || !Array.isArray(gp.rules) || gp.rules.length > 32)) {
      return { ok: false, code: 'invalid_group_policy' };
    }
    const admission = cur.admission && typeof cur.admission === 'object' ? cur.admission : { mode: 'multisig' };
    return {
      ok: true,
      state: { ...cur, admission: { ...admission, groupPolicy: gp } },
      event: { topic: '$admission.group_policy_updated', payload: { rules: gp ? gp.rules.length : 0 } },
    };
  }
  return { ok: false, code: 'unknown_proposal_kind' };
}

const PROPOSAL_FIELDS = [
  'member', 'publicKey', 'threshold', 'effectiveAfterMs', 'policy', 'closedThroughMs', 'stateRoot',
  'historyDigest', 'includedOpIds', 'rules', 'topic', 'rule', 'groupPolicy',
];

export const multisigAdmission = defineAdmission({
  mode: 'multisig',
  normalize: normalizeMultisigState,
  member: multisigMemberRecord,
  members: multisigMemberRecords,
  setWrapKeys(cur, author, keys) {
    const existing = memberIn(cur.members, author);
    if (!existing && !cur.signers.includes(author)) return null;
    const prev = existing || { reader: true, writer: true, publisher: true };
    return {
      ...cur,
      members: keyedMapPut(cur.members, author, {
        ...prev,
        ...(keys.wrapKey ? { wrapKey: keys.wrapKey } : {}),
      }),
    };
  },
  roster: cur => ({
    admission: cur.admission ?? null,
    multisig: { threshold: cur.threshold, signers: cur.signers, proposals: cur.proposals },
  }),
  // Single-signer multisig may run common control actions directly; otherwise everything is a proposal.
  controls: env => env.cur.threshold === 1 && env.can('administrator', env.tx.author),
  controlDeniedCode: 'unknown_action',

  reduce(env) {
    const { cur, input, tx, ctx } = env;
    if (!env.can('administrator', tx.author)) return { ok: false, code: 'signer_required' };

    if (input.action === 'propose') {
      const id = typeof input.id === 'string' && input.id.length > 0 ? input.id : tx.opId;
      if (cur.proposals[id]) return { ok: false, code: 'proposal_exists' };
      const prop = { kind: input.kind, approvals: [tx.author] };
      for (const field of PROPOSAL_FIELDS) {
        if (input[field] !== undefined) prop[field] = input[field];
      }
      if (prop.approvals.length >= cur.threshold) {
        const applied = applyMultisigProposal(cur, prop, tx, ctx);
        if (!applied.ok) return applied;
        return { ok: true, state: applied.state, events: [applied.event] };
      }
      return {
        ok: true,
        state: { ...cur, proposals: { ...cur.proposals, [id]: prop } },
        events: [{ topic: '$admission.proposed', payload: { id, approvals: 1, threshold: cur.threshold } }],
      };
    }

    if (input.action === 'approve') {
      const id = input.id;
      const existing = typeof id === 'string' ? cur.proposals[id] : null;
      if (!existing) return { ok: false, code: 'proposal_not_found' };
      const approvals = sortedKeys((existing.approvals || []).concat([tx.author]));
      const updated = { ...existing, approvals };
      if (approvals.length >= cur.threshold) {
        const nextProposals = { ...cur.proposals };
        delete nextProposals[id];
        const applied = applyMultisigProposal({ ...cur, proposals: nextProposals }, updated, tx, ctx);
        if (!applied.ok) return applied;
        return { ok: true, state: applied.state, events: [applied.event] };
      }
      return {
        ok: true,
        state: { ...cur, proposals: { ...cur.proposals, [id]: updated } },
        events: [{ topic: '$admission.approved', payload: { id, approvals: approvals.length, threshold: cur.threshold } }],
      };
    }

    if (input.action === 'cancel') {
      const id = input.id;
      if (typeof id !== 'string' || !cur.proposals[id]) return { ok: false, code: 'proposal_not_found' };
      const nextProposals = { ...cur.proposals };
      delete nextProposals[id];
      return { ok: true, state: { ...cur, proposals: nextProposals }, events: [{ topic: '$admission.cancelled', payload: { id } }] };
    }

    return null;
  },
});

/**
 * Composable admission overlay: build a custom $admission module on top of any preset by
 * overriding any subset of { base, reduce, authorizeLogTarget, authorize, verify, admit, query }.
 * The log-target hook is replaceable; overlay `authorize` can only tighten the base role decision.
 */
export function createAdmission(options = {}) {
  const base = options.base || attestedAdmission;
  const mod = {
    reduce(state, tx, ctx) {
      return typeof options.reduce === 'function' ? options.reduce(state, tx, ctx, base) : base.reduce(state, tx, ctx);
    },
    authorizeLogTarget(state, tx, ctx) {
      if (typeof options.authorizeLogTarget === 'function') return options.authorizeLogTarget(state, tx, ctx, base);
      return typeof base.authorizeLogTarget === 'function' ? base.authorizeLogTarget(state, tx, ctx) : authorizeLogTarget(state, tx, ctx);
    },
    authorize(state, tx, ctx) {
      const baseRes = base.authorize(state, tx, ctx);
      if (!baseRes || baseRes.ok === false) return baseRes;
      if (typeof options.authorize === 'function') {
        const extra = options.authorize(state, tx, ctx);
        if (extra === false) return { ok: false, code: 'admission_denied' };
        if (extra && typeof extra === 'object' && extra.ok === false) return extra;
      }
      return { ok: true };
    },
    admit(state, input, ctx) {
      return typeof options.admit === 'function' ? options.admit(state, input, ctx, base) : base.admit(state, input, ctx);
    },
    query(state, input, ctx) {
      return typeof options.query === 'function' ? options.query(state, input, ctx, base) : base.query(state, input, ctx);
    },
  };
  if (typeof options.verify === 'function') {
    mod.verify = function verify(before, after, tx, ctx) {
      return options.verify(before, after, tx, ctx, base);
    };
  }
  return mod;
}

export const adminOnlyReducers = {
  reduce(state, tx, ctx) {
    if (!ctx.can('administrator')) return { ok: false, code: 'admin_required' };
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const res = reducersUpdate(state, input);
    if (!res.ok) return res;
    const events = [{ topic: '$reducers.updated', payload: { author: tx.author } }];
    if (res.quarantined.length > 0) events.push({ topic: '$reducers.quarantined', payload: { author: tx.author, opIds: res.quarantined } });
    return { ok: true, state: res.state, events };
  },
};

export const privateReducers = {
  reduce(state, tx, ctx) {
    if (!ctx.can('administrator')) return { ok: false, code: 'admin_required' };
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'invalid_input' };
    const base = state && typeof state === 'object' && !Array.isArray(state) ? state : { imports: {}, topics: {} };
    const res = reducersUpdate({ runtime: { js: 'inherit', builtins: {} }, ...base }, input);
    if (!res.ok) return res;
    const next = { imports: res.state.imports, topics: res.state.topics };
    if (res.state.fuelPolicy !== undefined) next.fuelPolicy = res.state.fuelPolicy;
    if (res.state.unmetered !== undefined) next.unmetered = res.state.unmetered;
    if (res.state.quarantined !== undefined) next.quarantined = res.state.quarantined;
    if (res.state.verifierFuel !== undefined) next.verifierFuel = res.state.verifierFuel;
    for (const name of Object.keys(next.topics)) {
      if (name.startsWith('$')) return { ok: false, code: 'private_reducers_control_topic' };
    }
    const events = [{ topic: 'reducers.updated', payload: { author: tx.author } }];
    if (res.quarantined.length > 0) events.push({ topic: 'reducers.quarantined', payload: { author: tx.author, opIds: res.quarantined } });
    return { ok: true, state: next, events };
  },
  query(state) {
    return state && typeof state === 'object' && !Array.isArray(state) ? state : { imports: {}, topics: {} };
  },
};

export default attestedAdmission;
