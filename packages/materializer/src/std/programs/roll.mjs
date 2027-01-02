/**
 * `chronolog/roll`: The Membership Roll as a Chronolog domain program (zero PII, deterministic
 * 64-byte state-tree seat records, aligned scheduled batch rotations & revocations, and a
 * Merkle-committed `revokedCommitments` map).
 *
 * Bind with `config.exports = { seats: { from: 'seatRecords', layout: 'record64' } }` so
 * `DomainTree` commits the 64-byte seat list at `['export', topic, 'seats']` while `head`,
 * `audiences`, and `revokedCommitments` stand directly under `['topic', topic, ...]`.
 *
 * Authority: mutating commands require `bind` (or `config.policy.word`). Optional
 * `config.policy.queueWord` delegates `queue_rotation` (cover rotations use the identical
 * `kind: 'changing'` payload with `removeDeviceKeyIdHex: null` so they are indistinguishable
 * on the log from real secret rotations), and optional `config.policy.commitWord` delegates
 * `commit_batch` so a stalling operator cannot freeze eligible ready batches.
 */
import { getOwn, setOwn } from '../../../../canonical/src/own-key.ts';
import { MAX_EXPORT_ROWS } from '../../../../protocol/src/exports.ts';
import { isWord } from '../../../../protocol/src/standard-constants.ts';
import { adminWord, withAdminWord } from './shared/holds.mjs';
import {
  AUDIENCE_COHORTS,
  AUDIENCE_CURRENT_MEMBER,
  AUDIENCE_STANDING,
  AUDIENCE_VOTING_MEMBER,
  AUDIENCES,
  buildSeatRecord64,
  buildUnnamedSeat,
  bytesToHex,
  DEFAULT_ROLL_BATCH_CADENCE_MS,
  deriveSeatFact,
  endMinute,
  GRACE_WINDOW_MIN,
  hexToBytes,
  MAX_AUDIENCE_LEFT,
  nextAlignedBatchBoundaryMs,
  NO_END,
  rollMemberCommitment,
  rollVacantSeat,
  startMinute,
} from './shared/roll-seat.mjs';

const HEX64_RE = /^[0-9a-f]{64}$/u;
const DEFAULT_ROLL_MIN_BATCH_SIZE = 2;
const MAX_SEASON_WINDOW_MS = 366 * 24 * 60 * 60 * 1000;
const FORBIDDEN_PII_KEYS_NORM = new Set([
  'accountid',
  'handle',
  'homelogid',
  'email',
  'phone',
  'name',
  'fullname',
  'displayname',
  'legalname',
  'realname',
  'userid',
  'paymentid',
  'ssn',
  'address',
  'birthdate',
  'dob',
  'ip',
  'ipaddress',
]);
const MAX_RETIRED_DIGESTS_PER_SEAT = 256;
const MAX_SEASONS = 128;

const KNOWN_ACTIONS = new Set([
  'admit_member',
  'renew',
  'set_standing',
  'add_device',
  'reinstate',
  'queue_rotation',
  'queue_revoke',
  'commit_batch',
  'publish_season',
]);

const ALLOWED_KEYS_BY_ACTION = {
  admit_member: new Set([
    'subjectCommitmentHex',
    'handleCommitmentHex',
    'admissionNullifierHex',
    'deviceKeyIdHex',
    'changingDigestHex',
    'lastingDigestHex',
    'paidUntilMs',
    'standing',
    'isAgent',
  ]),
  renew: new Set(['seat', 'paidUntilMs', 'paymentCommitmentHex']),
  set_standing: new Set(['seat', 'standing']),
  add_device: new Set(['seat', 'deviceKeyIdHex']),
  reinstate: new Set([
    'seat',
    'newChangingDigestHex',
    'newLastingDigestHex',
    'deviceKeyIdHex',
    'handleCommitmentHex',
    'paidUntilMs',
    'standing',
    'preserveContinuousTenure',
  ]),
  queue_rotation: new Set([
    'seat',
    'kind',
    'rotationNonce',
    'newChangingDigestHex',
    'newLastingDigestHex',
    'removeDeviceKeyIdHex',
  ]),
  queue_revoke: new Set(['seat']),
  commit_batch: new Set([]),
  publish_season: new Set(['seasonId', 'validUntilMs']),
};

function emptyAudiences() {
  const out = {};
  for (const name of AUDIENCES) {
    const cohort = AUDIENCE_COHORTS[name];
    out[name] = {
      cohorts: { [String(cohort)]: NO_END },
      lost: 0,
      left: [],
    };
  }
  return out;
}

export function emptyRollState() {
  /** @type {Record<string, number>} */
  const subjectIndex = {};
  /** @type {Record<string, number>} */
  const admissionNullifiers = {};
  /** @type {Record<string, number>} */
  const deviceIndex = {};
  /** @type {Record<string, number>} */
  const handleIndex = {};
  /** @type {Record<string, number>} */
  const usedChangingDigests = {};
  /** @type {Record<string, number>} */
  const usedLastingDigests = {};
  /** @type {Record<string, number>} */
  const revokedCommitments = {};
  /** @type {Record<string, { seat: number; kind: 'changing' | 'lasting'; rotationNonce: number; newChangingDigestHex: string; newLastingDigestHex: string | null; removeDeviceKeyIdHex: string | null; eligibleAtMs: number }>} */
  const pendingRotations = {};
  /** @type {Record<string, { seat: number; eligibleAtMs: number }>} */
  const pendingRevocations = {};
  /** @type {Record<string, boolean>} */
  const appliedPayments = {};
  return {
    head: {
      epoch: 0,
      batchEpoch: 0,
      minRotationBatchEpoch: 0,
      placeMs: 0,
      nextBatchAtMs: 0,
      seatsCount: 0,
    },
    audiences: emptyAudiences(),
    seatRecords: [],
    members: [],
    subjectIndex,
    admissionNullifiers,
    deviceIndex,
    handleIndex,
    usedChangingDigests,
    usedLastingDigests,
    revokedCommitments,
    pendingRotations,
    pendingRevocations,
    appliedPayments,
    seasons: [],
    lastBatch: null,
  };
}

function normalizeState(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return emptyRollState();
  const base = emptyRollState();
  const head = raw.head && typeof raw.head === 'object' ? { ...base.head, ...raw.head } : base.head;
  const audiences = {};
  for (const name of AUDIENCES) {
    const prev = getOwn(raw.audiences, name);
    const cohort = AUDIENCE_COHORTS[name];
    audiences[name] = prev && typeof prev === 'object'
      ? {
          cohorts: prev.cohorts && typeof prev.cohorts === 'object' ? { ...prev.cohorts } : { [String(cohort)]: NO_END },
          lost: typeof prev.lost === 'number' && Number.isSafeInteger(prev.lost) && prev.lost >= 0 ? prev.lost : 0,
          left: Array.isArray(prev.left) ? prev.left.map(pair => [pair[0], pair[1]]) : [],
        }
      : { cohorts: { [String(cohort)]: NO_END }, lost: 0, left: [] };
  }
  const cloneNumberMap = obj => {
    /** @type {Record<string, number>} */
    const out = {};
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      for (const k of Object.keys(obj)) setOwn(out, k, obj[k]);
    }
    return out;
  };
  const cloneBooleanMap = obj => {
    /** @type {Record<string, boolean>} */
    const out = {};
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      for (const k of Object.keys(obj)) setOwn(out, k, obj[k]);
    }
    return out;
  };
  const clonePendingRotations = obj => {
    /** @type {Record<string, { seat: number; kind: 'changing' | 'lasting'; rotationNonce: number; newChangingDigestHex: string; newLastingDigestHex: string | null; removeDeviceKeyIdHex: string | null; eligibleAtMs: number }>} */
    const out = {};
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      for (const k of Object.keys(obj)) {
        const v = obj[k];
        setOwn(out, k, v && typeof v === 'object' && !Array.isArray(v) ? { ...v } : v);
      }
    }
    return out;
  };
  const clonePendingRevocations = obj => {
    /** @type {Record<string, { seat: number; eligibleAtMs: number }>} */
    const out = {};
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      for (const k of Object.keys(obj)) {
        const v = obj[k];
        setOwn(out, k, v && typeof v === 'object' && !Array.isArray(v) ? { ...v } : v);
      }
    }
    return out;
  };
  return {
    head,
    audiences,
    seatRecords: Array.isArray(raw.seatRecords) ? raw.seatRecords.slice() : [],
    members: Array.isArray(raw.members)
      ? raw.members.map(m => ({
          ...m,
          devices: Array.isArray(m.devices) ? m.devices.slice() : [],
          retiredChangingDigests: Array.isArray(m.retiredChangingDigests) ? m.retiredChangingDigests.slice() : [],
          retiredLastingDigests: Array.isArray(m.retiredLastingDigests) ? m.retiredLastingDigests.slice() : [],
        }))
      : [],
    subjectIndex: cloneNumberMap(raw.subjectIndex),
    admissionNullifiers: cloneNumberMap(raw.admissionNullifiers),
    deviceIndex: cloneNumberMap(raw.deviceIndex),
    handleIndex: cloneNumberMap(raw.handleIndex),
    usedChangingDigests: cloneNumberMap(raw.usedChangingDigests),
    usedLastingDigests: cloneNumberMap(raw.usedLastingDigests),
    revokedCommitments: cloneNumberMap(raw.revokedCommitments),
    pendingRotations: clonePendingRotations(raw.pendingRotations),
    pendingRevocations: clonePendingRevocations(raw.pendingRevocations),
    appliedPayments: cloneBooleanMap(raw.appliedPayments),
    seasons: Array.isArray(raw.seasons) ? raw.seasons.slice() : [],
    lastBatch: raw.lastBatch && typeof raw.lastBatch === 'object' ? { ...raw.lastBatch } : null,
  };
}

function isHex64(value) {
  return typeof value === 'string' && HEX64_RE.test(value);
}

function isValidPaidUntilMs(value) {
  if (value === null) return true;
  return typeof value === 'number' && Number.isSafeInteger(value) && endMinute(value) > 0;
}

function isValidSeat(state, seat) {
  return typeof seat === 'number' && Number.isInteger(seat) && seat >= 0 && seat < state.members.length;
}

function readBatchConfig(config) {
  if (config !== undefined && config !== null && (typeof config !== 'object' || Array.isArray(config))) return null;
  const rawCadence = config?.cadenceMs;
  const cadenceMs = rawCadence === undefined ? DEFAULT_ROLL_BATCH_CADENCE_MS : rawCadence;
  if (typeof cadenceMs !== 'number' || !Number.isSafeInteger(cadenceMs) || cadenceMs < 1_000) return null;
  const rawMin = config?.minBatchSize;
  const minBatchSize = rawMin === undefined ? DEFAULT_ROLL_MIN_BATCH_SIZE : rawMin;
  if (typeof minBatchSize !== 'number' || !Number.isSafeInteger(minBatchSize) || minBatchSize < 1) return null;
  return { cadenceMs, minBatchSize };
}

function policyWordOf(config, field) {
  const policy = config?.policy;
  if (policy === undefined) return undefined;
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) return null;
  const raw = policy[field];
  if (raw === undefined) return undefined;
  return typeof raw === 'string' && isWord(raw) && !raw.startsWith('do:') ? raw : null;
}

function normalizeFieldName(key) {
  return key.toLowerCase().replace(/[_-]/gu, '');
}

function findForbiddenPiiKey(value, depth = 0) {
  if (depth > 8 || value === null || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = findForbiddenPiiKey(value[i], depth + 1);
      if (hit !== null) return hit;
    }
    return null;
  }
  for (const key of Object.keys(value)) {
    if (value[key] === undefined) continue;
    if (FORBIDDEN_PII_KEYS_NORM.has(normalizeFieldName(key))) return key;
    const nested = findForbiddenPiiKey(value[key], depth + 1);
    if (nested !== null) return nested;
  }
  return null;
}

function findUnexpectedKey(payload, action) {
  const allowed = ALLOWED_KEYS_BY_ACTION[action];
  if (!allowed) return null;
  for (const key of Object.keys(payload)) {
    if (payload[key] === undefined) continue;
    if (key === 'action' && payload.action === action) continue;
    if (!allowed.has(key)) return key;
  }
  return null;
}

function pendingUsesChangingDigest(state, digestHex) {
  for (const k of Object.keys(state.pendingRotations)) {
    const item = state.pendingRotations[k];
    if (item && item.newChangingDigestHex === digestHex) return true;
  }
  return false;
}

function pendingUsesLastingDigest(state, digestHex) {
  for (const k of Object.keys(state.pendingRotations)) {
    const item = state.pendingRotations[k];
    if (item && item.newLastingDigestHex === digestHex) return true;
  }
  return false;
}

function bumpAudiencesLost(audiences, lostNames, seats, placeMs) {
  for (const name of lostNames) {
    const row = getOwn(audiences, name);
    if (!row) continue;
    row.lost = placeMs;
    const nextLeft = row.left.slice();
    for (const seat of seats) nextLeft.push([seat, placeMs]);
    row.left = nextLeft.length > MAX_AUDIENCE_LEFT ? nextLeft.slice(nextLeft.length - MAX_AUDIENCE_LEFT) : nextLeft;
  }
}

function pushUniqueBounded(list, value) {
  if (!value) return list;
  if (list.includes(value)) return list;
  const next = list.concat([value]);
  return next.length > MAX_RETIRED_DIGESTS_PER_SEAT ? next.slice(next.length - MAX_RETIRED_DIGESTS_PER_SEAT) : next;
}

function pendingTotal(state) {
  return Object.keys(state.pendingRotations).length + Object.keys(state.pendingRevocations).length;
}

function eligibleAtOf(item, fallbackMs) {
  return typeof item?.eligibleAtMs === 'number' && Number.isSafeInteger(item.eligibleAtMs) && item.eligibleAtMs > 0
    ? item.eligibleAtMs
    : fallbackMs;
}

function scheduleNextBatchDeadline(state, nowMs, cfg, ctx) {
  const fallbackMs = state.head.nextBatchAtMs > 0
    ? state.head.nextBatchAtMs
    : nextAlignedBatchBoundaryMs(nowMs, cfg.cadenceMs);
  const times = [];
  for (const k of Object.keys(state.pendingRotations)) {
    times.push(eligibleAtOf(state.pendingRotations[k], fallbackMs));
  }
  for (const k of Object.keys(state.pendingRevocations)) {
    times.push(eligibleAtOf(state.pendingRevocations[k], fallbackMs));
  }
  if (times.length === 0) {
    state.head.nextBatchAtMs = ctx.deadline(nextAlignedBatchBoundaryMs(nowMs, cfg.cadenceMs));
    return;
  }
  times.sort((a, b) => a - b);
  const target = times.length >= cfg.minBatchSize
    ? times[cfg.minBatchSize - 1]
    : Math.max(times[times.length - 1], nextAlignedBatchBoundaryMs(nowMs, cfg.cadenceMs));
  state.head.nextBatchAtMs = target > nowMs ? ctx.deadline(target) : target;
}

function fail(code, detail) {
  return detail === undefined ? { ok: false, code: 'roll:' + code } : { ok: false, code: 'roll:' + code, detail };
}

export const rollProgram = {
  reduce(prevState, tx, ctx) {
    const word = adminWord(ctx.config);
    const queueWord = policyWordOf(ctx.config, 'queueWord');
    const commitWord = policyWordOf(ctx.config, 'commitWord');
    if (word === null || queueWord === null || commitWord === null) return fail('invalid_policy');
    const cfg = readBatchConfig(ctx.config);
    if (cfg === null) return fail('invalid_config');

    const p = tx.payload && typeof tx.payload === 'object' && !Array.isArray(tx.payload) ? tx.payload : null;
    if (p === null) return fail('invalid_payload');

    const pii = findForbiddenPiiKey(p);
    if (pii !== null) return fail('pii_forbidden', pii);

    const action = KNOWN_ACTIONS.has(tx.intent)
      ? tx.intent
      : (typeof p.action === 'string' && KNOWN_ACTIONS.has(p.action) ? p.action : tx.intent);

    if (action === 'queue_rotation') {
      const qWord = queueWord ?? word;
      if (!ctx.can(word)) ctx.need(qWord);
    } else if (action === 'commit_batch') {
      const cWord = commitWord ?? word;
      if (!ctx.can(word)) ctx.need(cWord);
    } else {
      ctx.need(word);
    }

    if (!KNOWN_ACTIONS.has(action)) return fail('unknown_command');

    const unexpected = findUnexpectedKey(p, action);
    if (unexpected !== null) return fail('unexpected_field', unexpected);

    const cur = normalizeState(prevState);
    const nowMs = typeof tx.authorTimestampMs === 'number' && Number.isSafeInteger(tx.authorTimestampMs) && tx.authorTimestampMs >= 0
      ? tx.authorTimestampMs
      : 0;
    const txId = typeof tx.factId === 'string' && tx.factId.length > 0 ? tx.factId : String(tx.opId || '0');

    if (action === 'admit_member') {
      if (cur.seatRecords.length >= MAX_EXPORT_ROWS) return fail('capacity_reached', String(MAX_EXPORT_ROWS));
      const { subjectCommitmentHex, deviceKeyIdHex, changingDigestHex, lastingDigestHex } = p;
      const handleCommitmentHex = p.handleCommitmentHex === undefined ? null : p.handleCommitmentHex;
      const admissionNullifierHex = p.admissionNullifierHex === undefined ? null : p.admissionNullifierHex;
      const paidUntilMs = p.paidUntilMs === undefined ? null : p.paidUntilMs;
      const standing = p.standing === true;
      const isAgent = p.isAgent === true;

      if (!isHex64(subjectCommitmentHex)) return fail('invalid_input', 'subjectCommitmentHex');
      if (handleCommitmentHex !== null && !isHex64(handleCommitmentHex)) return fail('invalid_input', 'handleCommitmentHex');
      if (admissionNullifierHex !== null && !isHex64(admissionNullifierHex)) return fail('invalid_input', 'admissionNullifierHex');
      if (!isHex64(deviceKeyIdHex)) return fail('invalid_input', 'deviceKeyIdHex');
      if (!isHex64(changingDigestHex)) return fail('invalid_input', 'changingDigestHex');
      if (!isHex64(lastingDigestHex)) return fail('invalid_input', 'lastingDigestHex');
      if (changingDigestHex === lastingDigestHex) return fail('invalid_input', 'changingDigestHex');
      if (!isValidPaidUntilMs(paidUntilMs)) return fail('invalid_input', 'paidUntilMs');
      if (getOwn(cur.subjectIndex, subjectCommitmentHex) !== undefined) return fail('member_exists');
      if (admissionNullifierHex !== null && getOwn(cur.admissionNullifiers, admissionNullifierHex) !== undefined) {
        return fail('nullifier_used');
      }
      if (getOwn(cur.deviceIndex, deviceKeyIdHex) !== undefined) return fail('device_in_use');
      if (handleCommitmentHex !== null && getOwn(cur.handleIndex, handleCommitmentHex) !== undefined) {
        return fail('handle_in_use');
      }
      if (
        getOwn(cur.usedChangingDigests, changingDigestHex) !== undefined
        || getOwn(cur.usedLastingDigests, lastingDigestHex) !== undefined
        || pendingUsesChangingDigest(cur, changingDigestHex)
        || pendingUsesLastingDigest(cur, lastingDigestHex)
      ) {
        return fail('replayed_secret_digest');
      }

      const seat = cur.members.length;
      const commitmentHex = bytesToHex(rollMemberCommitment(hexToBytes(changingDigestHex), hexToBytes(lastingDigestHex)));
      if (getOwn(cur.revokedCommitments, commitmentHex) !== undefined) return fail('replayed_secret_digest');

      const factHex = bytesToHex(deriveSeatFact(txId, seat));
      const atMin = Math.max(1, startMinute(nowMs));
      const activePaid = paidUntilMs !== null && paidUntilMs > nowMs;
      const member = {
        seat,
        subjectCommitmentHex,
        handleCommitmentHex,
        devices: [deviceKeyIdHex],
        changingDigestHex,
        lastingDigestHex,
        seatCommitmentHex: commitmentHex,
        verifiedHuman: !isAgent,
        paidUntilMs,
        standing,
        isAgent,
        secretSinceMin: Math.max(1, atMin - 1),
        continuousSinceMin: activePaid ? atMin : 0,
        lastPaidEndMin: paidUntilMs !== null ? endMinute(paidUntilMs) : 0,
        lastFactHex: factHex,
        revoked: false,
        rotationNonce: 0,
        retiredChangingDigests: [],
        retiredLastingDigests: [],
      };
      const record = buildSeatRecord64(member);
      if (record === null) return fail('too_many_slots');

      cur.members.push(member);
      cur.seatRecords.push(bytesToHex(record));
      setOwn(cur.subjectIndex, subjectCommitmentHex, seat);
      if (admissionNullifierHex !== null) setOwn(cur.admissionNullifiers, admissionNullifierHex, seat);
      setOwn(cur.deviceIndex, deviceKeyIdHex, seat);
      if (handleCommitmentHex !== null) setOwn(cur.handleIndex, handleCommitmentHex, seat);
      setOwn(cur.usedChangingDigests, changingDigestHex, seat);
      setOwn(cur.usedLastingDigests, lastingDigestHex, seat);
      cur.head.epoch += 1;
      cur.head.placeMs = Math.max(nowMs, cur.head.placeMs + 1);
      cur.head.seatsCount = cur.seatRecords.length;
      return {
        ok: true,
        state: cur,
        result: { seat, epoch: cur.head.epoch },
        events: [{ type: 'roll.admitted', payload: { seat, epoch: cur.head.epoch } }],
      };
    }

    if (action === 'renew') {
      const { seat } = p;
      const paidUntilMs = p.paidUntilMs === undefined ? null : p.paidUntilMs;
      const paymentCommitmentHex = p.paymentCommitmentHex === undefined ? null : p.paymentCommitmentHex;
      if (!isValidSeat(cur, seat)) return fail('seat_unknown');
      const m = cur.members[seat];
      if (m.revoked) return fail('seat_revoked');
      if (!isValidPaidUntilMs(paidUntilMs)) return fail('invalid_input', 'paidUntilMs');
      if (paymentCommitmentHex !== null) {
        if (!isHex64(paymentCommitmentHex)) return fail('invalid_input', 'paymentCommitmentHex');
        if (getOwn(cur.appliedPayments, paymentCommitmentHex) !== undefined) {
          return fail('payment_already_applied');
        }
      }

      const prev = m.paidUntilMs ?? 0;
      const next = paidUntilMs ?? 0;
      const atMin = Math.max(1, startMinute(nowMs));
      const nowFloorMin = endMinute(nowMs);
      let continuousSinceMin = m.continuousSinceMin;
      let lastPaidEndMin = m.lastPaidEndMin;
      if (paidUntilMs === null) {
        if (m.paidUntilMs !== null) {
          lastPaidEndMin = Math.min(endMinute(m.paidUntilMs), nowFloorMin);
        }
        if (continuousSinceMin > 0 && lastPaidEndMin > 0 && (nowFloorMin - lastPaidEndMin) > GRACE_WINDOW_MIN) {
          continuousSinceMin = 0;
        }
      } else {
        const nextEndMin = endMinute(paidUntilMs);
        if (paidUntilMs <= nowMs) {
          lastPaidEndMin = nextEndMin;
          if (continuousSinceMin > 0 && (nowFloorMin - nextEndMin) > GRACE_WINDOW_MIN) {
            continuousSinceMin = 0;
          }
        } else {
          const prevEndMin = m.paidUntilMs !== null ? endMinute(m.paidUntilMs) : m.lastPaidEndMin;
          if (continuousSinceMin > 0 && prevEndMin > 0) {
            const gapMin = Math.max(0, nowFloorMin - prevEndMin);
            if (gapMin > GRACE_WINDOW_MIN) continuousSinceMin = atMin;
          } else {
            continuousSinceMin = atMin;
          }
          lastPaidEndMin = nextEndMin;
        }
      }

      const updated = {
        ...m,
        paidUntilMs,
        continuousSinceMin,
        lastPaidEndMin,
        lastFactHex: bytesToHex(deriveSeatFact(txId, seat)),
      };
      const record = buildSeatRecord64(updated);
      if (record === null) return fail('too_many_slots');

      cur.members[seat] = updated;
      cur.seatRecords[seat] = bytesToHex(record);
      if (paymentCommitmentHex !== null) setOwn(cur.appliedPayments, paymentCommitmentHex, true);
      cur.head.epoch += 1;
      cur.head.placeMs = Math.max(nowMs, cur.head.placeMs + 1);
      if (next < prev) {
        const lost = m.verifiedHuman && !m.isAgent
          ? [AUDIENCE_CURRENT_MEMBER, AUDIENCE_VOTING_MEMBER]
          : [AUDIENCE_CURRENT_MEMBER];
        bumpAudiencesLost(cur.audiences, lost, [seat], cur.head.placeMs);
      }
      return {
        ok: true,
        state: cur,
        result: { seat, epoch: cur.head.epoch, paidUntilMs },
      };
    }

    if (action === 'set_standing') {
      const { seat, standing } = p;
      if (!isValidSeat(cur, seat)) return fail('seat_unknown');
      if (typeof standing !== 'boolean') return fail('invalid_input', 'standing');
      const m = cur.members[seat];
      if (m.revoked) return fail('seat_revoked');

      const updated = {
        ...m,
        standing,
        lastFactHex: bytesToHex(deriveSeatFact(txId, seat)),
      };
      const record = buildSeatRecord64(updated);
      if (record === null) return fail('too_many_slots');

      cur.members[seat] = updated;
      cur.seatRecords[seat] = bytesToHex(record);
      cur.head.epoch += 1;
      cur.head.placeMs = Math.max(nowMs, cur.head.placeMs + 1);
      if (m.standing && !standing) {
        bumpAudiencesLost(cur.audiences, [AUDIENCE_STANDING], [seat], cur.head.placeMs);
      }
      return { ok: true, state: cur, result: { seat, epoch: cur.head.epoch, standing } };
    }

    if (action === 'add_device') {
      const { seat, deviceKeyIdHex } = p;
      if (!isValidSeat(cur, seat)) return fail('seat_unknown');
      if (!isHex64(deviceKeyIdHex)) return fail('invalid_input', 'deviceKeyIdHex');
      const m = cur.members[seat];
      if (m.revoked) return fail('seat_revoked');
      if (m.devices.includes(deviceKeyIdHex)) {
        return { ok: true, state: cur, result: { seat, epoch: cur.head.epoch, added: false } };
      }
      const existingHolder = getOwn(cur.deviceIndex, deviceKeyIdHex);
      if (existingHolder !== undefined && existingHolder !== seat) return fail('device_in_use');

      const updated = {
        ...m,
        devices: m.devices.concat([deviceKeyIdHex]).sort(),
        lastFactHex: bytesToHex(deriveSeatFact(txId, seat)),
      };
      const record = buildSeatRecord64(updated);
      if (record === null) return fail('too_many_slots');

      cur.members[seat] = updated;
      cur.seatRecords[seat] = bytesToHex(record);
      setOwn(cur.deviceIndex, deviceKeyIdHex, seat);
      cur.head.epoch += 1;
      cur.head.placeMs = Math.max(nowMs, cur.head.placeMs + 1);
      return { ok: true, state: cur, result: { seat, epoch: cur.head.epoch, added: true } };
    }

    if (action === 'reinstate') {
      const { seat, newChangingDigestHex } = p;
      if (!isValidSeat(cur, seat)) return fail('seat_unknown');
      const m = cur.members[seat];
      if (!m.revoked) return fail('seat_not_revoked');

      const newLastingDigestHex = p.newLastingDigestHex === undefined ? null : p.newLastingDigestHex;
      const deviceKeyIdHex = p.deviceKeyIdHex === undefined ? null : p.deviceKeyIdHex;
      const handleCommitmentHex = p.handleCommitmentHex === undefined ? m.handleCommitmentHex : p.handleCommitmentHex;
      const paidUntilMs = p.paidUntilMs === undefined ? null : p.paidUntilMs;
      const standing = p.standing === true;
      const preserveContinuousTenure = p.preserveContinuousTenure === true;

      if (!isHex64(newChangingDigestHex)) return fail('invalid_input', 'newChangingDigestHex');
      if (newLastingDigestHex !== null && !isHex64(newLastingDigestHex)) return fail('invalid_input', 'newLastingDigestHex');
      if (deviceKeyIdHex !== null && !isHex64(deviceKeyIdHex)) return fail('invalid_input', 'deviceKeyIdHex');
      if (handleCommitmentHex !== null && !isHex64(handleCommitmentHex)) return fail('invalid_input', 'handleCommitmentHex');
      if (!isValidPaidUntilMs(paidUntilMs)) return fail('invalid_input', 'paidUntilMs');

      if (
        m.retiredChangingDigests.includes(newChangingDigestHex)
        || getOwn(cur.usedChangingDigests, newChangingDigestHex) !== undefined
        || pendingUsesChangingDigest(cur, newChangingDigestHex)
      ) {
        return fail('replayed_secret_digest');
      }
      const effectiveLastingHex = newLastingDigestHex ?? m.lastingDigestHex;
      if (!effectiveLastingHex) return fail('invalid_input', 'newLastingDigestHex');
      const replacingLasting = newLastingDigestHex !== null && newLastingDigestHex !== m.lastingDigestHex;
      if (replacingLasting) {
        if (
          m.retiredLastingDigests.includes(newLastingDigestHex)
          || getOwn(cur.usedLastingDigests, newLastingDigestHex) !== undefined
          || pendingUsesLastingDigest(cur, newLastingDigestHex)
        ) {
          return fail('replayed_secret_digest');
        }
      } else if (m.retiredLastingDigests.includes(effectiveLastingHex)) {
        return fail('replayed_secret_digest');
      }
      if (newChangingDigestHex === effectiveLastingHex) return fail('invalid_input', 'newChangingDigestHex');

      if (deviceKeyIdHex !== null) {
        const devHolder = getOwn(cur.deviceIndex, deviceKeyIdHex);
        if (devHolder !== undefined && devHolder !== seat) return fail('device_in_use');
      }
      if (handleCommitmentHex !== null) {
        const handleHolder = getOwn(cur.handleIndex, handleCommitmentHex);
        if (handleHolder !== undefined && handleHolder !== seat) return fail('handle_in_use');
      }

      const commitmentHex = bytesToHex(rollMemberCommitment(hexToBytes(newChangingDigestHex), hexToBytes(effectiveLastingHex)));
      if (getOwn(cur.revokedCommitments, commitmentHex) !== undefined) return fail('replayed_secret_digest');

      const atMin = Math.max(1, startMinute(nowMs));
      const nowFloorMin = endMinute(nowMs);
      const withinGrace = preserveContinuousTenure
        && m.continuousSinceMin > 0
        && m.lastPaidEndMin > 0
        && Math.max(0, nowFloorMin - m.lastPaidEndMin) <= GRACE_WINDOW_MIN;
      let continuousSinceMin;
      let lastPaidEndMin;
      if (paidUntilMs !== null && paidUntilMs > nowMs) {
        continuousSinceMin = withinGrace ? m.continuousSinceMin : atMin;
        lastPaidEndMin = endMinute(paidUntilMs);
      } else {
        continuousSinceMin = withinGrace ? m.continuousSinceMin : 0;
        lastPaidEndMin = paidUntilMs !== null ? endMinute(paidUntilMs) : (withinGrace ? m.lastPaidEndMin : 0);
      }

      const nextRetiredLasting = replacingLasting && m.lastingDigestHex
        ? pushUniqueBounded(m.retiredLastingDigests, m.lastingDigestHex)
        : m.retiredLastingDigests;
      const updated = {
        ...m,
        handleCommitmentHex,
        devices: deviceKeyIdHex !== null ? [deviceKeyIdHex] : [],
        changingDigestHex: newChangingDigestHex,
        lastingDigestHex: effectiveLastingHex,
        seatCommitmentHex: commitmentHex,
        verifiedHuman: !m.isAgent,
        paidUntilMs,
        standing,
        secretSinceMin: Math.max(1, endMinute(nowMs)),
        continuousSinceMin,
        lastPaidEndMin,
        lastFactHex: bytesToHex(deriveSeatFact(txId, seat)),
        revoked: false,
        retiredLastingDigests: nextRetiredLasting,
      };
      const record = buildSeatRecord64(updated);
      if (record === null) return fail('too_many_slots');

      if (m.handleCommitmentHex !== null && m.handleCommitmentHex !== handleCommitmentHex && getOwn(cur.handleIndex, m.handleCommitmentHex) === seat) {
        delete cur.handleIndex[m.handleCommitmentHex];
      }
      if (handleCommitmentHex !== null) setOwn(cur.handleIndex, handleCommitmentHex, seat);
      if (deviceKeyIdHex !== null) setOwn(cur.deviceIndex, deviceKeyIdHex, seat);
      setOwn(cur.usedChangingDigests, newChangingDigestHex, seat);
      if (replacingLasting) setOwn(cur.usedLastingDigests, effectiveLastingHex, seat);

      cur.members[seat] = updated;
      cur.seatRecords[seat] = bytesToHex(record);
      cur.head.epoch += 1;
      cur.head.placeMs = Math.max(nowMs, cur.head.placeMs + 1);
      return { ok: true, state: cur, result: { seat, epoch: cur.head.epoch } };
    }

    if (action === 'queue_rotation') {
      const { seat, kind, rotationNonce, newChangingDigestHex } = p;
      const newLastingDigestHex = p.newLastingDigestHex === undefined ? null : p.newLastingDigestHex;
      const removeDeviceKeyIdHex = p.removeDeviceKeyIdHex === undefined ? null : p.removeDeviceKeyIdHex;

      if (!isValidSeat(cur, seat)) return fail('seat_unknown');
      const m = cur.members[seat];
      if (m.revoked) return fail('seat_revoked');
      const key = String(seat);
      if (getOwn(cur.pendingRevocations, key) !== undefined) return fail('seat_pending_revoke');
      if (getOwn(cur.pendingRotations, key) !== undefined) return fail('rotation_already_queued');

      // Cover rotations MUST use `kind: 'changing'` with `removeDeviceKeyIdHex: null` so they are
      // indistinguishable on the log from real secret rotations (no public `'cover'` label!).
      if (kind !== 'changing' && kind !== 'lasting') return fail('invalid_input', 'kind');
      if (typeof rotationNonce !== 'number' || !Number.isSafeInteger(rotationNonce) || rotationNonce !== m.rotationNonce + 1) {
        return fail('stale_rotation_nonce', 'expected ' + String(m.rotationNonce + 1));
      }
      if (!isHex64(newChangingDigestHex)) return fail('invalid_input', 'newChangingDigestHex');
      if (
        newChangingDigestHex === m.changingDigestHex
        || m.retiredChangingDigests.includes(newChangingDigestHex)
        || getOwn(cur.usedChangingDigests, newChangingDigestHex) !== undefined
        || pendingUsesChangingDigest(cur, newChangingDigestHex)
      ) {
        return fail('replayed_secret_digest');
      }

      if (kind === 'changing') {
        if (newLastingDigestHex !== null) return fail('invalid_input', 'newLastingDigestHex');
        if (removeDeviceKeyIdHex !== null && !isHex64(removeDeviceKeyIdHex)) {
          return fail('invalid_input', 'removeDeviceKeyIdHex');
        }
      } else {
        if (!isHex64(newLastingDigestHex)) return fail('invalid_input', 'newLastingDigestHex');
        if (
          newLastingDigestHex === m.lastingDigestHex
          || m.retiredLastingDigests.includes(newLastingDigestHex)
          || getOwn(cur.usedLastingDigests, newLastingDigestHex) !== undefined
          || pendingUsesLastingDigest(cur, newLastingDigestHex)
        ) {
          return fail('replayed_secret_digest');
        }
        if (removeDeviceKeyIdHex !== null && !isHex64(removeDeviceKeyIdHex)) {
          return fail('invalid_input', 'removeDeviceKeyIdHex');
        }
      }

      const effectiveLastingHex = kind === 'lasting' ? newLastingDigestHex : m.lastingDigestHex;
      if (!effectiveLastingHex) return fail('invalid_input', 'missing_lasting_digest');
      if (newChangingDigestHex === effectiveLastingHex) return fail('invalid_input', 'newChangingDigestHex');
      const candidateCommitmentHex = bytesToHex(
        rollMemberCommitment(hexToBytes(newChangingDigestHex), hexToBytes(effectiveLastingHex)),
      );
      if (getOwn(cur.revokedCommitments, candidateCommitmentHex) !== undefined) {
        return fail('replayed_secret_digest');
      }

      const eligibleAtMs = ctx.deadline(nextAlignedBatchBoundaryMs(nowMs, cfg.cadenceMs));
      setOwn(cur.pendingRotations, key, {
        seat,
        kind,
        rotationNonce,
        newChangingDigestHex,
        newLastingDigestHex: kind === 'lasting' ? newLastingDigestHex : null,
        removeDeviceKeyIdHex,
        eligibleAtMs,
      });
      scheduleNextBatchDeadline(cur, nowMs, cfg, ctx);
      cur.head.epoch += 1;
      cur.head.placeMs = Math.max(nowMs, cur.head.placeMs + 1);
      return {
        ok: true,
        state: cur,
        result: {
          seat,
          queued: true,
          nextBatchAtMs: cur.head.nextBatchAtMs,
          pendingCount: pendingTotal(cur),
        },
      };
    }

    if (action === 'queue_revoke') {
      const { seat } = p;
      if (!isValidSeat(cur, seat)) return fail('seat_unknown');
      const m = cur.members[seat];
      if (m.revoked) return fail('seat_revoked');
      const key = String(seat);
      if (getOwn(cur.pendingRevocations, key) !== undefined) return fail('revoke_already_queued');

      const cancelled = getOwn(cur.pendingRotations, key);
      if (cancelled !== undefined) {
        // Permanently retire any digests from the cancelled pending rotation so they can never replay after reinstate.
        if (isHex64(cancelled.newChangingDigestHex)) setOwn(cur.usedChangingDigests, cancelled.newChangingDigestHex, seat);
        if (cancelled.newLastingDigestHex !== null && isHex64(cancelled.newLastingDigestHex)) {
          setOwn(cur.usedLastingDigests, cancelled.newLastingDigestHex, seat);
        }
        delete cur.pendingRotations[key];
      }
      const eligibleAtMs = ctx.deadline(nextAlignedBatchBoundaryMs(nowMs, cfg.cadenceMs));
      setOwn(cur.pendingRevocations, key, { seat, eligibleAtMs });
      scheduleNextBatchDeadline(cur, nowMs, cfg, ctx);
      cur.head.epoch += 1;
      cur.head.placeMs = Math.max(nowMs, cur.head.placeMs + 1);
      return {
        ok: true,
        state: cur,
        result: {
          seat,
          queued: true,
          nextBatchAtMs: cur.head.nextBatchAtMs,
          pendingCount: pendingTotal(cur),
        },
      };
    }

    if (action === 'commit_batch') {
      const rotKeys = Object.keys(cur.pendingRotations);
      const revKeys = Object.keys(cur.pendingRevocations);
      const total = rotKeys.length + revKeys.length;
      if (total === 0) return fail('batch_empty');
      if (total < cfg.minBatchSize) return fail('batch_underfilled', String(total) + ' < ' + String(cfg.minBatchSize));

      const fallbackDeadlineMs = cur.head.nextBatchAtMs;
      const readyRevKeys = [];
      /** @type {Record<string, { seat: number; eligibleAtMs: number }>} */
      const deferredRev = {};
      let scheduledForMs = 0;
      for (const k of revKeys) {
        const item = cur.pendingRevocations[k];
        const due = eligibleAtOf(item, fallbackDeadlineMs);
        if (due > 0 && ctx.before(due)) {
          setOwn(deferredRev, k, item);
        } else {
          readyRevKeys.push(k);
          if (due > scheduledForMs) scheduledForMs = due;
        }
      }
      const readyRotKeys = [];
      /** @type {Record<string, { seat: number; kind: 'changing' | 'lasting'; rotationNonce: number; newChangingDigestHex: string; newLastingDigestHex: string | null; removeDeviceKeyIdHex: string | null; eligibleAtMs: number }>} */
      const deferredRot = {};
      for (const k of rotKeys) {
        const item = cur.pendingRotations[k];
        const due = eligibleAtOf(item, fallbackDeadlineMs);
        if (due > 0 && ctx.before(due)) {
          setOwn(deferredRot, k, item);
        } else {
          readyRotKeys.push(k);
          if (due > scheduledForMs) scheduledForMs = due;
        }
      }

      const readyTotal = readyRevKeys.length + readyRotKeys.length;
      if (readyTotal < cfg.minBatchSize) {
        return fail('batch_too_early', String(cur.head.nextBatchAtMs));
      }

      const nextBatchEpoch = cur.head.batchEpoch + 1;
      const batchSecretSinceMin = Math.max(1, endMinute(nowMs));
      const nowFloorMin = endMinute(nowMs);
      const touchedSeats = [];

      // Apply ready revocations sorted by prior commitment hash (hides arrival and seat order).
      const revItems = readyRevKeys
        .map(k => ({ seat: cur.pendingRevocations[k].seat, commitment: cur.members[cur.pendingRevocations[k].seat].seatCommitmentHex }))
        .sort((a, b) => (a.commitment < b.commitment ? -1 : a.commitment > b.commitment ? 1 : a.seat - b.seat));

      for (const item of revItems) {
        const m = cur.members[item.seat];
        if (!m || m.revoked) continue;
        const factBytes = deriveSeatFact(txId, m.seat);
        const vacant = rollVacantSeat(hexToBytes(m.seatCommitmentHex), factBytes);
        setOwn(cur.revokedCommitments, m.seatCommitmentHex, nextBatchEpoch);
        for (const dev of m.devices) {
          if (getOwn(cur.deviceIndex, dev) === m.seat) delete cur.deviceIndex[dev];
        }
        const lastPaidEndMin = m.paidUntilMs !== null ? Math.min(endMinute(m.paidUntilMs), nowFloorMin) : m.lastPaidEndMin;
        const updated = {
          ...m,
          devices: [],
          changingDigestHex: null,
          seatCommitmentHex: bytesToHex(vacant),
          verifiedHuman: false,
          paidUntilMs: null,
          standing: false,
          secretSinceMin: 0,
          lastPaidEndMin,
          lastFactHex: bytesToHex(factBytes),
          revoked: true,
          rotationNonce: m.rotationNonce + 1,
          retiredChangingDigests: pushUniqueBounded(m.retiredChangingDigests, m.changingDigestHex),
        };
        const record = buildSeatRecord64(updated);
        if (record === null) return fail('too_many_slots');
        cur.members[m.seat] = updated;
        cur.seatRecords[m.seat] = bytesToHex(record);
        touchedSeats.push({ seat: m.seat, sortKey: bytesToHex(vacant) });
      }

      // Apply ready rotations sorted by newChangingDigestHex (hides arrival and seat order).
      const rotItems = readyRotKeys
        .map(k => cur.pendingRotations[k])
        .sort((a, b) => (a.newChangingDigestHex < b.newChangingDigestHex ? -1 : a.newChangingDigestHex > b.newChangingDigestHex ? 1 : a.seat - b.seat));

      for (const item of rotItems) {
        const m = cur.members[item.seat];
        if (!m || m.revoked) continue;
        const nextLastingHex = item.kind === 'lasting' ? item.newLastingDigestHex : m.lastingDigestHex;
        if (!nextLastingHex) return fail('invalid_input', 'missing_lasting_digest');
        const nextCommitmentHex = bytesToHex(
          rollMemberCommitment(hexToBytes(item.newChangingDigestHex), hexToBytes(nextLastingHex)),
        );
        setOwn(cur.revokedCommitments, m.seatCommitmentHex, nextBatchEpoch);
        setOwn(cur.usedChangingDigests, item.newChangingDigestHex, m.seat);
        if (item.kind === 'lasting') setOwn(cur.usedLastingDigests, nextLastingHex, m.seat);
        if (item.removeDeviceKeyIdHex !== null && getOwn(cur.deviceIndex, item.removeDeviceKeyIdHex) === m.seat) {
          delete cur.deviceIndex[item.removeDeviceKeyIdHex];
        }
        const nextDevices = item.removeDeviceKeyIdHex !== null
          ? m.devices.filter(d => d !== item.removeDeviceKeyIdHex)
          : m.devices.slice();
        const updated = {
          ...m,
          devices: nextDevices,
          changingDigestHex: item.newChangingDigestHex,
          lastingDigestHex: nextLastingHex,
          seatCommitmentHex: nextCommitmentHex,
          secretSinceMin: batchSecretSinceMin,
          lastFactHex: bytesToHex(deriveSeatFact(txId, m.seat)),
          rotationNonce: item.rotationNonce,
          retiredChangingDigests: pushUniqueBounded(m.retiredChangingDigests, m.changingDigestHex),
          retiredLastingDigests: item.kind === 'lasting'
            ? pushUniqueBounded(m.retiredLastingDigests, m.lastingDigestHex)
            : m.retiredLastingDigests,
        };
        const record = buildSeatRecord64(updated);
        if (record === null) return fail('too_many_slots');
        cur.members[m.seat] = updated;
        cur.seatRecords[m.seat] = bytesToHex(record);
        touchedSeats.push({ seat: m.seat, sortKey: nextCommitmentHex });
      }

      touchedSeats.sort((a, b) => (a.sortKey < b.sortKey ? -1 : a.sortKey > b.sortKey ? 1 : a.seat - b.seat));
      cur.head.epoch += 1;
      cur.head.batchEpoch = nextBatchEpoch;
      cur.head.minRotationBatchEpoch = nextBatchEpoch;
      cur.head.placeMs = Math.max(nowMs, cur.head.placeMs + 1);
      cur.pendingRotations = deferredRot;
      cur.pendingRevocations = deferredRev;
      scheduleNextBatchDeadline(cur, nowMs, cfg, ctx);
      bumpAudiencesLost(cur.audiences, AUDIENCES, touchedSeats.map(t => t.seat), cur.head.placeMs);
      cur.lastBatch = {
        batchEpoch: nextBatchEpoch,
        committedAtMs: nowMs,
        scheduledForMs: scheduledForMs || fallbackDeadlineMs,
        totalApplied: touchedSeats.length,
      };
      return {
        ok: true,
        state: cur,
        result: {
          epoch: cur.head.epoch,
          batchEpoch: nextBatchEpoch,
          totalApplied: touchedSeats.length,
          nextBatchAtMs: cur.head.nextBatchAtMs,
        },
        events: [{
          type: 'roll.batch_committed',
          payload: { batchEpoch: nextBatchEpoch, totalApplied: touchedSeats.length },
        }],
      };
    }

    if (action === 'publish_season') {
      const { seasonId, validUntilMs } = p;
      if (typeof seasonId !== 'string' || seasonId.length === 0 || seasonId.length > 64) {
        return fail('invalid_input', 'seasonId');
      }
      if (
        typeof validUntilMs !== 'number'
        || !Number.isSafeInteger(validUntilMs)
        || validUntilMs <= nowMs
        || validUntilMs - nowMs > MAX_SEASON_WINDOW_MS
      ) {
        return fail('invalid_input', 'validUntilMs');
      }
      if (cur.seasons.some(s => s.seasonId === seasonId)) {
        return fail('season_exists', seasonId);
      }
      cur.head.epoch += 1;
      cur.head.placeMs = Math.max(nowMs, cur.head.placeMs + 1);
      const season = {
        seasonId,
        validUntilMs,
        closedAtMs: nowMs,
        epoch: cur.head.epoch,
        batchEpoch: cur.head.batchEpoch,
      };
      cur.seasons = cur.seasons.concat([season]).slice(-MAX_SEASONS);
      return { ok: true, state: cur, result: season };
    }

    return fail('unknown_command');
  },

  query(state, input) {
    const cur = normalizeState(state);
    const q = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
    const kind = typeof q.kind === 'string' ? q.kind : 'summary';

    if (kind === 'head') {
      return { ...cur.head, lastBatch: cur.lastBatch };
    }
    if (kind === 'member') {
      if (typeof q.seat === 'number' && isValidSeat(cur, q.seat)) {
        return cur.members[q.seat];
      }
      if (typeof q.subjectCommitmentHex === 'string' && isHex64(q.subjectCommitmentHex)) {
        const seat = getOwn(cur.subjectIndex, q.subjectCommitmentHex);
        return seat !== undefined ? cur.members[seat] : null;
      }
      return null;
    }
    if (kind === 'publicSeats') {
      return {
        head: cur.head,
        seats: cur.members.map((m, i) => ({
          seat: i,
          record64Hex: cur.seatRecords[i],
          unnamed: buildUnnamedSeat(m).serialized,
        })),
      };
    }
    if (kind === 'pendingBatch') {
      const rotationCount = Object.keys(cur.pendingRotations).length;
      const revocationCount = Object.keys(cur.pendingRevocations).length;
      return {
        nextBatchAtMs: cur.head.nextBatchAtMs,
        pendingCount: rotationCount + revocationCount,
        rotationCount,
        revocationCount,
      };
    }
    if (kind === 'revoked') {
      if (typeof q.commitmentHex === 'string' && isHex64(q.commitmentHex)) {
        const batchEpoch = getOwn(cur.revokedCommitments, q.commitmentHex);
        return {
          commitmentHex: q.commitmentHex,
          revoked: batchEpoch !== undefined,
          batchEpoch: batchEpoch === undefined ? null : batchEpoch,
        };
      }
      return { count: Object.keys(cur.revokedCommitments).length };
    }
    if (kind === 'seasons') {
      return { seasons: cur.seasons };
    }
    if (kind === 'audiences') {
      return { audiences: cur.audiences };
    }
    return {
      head: cur.head,
      audiences: cur.audiences,
      pendingCount: pendingTotal(cur),
      revokedCount: Object.keys(cur.revokedCommitments).length,
      seasonsCount: cur.seasons.length,
      lastBatch: cur.lastBatch,
    };
  },

  describe(_state, ctx) {
    const hex64 = { type: 'string', pattern: '^[0-9a-f]{64}$' };
    const optHex64 = { anyOf: [hex64, { type: 'null' }] };
    const optInt = { anyOf: [{ type: 'integer' }, { type: 'null' }] };
    const seat = { type: 'integer', minimum: 0 };
    const queueWord = policyWordOf(ctx?.config, 'queueWord');
    const commitWord = policyWordOf(ctx?.config, 'commitWord');
    const base = withAdminWord({
      commands: [
        {
          name: 'admit_member',
          needs: 'bind',
          description: 'Admit a member seat using salted commitments only (zero PII).',
          input: {
            type: 'object',
            additionalProperties: false,
            properties: {
              subjectCommitmentHex: hex64,
              handleCommitmentHex: optHex64,
              admissionNullifierHex: optHex64,
              deviceKeyIdHex: hex64,
              changingDigestHex: hex64,
              lastingDigestHex: hex64,
              paidUntilMs: optInt,
              standing: { type: 'boolean' },
              isAgent: { type: 'boolean' },
            },
            required: ['subjectCommitmentHex', 'deviceKeyIdHex', 'changingDigestHex', 'lastingDigestHex'],
          },
        },
        {
          name: 'renew',
          needs: 'bind',
          description: 'Extend or clear a member paid-through timestamp while tracking continuous tenure.',
          input: {
            type: 'object',
            additionalProperties: false,
            properties: { seat, paidUntilMs: optInt, paymentCommitmentHex: optHex64 },
            required: ['seat', 'paidUntilMs'],
          },
        },
        {
          name: 'set_standing',
          needs: 'bind',
          description: 'Toggle a member standing cohort without altering tenure, devices, or secrets.',
          input: {
            type: 'object',
            additionalProperties: false,
            properties: { seat, standing: { type: 'boolean' } },
            required: ['seat', 'standing'],
          },
        },
        {
          name: 'add_device',
          needs: 'bind',
          description: 'Attach an authorized Home device keyId to a member seat.',
          input: {
            type: 'object',
            additionalProperties: false,
            properties: { seat, deviceKeyIdHex: hex64 },
            required: ['seat', 'deviceKeyIdHex'],
          },
        },
        {
          name: 'reinstate',
          needs: 'bind',
          description: 'Reinstate a revoked seat in place with fresh secret digests.',
          input: {
            type: 'object',
            additionalProperties: false,
            properties: {
              seat,
              newChangingDigestHex: hex64,
              newLastingDigestHex: optHex64,
              deviceKeyIdHex: optHex64,
              handleCommitmentHex: optHex64,
              paidUntilMs: optInt,
              standing: { type: 'boolean' },
              preserveContinuousTenure: { type: 'boolean' },
            },
            required: ['seat', 'newChangingDigestHex', 'paidUntilMs', 'standing', 'preserveContinuousTenure'],
          },
        },
        {
          name: 'queue_rotation',
          needs: 'bind',
          description: 'Queue a changing or lasting secret rotation (cover rotations use kind changing) for the next aligned batch boundary.',
          input: {
            type: 'object',
            additionalProperties: false,
            properties: {
              seat,
              kind: { type: 'string', enum: ['changing', 'lasting'] },
              rotationNonce: { type: 'integer', minimum: 1 },
              newChangingDigestHex: hex64,
              newLastingDigestHex: optHex64,
              removeDeviceKeyIdHex: optHex64,
            },
            required: ['seat', 'kind', 'rotationNonce', 'newChangingDigestHex'],
          },
        },
        {
          name: 'queue_revoke',
          needs: 'bind',
          description: 'Queue a seat revocation for the next aligned batch boundary.',
          input: {
            type: 'object',
            additionalProperties: false,
            properties: { seat },
            required: ['seat'],
          },
        },
        {
          name: 'commit_batch',
          needs: 'bind',
          description: 'Atomically settle all eligible queued rotations and revocations once the batch boundary passes.',
          input: { type: 'object', additionalProperties: false, properties: {} },
        },
        {
          name: 'publish_season',
          needs: 'bind',
          description: 'Record a synchronized seasonal anonymity checkpoint on the Roll.',
          input: {
            type: 'object',
            additionalProperties: false,
            properties: { seasonId: { type: 'string', minLength: 1, maxLength: 64 }, validUntilMs: { type: 'integer', minimum: 1 } },
            required: ['seasonId', 'validUntilMs'],
          },
        },
      ],
      queries: [
        { name: 'head', description: 'Read the Roll head counters and last batch summary.', input: { type: 'object', additionalProperties: false, properties: { kind: { type: 'string', enum: ['head'] } } } },
        { name: 'member', description: 'Read one PII-free member record by seat or subjectCommitmentHex.', input: { type: 'object', additionalProperties: false, properties: { kind: { type: 'string', enum: ['member'] }, seat, subjectCommitmentHex: hex64 } } },
        { name: 'publicSeats', description: 'Read the zero-PII public seats list for local ZK witness derivation.', input: { type: 'object', additionalProperties: false, properties: { kind: { type: 'string', enum: ['publicSeats'] } } } },
        { name: 'pendingBatch', description: 'Read pending batch size and scheduled boundary.', input: { type: 'object', additionalProperties: false, properties: { kind: { type: 'string', enum: ['pendingBatch'] } } } },
        { name: 'revoked', description: 'Check whether a seat commitment is revoked or count revoked commitments.', input: { type: 'object', additionalProperties: false, properties: { kind: { type: 'string', enum: ['revoked'] }, commitmentHex: hex64 } } },
        { name: 'seasons', description: 'List published seasonal checkpoints.', input: { type: 'object', additionalProperties: false, properties: { kind: { type: 'string', enum: ['seasons'] } } } },
        { name: 'audiences', description: 'Read audience lost watermarks.', input: { type: 'object', additionalProperties: false, properties: { kind: { type: 'string', enum: ['audiences'] } } } },
      ],
    }, ctx);
    if (typeof queueWord === 'string' || typeof commitWord === 'string') {
      return {
        ...base,
        commands: base.commands.map(c => {
          if (c.name === 'queue_rotation' && typeof queueWord === 'string') return { ...c, needs: queueWord };
          if (c.name === 'commit_batch' && typeof commitWord === 'string') return { ...c, needs: commitWord };
          return c;
        }),
      };
    }
    return base;
  },
};

export default rollProgram;
