/**
 * Pure deterministic seat-record builder for `chronolog/roll`, matching
 * `rust/core/tree/src/seat.rs` and `packages/authority/src/seats.ts` byte-for-byte.
 *
 * Uses zero host/DOM globals (`TextEncoder`, `Date`, `crypto`) so it runs identically
 * inside QuickJS-NG on every host and runtime.
 */
import { blake3Key, blake3Keyed, blake3Sync } from '../../../../../canonical/src/blake3.ts';

/** Well-known cohorts in the Membership Roll. */
export const COHORT_VERIFIED_HUMAN = 0;
export const COHORT_CURRENT_MEMBER = 1;
export const COHORT_STANDING = 2;
export const COHORT_AGENT = 3;
export const COHORT_VOTING_MEMBER = 4;

/** Standard audiences declared on the Membership Roll. */
export const AUDIENCE_ADMITTED = 'admitted';
export const AUDIENCE_CURRENT_MEMBER = 'current_member';
export const AUDIENCE_STANDING = 'standing';
export const AUDIENCE_VOTING_MEMBER = 'voting_member';

export const AUDIENCES = [
  AUDIENCE_ADMITTED,
  AUDIENCE_CURRENT_MEMBER,
  AUDIENCE_STANDING,
  AUDIENCE_VOTING_MEMBER,
];

export const AUDIENCE_COHORTS = {
  [AUDIENCE_ADMITTED]: COHORT_VERIFIED_HUMAN,
  [AUDIENCE_CURRENT_MEMBER]: COHORT_CURRENT_MEMBER,
  [AUDIENCE_STANDING]: COHORT_STANDING,
  [AUDIENCE_VOTING_MEMBER]: COHORT_VOTING_MEMBER,
};

export const MINUTE = 60_000;
export const NO_END = 0xffff_ffff;
/** Grace window (14 days in minutes) before a paid-membership lapse resets continuous tenure. */
export const GRACE_WINDOW_MIN = 14 * 24 * 60;
/** Default aligned batch cadence (6 hours) for scheduled rotations and revocations. */
export const DEFAULT_ROLL_BATCH_CADENCE_MS = 6 * 60 * 60 * 1000;
/** Maximum devices + cohorts + subject + handle slots in one seat (`rust/core/tree/src/seat.rs`). */
export const MAX_SEAT_SLOTS = 1024;
const MIN_SEAT_SLOTS = 4;
export const MAX_AUDIENCE_LEFT = 32;

const HEX_DIGITS = '0123456789abcdef';

/** Convert ASCII string to Uint8Array without `TextEncoder`. */
export function asciiBytes(text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

/** Encode bytes as lowercase hex. */
export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    out += HEX_DIGITS[b >> 4] + HEX_DIGITS[b & 0x0f];
  }
  return out;
}

/** Decode even-length lowercase hex string into bytes. */
export function hexToBytes(hex) {
  const len = hex.length / 2;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = (hexNibble(hex.charCodeAt(i * 2)) << 4) | hexNibble(hex.charCodeAt(i * 2 + 1));
  }
  return out;
}

function hexNibble(code) {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 97 && code <= 102) return code - 87;
  return 0;
}

export function endMinute(ms) {
  return Math.min(Math.floor(ms / MINUTE), NO_END);
}

export function startMinute(ms) {
  return Math.min(Math.ceil(ms / MINUTE), NO_END - 1);
}

function treeKey(use) {
  return blake3Key(blake3Sync(asciiBytes('chronolog/state-tree/v1/' + use)));
}

const KEY_COMMITMENT = treeKey('commitment');
const KEY_VACANT = treeKey('vacant');
const KEY_SEAT_SELF = treeKey('seat-self');
const KEY_SEAT_SEED = treeKey('seat-seed');
const KEY_SEAT_SALT = treeKey('seat-salt');
const KEY_SEAT_DEVICE = treeKey('seat-device');
const KEY_SEAT_COHORT = treeKey('seat-cohort');
const KEY_SEAT_SUBJECT = treeKey('seat-subject');
const KEY_SEAT_HANDLE = treeKey('seat-handle');
const KEY_SEAT_EMPTY = treeKey('seat-empty');
const KEY_SEAT_INNER = treeKey('seat-inner');

function keyedPair(key, left, right) {
  const block = new Uint8Array(64);
  block.set(left, 0);
  block.set(right, 32);
  return blake3Keyed(key, block);
}

function blockWithU32(first, nums) {
  const block = new Uint8Array(64);
  block.set(first, 0);
  const view = new DataView(block.buffer);
  for (let i = 0; i < nums.length; i++) {
    view.setUint32(32 + i * 4, nums[i] >>> 0, true);
  }
  return block;
}

function compareBytes32(a, b) {
  for (let i = 0; i < 32; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

function nextPowerOfTwo(n) {
  let p = 1;
  while (p < n) p <<= 1;
  return p;
}

/** `BLAKE3_KEYED(COMMITMENT, changingDigest || lastingDigest)`. */
export function rollMemberCommitment(changingDigest, lastingDigest) {
  return keyedPair(KEY_COMMITMENT, changingDigest, lastingDigest);
}

/** `BLAKE3_KEYED(VACANT, prevCommitment || factDigest)`. */
export function rollVacantSeat(before, fact) {
  return keyedPair(KEY_VACANT, before, fact);
}

/** Deterministic 32-byte seat fact digest unique per `(txFactId, seat)`. */
export function deriveSeatFact(txId, seat) {
  return blake3Sync(asciiBytes('chronolog/roll-fact/v1:' + txId + ':' + String(seat)));
}

/** Whether a member record qualifies for `COHORT_VOTING_MEMBER`. */
export function isVotingMember(member) {
  return !member.revoked && member.verifiedHuman && !member.isAgent && member.paidUntilMs !== null;
}

/**
 * Build the 64-byte unnamed seat record (`encodeUnnamed` / `rust/core/tree/src/seat.rs::Unnamed::bytes`)
 * and its serialized JSON form for `PublicSeatEntry`.
 */
export function buildUnnamedSeat(member) {
  if (member.revoked) {
    const who = hexToBytes(member.seatCommitmentHex);
    const bytes = new Uint8Array(64);
    bytes.set(who, 0);
    return {
      bytes,
      serialized: {
        whoHex: member.seatCommitmentHex,
        cohorts: '0',
        ending: '0',
        end: 0,
        secretSince: 0,
        memberSince: 0,
      },
    };
  }
  let cohorts = 0n;
  let ending = 0n;
  let end = 0;
  if (member.verifiedHuman) cohorts |= 1n << BigInt(COHORT_VERIFIED_HUMAN);
  if (member.standing) cohorts |= 1n << BigInt(COHORT_STANDING);
  if (member.isAgent) cohorts |= 1n << BigInt(COHORT_AGENT);
  if (member.paidUntilMs !== null) {
    ending |= 1n << BigInt(COHORT_CURRENT_MEMBER);
    if (isVotingMember(member)) ending |= 1n << BigInt(COHORT_VOTING_MEMBER);
    end = endMinute(member.paidUntilMs);
  }
  const secretSince = member.secretSinceMin >>> 0;
  const memberSince = (member.paidUntilMs !== null && member.continuousSinceMin > 0 ? member.continuousSinceMin : NO_END) >>> 0;
  const bytes = new Uint8Array(64);
  const view = new DataView(bytes.buffer);
  bytes.set(hexToBytes(member.seatCommitmentHex), 0);
  view.setBigUint64(32, cohorts, true);
  view.setBigUint64(40, ending, true);
  view.setUint32(48, end >>> 0, true);
  view.setUint32(52, secretSince, true);
  view.setUint32(56, memberSince, true);
  return {
    bytes,
    serialized: {
      whoHex: member.seatCommitmentHex,
      cohorts: cohorts.toString(),
      ending: ending.toString(),
      end,
      secretSince,
      memberSince,
    },
  };
}

/** Sorted `[cohort, untilMinute]` list for a member (matching `memberCohortsList`). */
export function buildMemberCohorts(member) {
  if (member.revoked) return [];
  const list = [];
  if (member.verifiedHuman) list.push([COHORT_VERIFIED_HUMAN, NO_END]);
  if (member.paidUntilMs !== null) list.push([COHORT_CURRENT_MEMBER, endMinute(member.paidUntilMs)]);
  if (member.standing) list.push([COHORT_STANDING, NO_END]);
  if (member.isAgent) list.push([COHORT_AGENT, NO_END]);
  if (isVotingMember(member)) list.push([COHORT_VOTING_MEMBER, endMinute(member.paidUntilMs)]);
  return list;
}

/**
 * Compute the exact 64-byte state-tree `K_record` leaf for one Roll member,
 * byte-for-byte identical to `rust/core/tree/src/seat.rs::Person::record`.
 */
export function buildSeatRecord64(member) {
  const { bytes: unnamedBytes } = buildUnnamedSeat(member);
  const fact = hexToBytes(member.lastFactHex);
  const seat = member.seat >>> 0;
  const devices = member.revoked ? [] : member.devices.map(hexToBytes).sort(compareBytes32);
  const cohorts = buildMemberCohorts(member);
  const subject = member.revoked ? null : hexToBytes(member.subjectCommitmentHex);
  const handle = !member.revoked && member.handleCommitmentHex ? hexToBytes(member.handleCommitmentHex) : null;

  const base = devices.length + cohorts.length;
  const subjectAt = subject !== null ? base : -1;
  const handleAt = handle !== null ? base + (subject !== null ? 1 : 0) : -1;
  const used = base + (subject !== null ? 1 : 0) + (handle !== null ? 1 : 0);
  const count = nextPowerOfTwo(Math.max(used, MIN_SEAT_SLOTS));
  if (count > MAX_SEAT_SLOTS) return null;

  const seed = blake3Keyed(KEY_SEAT_SEED, blockWithU32(fact, [seat]));
  const digests = [];
  for (let i = 0; i < count; i++) {
    const salt = blake3Keyed(KEY_SEAT_SALT, blockWithU32(seed, [i]));
    let digest;
    if (i < devices.length) {
      digest = keyedPair(KEY_SEAT_DEVICE, salt, devices[i]);
    } else if (i < base) {
      const pair = cohorts[i - devices.length];
      digest = blake3Keyed(KEY_SEAT_COHORT, blockWithU32(salt, [pair[0], pair[1]]));
    } else if (i === subjectAt && subject !== null) {
      digest = keyedPair(KEY_SEAT_SUBJECT, salt, subject);
    } else if (i === handleAt && handle !== null) {
      digest = keyedPair(KEY_SEAT_HANDLE, salt, handle);
    } else {
      digest = blake3Keyed(KEY_SEAT_EMPTY, blockWithU32(salt, []));
    }
    digests.push(digest);
  }
  digests.sort(compareBytes32);

  let row = digests;
  while (row.length > 1) {
    const next = [];
    for (let i = 0; i < row.length; i += 2) {
      next.push(keyedPair(KEY_SEAT_INNER, row[i], row[i + 1]));
    }
    row = next;
  }

  const record64 = new Uint8Array(64);
  record64.set(blake3Keyed(KEY_SEAT_SELF, unnamedBytes), 0);
  record64.set(row[0], 32);
  return record64;
}

/** Next aligned batch grid boundary strictly after `nowMs`. */
export function nextAlignedBatchBoundaryMs(nowMs, cadenceMs) {
  return (Math.floor(nowMs / cadenceMs) + 1) * cadenceMs;
}
