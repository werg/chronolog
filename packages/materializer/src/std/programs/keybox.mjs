/**
 * Standard `chronolog/keybox` module: the one shared definition of HPKE lockbox suites and lockbox
 * validation used by `chronolog/groups` (both the public `$keys` and private key-group registries).
 *
 * - The sole flat suite is `hpke-mlkem768-aes256gcm` (RFC 9180 with ML-KEM-768 KEM 0x0041).
 *   Every box names its suite explicitly; encapsulations are exactly 1088 bytes.
 *   Classical-only and unknown suites are rejected, never relabeled.
 * - Tree suites (`hpke-tree-*`) describe key-group tree epochs and are never valid for a single box.
 * - `validateBoxesMap` enforces that every recipient is eligible (callback) and holds a wrap key of
 *   the box's suite, so writers cannot address lockboxes to non-members.
 */
export const HEX32 = /^[0-9a-f]{64}$/;
export const HEX_PUBLIC_KEY = /^[0-9a-f]{3904}$/;
const HEX_WRAP_KEY = /^[0-9a-f]{2368}$/;
export const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
const LOWER_HEX = /^[0-9a-f]+$/;
const ANY_HEX = /^[0-9a-fA-F]*$/;
function isHexData(s) {
  return typeof s === 'string' && s.length >= 2 && (s.length & 1) === 0 && LOWER_HEX.test(s);
}

export const SUITE_MLKEM = 'hpke-mlkem768-aes256gcm';
export const TREE_SUITE_MLKEM = 'hpke-tree-mlkem768-aes256gcm';
export const FLAT_SUITES = [SUITE_MLKEM];
export const TREE_SUITES = [TREE_SUITE_MLKEM];
export const SUITE_RANK = {
  [SUITE_MLKEM]: 2,
  [TREE_SUITE_MLKEM]: 2,
};
const ENC_HEX_LENGTH = { [SUITE_MLKEM]: 2176 };

export function isTreeSuite(suite) {
  return TREE_SUITES.includes(suite);
}

/** Normalize an optional suite name: undefined/null -> fallback; unknown -> null. */
export function normalizeSuite(raw, fallback) {
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw === 'string' && Object.prototype.hasOwnProperty.call(SUITE_RANK, raw)) return raw;
  return null;
}

export function suiteAtLeast(suite, minSuite) {
  return SUITE_RANK[suite] >= SUITE_RANK[minSuite || SUITE_MLKEM];
}

/**
 * Validate one flat lockbox. Returns { ok: true, box, suite } with the canonical stored form
 * (always carrying `suite`) or { ok: false, code }. `minSuite` is a floor, never a default.
 */
export function validateBox(box, minSuite) {
  if (!box || typeof box !== 'object' || Array.isArray(box)) return { ok: false, code: 'box_invalid' };
  const suite = box.suite;
  if (!FLAT_SUITES.includes(suite)) return { ok: false, code: 'box_suite_invalid' };
  if (typeof box.encapsulatedKey !== 'string' || box.encapsulatedKey.length !== ENC_HEX_LENGTH[suite] || !isHexData(box.encapsulatedKey)) {
    return { ok: false, code: 'box_invalid' };
  }
  if (typeof box.ciphertext !== 'string' || box.ciphertext.length < 32 || box.ciphertext.length > 8192 || !isHexData(box.ciphertext)) {
    return { ok: false, code: 'box_invalid' };
  }
  if (!suiteAtLeast(suite, minSuite)) return { ok: false, code: 'suite_below_minimum' };
  return { ok: true, suite, box: { suite, encapsulatedKey: box.encapsulatedKey, ciphertext: box.ciphertext } };
}

/** A recipient must hold a wrap key of the box's suite (when its member record is known). */
export function recipientHoldsSuiteKey(member, suite) {
  if (!member) return true;
  return suite === SUITE_MLKEM && typeof member.wrapKey === 'string' && HEX_WRAP_KEY.test(member.wrapKey);
}

/**
 * Validate a { [recipientPk]: box } map. `recipient(pk)` returns the recipient's member record,
 * `true` (eligible, record unknown), or a falsy value (not eligible -> 'box_recipient_not_eligible').
 */
export function validateBoxesMap(raw, options) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, code: 'boxes_invalid' };
  const minSuite = options && options.minSuite;
  const recipient = options && typeof options.recipient === 'function' ? options.recipient : () => true;
  const out = {};
  for (const [pk, rawBox] of Object.entries(raw)) {
    if (!HEX_PUBLIC_KEY.test(pk)) return { ok: false, code: 'boxes_invalid' };
    const res = validateBox(rawBox, minSuite);
    if (!res.ok) return res;
    const rec = recipient(pk);
    if (!rec) return { ok: false, code: 'box_recipient_not_eligible', detail: pk };
    if (!recipientHoldsSuiteKey(rec === true ? null : rec, res.suite)) return { ok: false, code: 'box_recipient_key_missing', detail: pk };
    out[pk] = res.box;
  }
  return { ok: true, boxes: out };
}

/** Decode hex-encoded ASCII bytes (as returned by `chronolog:cas` get) and parse them as JSON, or null. */
export function parseHexJson(bytesHex) {
  if (typeof bytesHex !== 'string' || (bytesHex.length & 1) !== 0 || !ANY_HEX.test(bytesHex)) return null;
  let text = '';
  const CHUNK = 8192;
  for (let i = 0; i < bytesHex.length; i += CHUNK) {
    const end = Math.min(bytesHex.length, i + CHUNK);
    const codes = [];
    let j = i;
    const end4 = end - 7;
    for (; j < end4; j += 8) {
      const v = parseInt(bytesHex.substr(j, 8), 16);
      const b0 = v >>> 24, b1 = (v >>> 16) & 255, b2 = (v >>> 8) & 255, b3 = v & 255;
      if (b0 < 0x20 || b0 >= 0x7f || b1 < 0x20 || b1 >= 0x7f || b2 < 0x20 || b2 >= 0x7f || b3 < 0x20 || b3 >= 0x7f) return null;
      codes.push(b0, b1, b2, b3);
    }
    for (; j < end; j += 2) {
      const c = parseInt(bytesHex.substr(j, 2), 16);
      if (c < 0x20 || c >= 0x7f) return null;
      codes.push(c);
    }
    text += String.fromCharCode.apply(null, codes);
  }
  try { return JSON.parse(text); } catch { return null; }
}
