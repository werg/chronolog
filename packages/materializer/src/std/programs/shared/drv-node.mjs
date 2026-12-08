import { get as casGet } from 'chronolog:cas';
import { derivationNodeShapeError } from '../../../../../records/src/derivation-shape.ts';

/**
 * In-consensus reader of `chronolog-drv/v2` nodes, spliced into `chronolog/builders` and
 * `chronolog/publications` (one definition, no extra module load). `readDerivationNode(ref)`
 * reads the public CAS node (pending until it syncs), decodes its CBOR fully and validates the
 * node's shape with the host's own rule (`derivationNodeShapeError`, which
 * `assertValidDerivationNode` uses too); it returns the decoded node or null.
 * Nodes are small (a few hundred bytes), so the full decode is cheap.
 */
export const DRV_CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
export const DRV_MAX_BYTES = 65536;

export function drvHexBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || hex.length > DRV_MAX_BYTES * 2) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const v = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (!(v >= 0 && v <= 255)) return null;
    out[i] = v;
  }
  return out;
}

export function drvUtf8(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length;) {
    const b = bytes[i];
    let cp, n;
    if (b < 0x80) { cp = b; n = 1; }
    else if (b >= 0xc2 && b < 0xe0) { cp = b & 0x1f; n = 2; }
    else if (b >= 0xe0 && b < 0xf0) { cp = b & 0x0f; n = 3; }
    else if (b >= 0xf0 && b < 0xf5) { cp = b & 0x07; n = 4; }
    else throw new Error('utf8');
    if (i + n > bytes.length) throw new Error('utf8');
    for (let k = 1; k < n; k++) {
      const c = bytes[i + k];
      if ((c & 0xc0) !== 0x80) throw new Error('utf8');
      cp = (cp << 6) | (c & 0x3f);
    }
    out += String.fromCodePoint(cp);
    i += n;
  }
  return out;
}

/** Decode one CBOR item at state.i: maps become plain objects (string keys only). */
export function drvCbor(bytes, state, depth) {
  if (depth > 32 || state.i >= bytes.length) throw new Error('cbor');
  const head = bytes[state.i++];
  const major = head >> 5, info = head & 0x1f;
  let arg;
  if (major === 7) {
    if (info === 20) return false;
    if (info === 21) return true;
    if (info === 22) return null;
    if (info === 27) {
      if (state.i + 8 > bytes.length) throw new Error('cbor');
      const view = new DataView(bytes.buffer, bytes.byteOffset + state.i, 8);
      state.i += 8;
      return view.getFloat64(0);
    }
    throw new Error('cbor');
  }
  if (info < 24) arg = info;
  else if (info >= 24 && info <= 27) {
    const len = 1 << (info - 24);
    if (state.i + len > bytes.length) throw new Error('cbor');
    arg = 0;
    for (let k = 0; k < len; k++) arg = arg * 256 + bytes[state.i++];
    if (!Number.isSafeInteger(arg)) throw new Error('cbor');
  } else throw new Error('cbor');
  if (major === 0) return arg;
  if (major === 1) return -1 - arg;
  if (major === 2 || major === 3) {
    if (state.i + arg > bytes.length) throw new Error('cbor');
    const slice = bytes.subarray(state.i, state.i + arg);
    state.i += arg;
    return major === 3 ? drvUtf8(slice) : { bytes: slice };
  }
  if (major === 4) {
    if (arg > 4096) throw new Error('cbor');
    const list = [];
    for (let k = 0; k < arg; k++) list.push(drvCbor(bytes, state, depth + 1));
    return list;
  }
  if (major === 5) {
    if (arg > 4096) throw new Error('cbor');
    const obj = {};
    for (let k = 0; k < arg; k++) {
      const key = drvCbor(bytes, state, depth + 1);
      if (typeof key !== 'string' || Object.prototype.hasOwnProperty.call(obj, key)) throw new Error('cbor');
      obj[key] = drvCbor(bytes, state, depth + 1);
    }
    return obj;
  }
  throw new Error('cbor');
}

export function drvKeys(obj, keys) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  const own = Object.keys(obj).sort();
  return own.length === keys.length && own.every((k, i) => k === keys[i]);
}

/** The decoded, validated chronolog-drv/v2 node at drvRef, or null. */
export function readDerivationNode(drvRef) {
  if (typeof drvRef !== 'string' || !DRV_CAS_REF.test(drvRef)) return null;
  let raw;
  try { raw = JSON.parse(casGet(drvRef)); } catch { return null; }
  const bytes = drvHexBytes(raw && raw.bytesHex);
  if (bytes === null) return null;
  let node;
  try {
    const state = { i: 0 };
    node = drvCbor(bytes, state, 0);
    if (state.i !== bytes.length) return null;
  } catch { return null; }
  // The encoding carries exactly these fields; the shape rule is the host's.
  if (!drvKeys(node, ['fn', 'format', 'inputs', 'limits', 'params', 'profile', 'verifiable'])) return null;
  if (!drvKeys(node.limits, ['maxFuel', 'maxMemoryBytes'])) return null;
  if (derivationNodeShapeError(node) !== null) return null;
  return node;
}

/** Is the node at drvRef a valid, verifiable derivation? */
export function derivationVerifiable(drvRef) {
  const node = readDerivationNode(drvRef);
  return node !== null && node.verifiable === true;
}
