import { sha256 } from 'chronolog:crypto';

/**
 * Everybody is named by the id of their key: `tx.author`, whoever `ctx.can` asks about, and every list a program keeps. Only a
 * signature that a program checks itself comes with the whole key, and `idOf` says whose it is: SHA-256 over a prefix and the
 * CBOR of [scheme, key] (docs/ENTRY_FORMAT.md §4), a key having 1,952 bytes.
 */
export const KEY_ID = /^[0-9a-f]{64}$/;
export const WHOLE_KEY = /^[0-9a-f]{3904}$/;
const HEAD = 'chronolog/principal/v2\x82\x69ml-dsa-65\x59\x07\xa0';

export function idOf(key) {
  const bytes = new Uint8Array(HEAD.length + 1952);
  for (let i = 0; i < HEAD.length; i++) bytes[i] = HEAD.charCodeAt(i);
  for (let i = 0; i < 1952; i++) bytes[HEAD.length + i] = parseInt(key.slice(2 * i, 2 * i + 2), 16);
  return sha256(bytes);
}

/** The ids in `list`, each once, in order. */
export const idList = list => [...new Set((Array.isArray(list) ? list : []).filter(x => typeof x === 'string' && KEY_ID.test(x)))].sort();
