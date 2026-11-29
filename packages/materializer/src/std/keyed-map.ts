/**
 * Bucketed keyed maps, shared by `chronolog/admission` (`members`) and `chronolog/groups` (each
 * flat epoch's `boxes`). The JS below is spliced into both module sources, so there is one
 * definition and no extra module load.
 *
 * Shape: `{ [pk.slice(0, 2)]: { [pk]: record } }`, 256 buckets by the first public-key byte. A
 * one-key change copies and re-hashes one bucket (about N/256 entries) and the bucket index (at
 * most 256 entries) instead of the whole N-entry map. A bucket exists exactly while it holds a
 * key: deleting the last key of a bucket deletes the bucket.
 *
 * Reads also accept the flat form (`{ [pk]: record }`) written by older modules and genesis
 * documents: a 64-hex key is a record, a 2-hex key is a bucket, so the two never collide.
 * Lookups try both in O(1). The first write to a map that still holds flat keys stores the whole
 * map bucketed, so a pinned older module keeps writing its own shape and this one reads both.
 * Iteration is in public-key order in either form.
 */
export const KEYED_MAP_JS = String.raw`
const KM_BUCKET = /^[0-9a-f]{2}$/;
const KM_KEY = /^[0-9a-f]{64}$/;
function kmIsMap(v) { return Boolean(v) && typeof v === 'object' && !Array.isArray(v); }
function kmHas(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
/** The record under pk, or undefined. */
function kmGet(map, pk) {
  if (!kmIsMap(map) || typeof pk !== 'string' || !KM_KEY.test(pk)) return undefined;
  const b = pk.slice(0, 2);
  if (kmHas(map, b) && kmIsMap(map[b]) && kmHas(map[b], pk)) return map[b][pk];
  return kmHas(map, pk) ? map[pk] : undefined;
}
/** Every [pk, record] pair, sorted by public key. */
function kmEntries(map) {
  if (!kmIsMap(map)) return [];
  const out = [];
  for (const k of Object.keys(map)) {
    const v = map[k];
    if (KM_KEY.test(k)) out.push([k, v]);
    else if (KM_BUCKET.test(k) && kmIsMap(v)) {
      for (const pk of Object.keys(v)) if (KM_KEY.test(pk) && pk.slice(0, 2) === k) out.push([pk, v[pk]]);
    }
  }
  return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}
function kmKeys(map) { return kmEntries(map).map(e => e[0]); }
function kmValues(map) { return kmEntries(map).map(e => e[1]); }
/** True when any record matches pred (no sort, no copy). */
function kmSome(map, pred) {
  if (!kmIsMap(map)) return false;
  for (const k of Object.keys(map)) {
    const v = map[k];
    if (KM_KEY.test(k)) { if (pred(v, k)) return true; }
    else if (KM_BUCKET.test(k) && kmIsMap(v)) {
      for (const pk of Object.keys(v)) if (KM_KEY.test(pk) && pk.slice(0, 2) === k && pred(v[pk], pk)) return true;
    }
  }
  return false;
}
/** The bucketed form of map: unchanged when it holds no flat key, else rebuilt once. */
function kmBucketed(map) {
  if (!kmIsMap(map)) return {};
  // Only the index's keys are read: a 64-hex key is a flat record, so the map is rebuilt once.
  if (!Object.keys(map).some(k => KM_KEY.test(k))) return map;
  const out = {};
  for (const [pk, v] of kmEntries(map)) {
    const b = pk.slice(0, 2);
    if (!kmHas(out, b)) out[b] = {};
    out[b][pk] = v;
  }
  return out;
}
/** A copy of map with pk set to record (bucketed form). */
function kmPut(map, pk, record) {
  const m = kmBucketed(map);
  const b = pk.slice(0, 2);
  return { ...m, [b]: { ...(kmHas(m, b) ? m[b] : {}), [pk]: record } };
}
/** A copy of map without pk (bucketed form; an emptied bucket is dropped). */
function kmDelete(map, pk) {
  const m = kmBucketed(map);
  const b = typeof pk === 'string' ? pk.slice(0, 2) : '';
  if (!kmHas(m, b) || !kmHas(m[b], pk)) return m;
  const bucket = { ...m[b] };
  delete bucket[pk];
  const out = { ...m };
  if (Object.keys(bucket).length === 0) delete out[b];
  else out[b] = bucket;
  return out;
}
/** The bucketed map of [pk, record] pairs. */
function kmFrom(pairs) {
  const out = {};
  for (const [pk, v] of pairs) {
    const b = pk.slice(0, 2);
    if (!kmHas(out, b)) out[b] = {};
    out[b][pk] = v;
  }
  return out;
}
`
