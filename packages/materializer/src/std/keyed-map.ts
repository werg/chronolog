/**
 * Bucketed keyed maps, shared by `chronolog/admission` (`members`) and `chronolog/groups` (each
 * flat epoch's `boxes`). The JS below is spliced into both module sources, so there is one
 * definition and no extra module load.
 *
 * Shape, a pure function of the key set: while the keys fall in at most `KM_SPLIT` (128) buckets
 * by their first two hex digits, one level, `{ [pk.slice(0, 2)]: { [pk]: record } }`; beyond, two
 * levels, `{ [pk[0]]: { [pk[1]]: { [pk]: record } } }` (16 nodes of 16 buckets). A one-key change
 * copies one bucket (about N/256 entries) plus, in one level, the bucket index (at most 128
 * entries) or, in two, the bucket's node and the root (at most 16 each), never the whole map. One
 * level costs one host lookup less per access in the VM, which wins for small maps; two levels copy
 * far less once the index is large. A bucket (and a node) exists exactly while it holds a key.
 * Crossing the threshold regroups the existing buckets without reading them.
 *
 * Reads accept every form, including the flat form (`{ [pk]: record }`) written by older modules
 * and genesis documents: a key's length tells them apart (1 hex digit: a node, 2: a bucket, 3904: a
 * record), and lookups try each in O(1). The first write to a map holding a flat or stray key
 * stores the whole map in its canonical form, so a pinned older module keeps writing its own shape
 * and this one reads all. Iteration is in public-key order in every form.
 */
export const KEYED_MAP_JS = String.raw`
const KM_DIGIT = /^[0-9a-f]$/;
const KM_BUCKET = /^[0-9a-f]{2}$/;
const KM_KEY = /^[0-9a-f]{3904}$/;
const KM_SPLIT = 128;
function kmIsMap(v) { return Boolean(v) && typeof v === 'object' && !Array.isArray(v); }
function kmHas(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
/** The record under pk, or undefined (a one-level bucket first, then two levels, then flat). */
function kmGet(map, pk) {
  if (!kmIsMap(map) || typeof pk !== 'string' || !KM_KEY.test(pk)) return undefined;
  const ab = pk.slice(0, 2);
  if (kmHas(map, ab) && kmIsMap(map[ab]) && kmHas(map[ab], pk)) return map[ab][pk];
  const a = pk[0], b = pk[1];
  if (kmHas(map, a) && kmIsMap(map[a]) && kmHas(map[a], b) && kmIsMap(map[a][b]) && kmHas(map[a][b], pk)) return map[a][b][pk];
  return kmHas(map, pk) ? map[pk] : undefined;
}
/** Calls visit(record, pk) for every entry, in key order of the map (unsorted); stops on true. */
function kmVisit(map, visit) {
  if (!kmIsMap(map)) return false;
  for (const k of Object.keys(map)) {
    const v = map[k];
    if (k.length === 3904) { if (KM_KEY.test(k) && visit(v, k)) return true; }
    else if (k.length === 2) {
      if (KM_BUCKET.test(k) && kmIsMap(v)) {
        for (const pk of Object.keys(v)) if (KM_KEY.test(pk) && pk.slice(0, 2) === k && visit(v[pk], pk)) return true;
      }
    } else if (k.length === 1 && KM_DIGIT.test(k) && kmIsMap(v)) {
      for (const k2 of Object.keys(v)) {
        const leaf = v[k2];
        if (k2.length !== 1 || !KM_DIGIT.test(k2) || !kmIsMap(leaf)) continue;
        for (const pk of Object.keys(leaf)) if (KM_KEY.test(pk) && pk[0] === k && pk[1] === k2 && visit(leaf[pk], pk)) return true;
      }
    }
  }
  return false;
}
/** Every [pk, record] pair, sorted by public key. */
function kmEntries(map) {
  const out = [];
  kmVisit(map, (v, pk) => { out.push([pk, v]); return false; });
  return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}
function kmKeys(map) { return kmEntries(map).map(e => e[0]); }
function kmValues(map) { return kmEntries(map).map(e => e[1]); }
/** True when any record matches pred (no sort, no copy). */
function kmSome(map, pred) { return kmVisit(map, pred); }
/** One-level buckets regrouped into two levels (the buckets themselves are not read). */
function kmNest(index) {
  const out = {};
  for (const ab of Object.keys(index)) {
    if (!kmHas(out, ab[0])) out[ab[0]] = {};
    out[ab[0]][ab[1]] = index[ab];
  }
  return out;
}
/** Two-level nodes flattened into one level of buckets. */
function kmFlatten(root) {
  const out = {};
  for (const a of Object.keys(root)) for (const b of Object.keys(root[a])) out[a + b] = root[a][b];
  return out;
}
function kmTwoLevel(m) { const keys = Object.keys(m); return keys.length > 0 && keys[0].length === 1; }
/**
 * The canonical form of map, from what its root's keys show: a one-level index of more than
 * KM_SPLIT buckets is regrouped; one holding a flat record or a stray key is rebuilt once from its
 * entries; a one- or two-level map is otherwise kept as it is.
 */
function kmBucketed(map) {
  if (!kmIsMap(map)) return {};
  const keys = Object.keys(map);
  if (keys.every(k => k.length === 2 && KM_BUCKET.test(k) && kmIsMap(map[k]))) return keys.length > KM_SPLIT ? kmNest(map) : map;
  if (keys.every(k => k.length === 1 && KM_DIGIT.test(k) && kmIsMap(map[k]))) return map;
  return kmFrom(kmEntries(map));
}
/** A copy of map with pk set to record (canonical form). */
function kmPut(map, pk, record) {
  let m = kmBucketed(map);
  if (!kmTwoLevel(m)) {
    const ab = pk.slice(0, 2);
    if (kmHas(m, ab) || Object.keys(m).length < KM_SPLIT) return { ...m, [ab]: { ...(kmHas(m, ab) ? m[ab] : {}), [pk]: record } };
    m = kmNest(m);
  }
  const a = pk[0], b = pk[1];
  const node = kmHas(m, a) ? m[a] : {};
  return { ...m, [a]: { ...node, [b]: { ...(kmHas(node, b) && kmIsMap(node[b]) ? node[b] : {}), [pk]: record } } };
}
/** A copy of map without pk (canonical form; an emptied bucket or node is dropped). */
function kmDelete(map, pk) {
  const m = kmBucketed(map);
  if (typeof pk !== 'string' || pk.length < 2) return m;
  if (!kmTwoLevel(m)) {
    const ab = pk.slice(0, 2);
    if (!kmHas(m, ab) || !kmHas(m[ab], pk)) return m;
    const bucket = { ...m[ab] };
    delete bucket[pk];
    const out = { ...m };
    if (Object.keys(bucket).length === 0) delete out[ab];
    else out[ab] = bucket;
    return out;
  }
  const a = pk[0], b = pk[1];
  if (!kmHas(m, a) || !kmHas(m[a], b) || !kmIsMap(m[a][b]) || !kmHas(m[a][b], pk)) return m;
  const bucket = { ...m[a][b] };
  delete bucket[pk];
  const node = { ...m[a] };
  const out = { ...m };
  if (Object.keys(bucket).length > 0) { node[b] = bucket; out[a] = node; return out; }
  delete node[b];
  if (Object.keys(node).length === 0) delete out[a];
  else out[a] = node;
  // A bucket went: back to one level once the keys fit in KM_SPLIT buckets.
  let buckets = 0;
  for (const k of Object.keys(out)) buckets += Object.keys(out[k]).length;
  return buckets > KM_SPLIT ? out : kmFlatten(out);
}
/** The canonical map of [pk, record] pairs (a later pair under the same key wins). */
function kmFrom(pairs) {
  const out = {};
  for (const [pk, v] of pairs) {
    const ab = pk.slice(0, 2);
    if (!kmHas(out, ab)) out[ab] = {};
    out[ab][pk] = v;
  }
  return Object.keys(out).length > KM_SPLIT ? kmNest(out) : out;
}
`
