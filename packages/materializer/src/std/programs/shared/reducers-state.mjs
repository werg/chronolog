/**
 * The `$reducers` update rule shared by `chronolog/admission:adminOnlyReducers` and
 * `chronolog/builders:attestedReducers`. The JS below is spliced into both module sources (one
 * definition, no extra module load); each module decides who may make which change and then calls
 * `reducersUpdate`.
 *
 * Input: `{ imports?, topics?, unmetered?: { add?, remove? }, quarantine?, verifierFuel? }`. `imports` and
 * `topics` entries set a value, or delete it with `null`. `unmetered` adds or removes module hashes
 * on the allowlist of code that may run unmetered; `quarantine` (an op id or a list of them) records
 * ops the kernel must not evaluate (outcome `quarantined`); `verifierFuel` sets (or, with `null`,
 * clears) the verifier binding's fuel policy. Lists stay strictly ascending, and an
 * empty list is omitted, so the shape is a function of the sets.
 *
 * A state without `fuelPolicy`, `unmetered` or `quarantined`, updated with only `imports` and
 * `topics`, yields exactly the `{ runtime, imports, topics }` object earlier modules wrote.
 */
export const RS_CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
export const RS_OP_ID = /^[0-9a-f]{64}$/;
export const RS_MAX_UNMETERED = 1024;
export const RS_MAX_QUARANTINED = 4096;
export function rsList(v) { return Array.isArray(v) ? v : []; }
export function rsSortedSet(list) { return Array.from(new Set(list)).sort(); }
/** True when the update input changes the fuel policy, the allowlist or the quarantine list. */
export function reducersPolicyChange(state, input) {
  if (input.unmetered !== undefined || input.quarantine !== undefined || input.verifierFuel !== undefined) return true;
  if (!input.topics || typeof input.topics !== 'object') return false;
  const topics = state && state.topics && typeof state.topics === 'object' ? state.topics : {};
  for (const [name, binding] of Object.entries(input.topics)) {
    const prev = Object.prototype.hasOwnProperty.call(topics, name) ? topics[name] : null;
    const before = prev && typeof prev === 'object' && prev.fuel !== undefined ? JSON.stringify(prev.fuel) : null;
    const after = binding && typeof binding === 'object' && binding.fuel !== undefined ? JSON.stringify(binding.fuel) : null;
    if (before !== after) return true;
  }
  return false;
}
/** The next $reducers state, or a rejection. */
export function reducersUpdate(state, input) {
  const next = {
    runtime: state.runtime,
    imports: { ...(state.imports || {}) },
    topics: { ...(state.topics || {}) },
  };
  if (state.fuelPolicy !== undefined) next.fuelPolicy = state.fuelPolicy;
  if (input.imports && typeof input.imports === 'object') {
    for (const [k, v] of Object.entries(input.imports)) {
      if (v === null) delete next.imports[k];
      else next.imports[k] = v;
    }
  }
  if (input.topics && typeof input.topics === 'object') {
    for (const [k, v] of Object.entries(input.topics)) {
      if (v === null) delete next.topics[k];
      else next.topics[k] = v;
    }
  }
  let unmetered = rsList(state.unmetered);
  if (input.unmetered !== undefined) {
    const u = input.unmetered;
    if (!u || typeof u !== 'object' || Array.isArray(u)) return { ok: false, code: 'invalid_unmetered' };
    const add = rsList(u.add), remove = rsList(u.remove);
    if (!add.concat(remove).every(r => typeof r === 'string' && RS_CAS_REF.test(r))) return { ok: false, code: 'invalid_unmetered' };
    const removed = new Set(remove);
    unmetered = rsSortedSet(unmetered.concat(add).filter(r => !removed.has(r)));
    if (unmetered.length > RS_MAX_UNMETERED) return { ok: false, code: 'unmetered_limit' };
  }
  if (unmetered.length > 0) next.unmetered = unmetered;
  let quarantined = rsList(state.quarantined);
  const newlyQuarantined = [];
  if (input.quarantine !== undefined) {
    const ids = Array.isArray(input.quarantine) ? input.quarantine : [input.quarantine];
    if (ids.length === 0 || !ids.every(id => typeof id === 'string' && RS_OP_ID.test(id))) return { ok: false, code: 'invalid_quarantine' };
    const known = new Set(quarantined);
    for (const id of ids) if (!known.has(id)) { known.add(id); newlyQuarantined.push(id); }
    quarantined = rsSortedSet(quarantined.concat(ids));
    if (quarantined.length > RS_MAX_QUARANTINED) return { ok: false, code: 'quarantine_limit' };
  }
  if (quarantined.length > 0) next.quarantined = quarantined;
  let verifierFuel = state.verifierFuel;
  if (input.verifierFuel !== undefined) {
    const f = input.verifierFuel;
    const valid = f === null || f === 'inherit' ||
      (f && typeof f === 'object' && !Array.isArray(f) && ((f.mode === 'unmetered' && Object.keys(f).length === 1) ||
        (f.mode === 'metered' && Object.keys(f).length === 2 && Number.isSafeInteger(f.max) && f.max > 0)));
    if (!valid) return { ok: false, code: 'invalid_verifier_fuel' };
    verifierFuel = f === null ? undefined : f;
  }
  if (verifierFuel !== undefined) next.verifierFuel = verifierFuel;
  return { ok: true, state: next, quarantined: rsSortedSet(newlyQuarantined) };
}
