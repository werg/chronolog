/**
 * Built-in `chronolog/seals` standard module.
 *
 * Plain-data monotonic immutability controller for `$seals`:
 * - `reducers[topic] = true`: pins the topic's resolved reducer binding & CAS hash forever.
 * - `paths[topic][dotPath] = 'frozen' | 'append-only'`: locks a JSON subtree forever.
 * - `specs[topic][specId]`: monotonic specification seal (Chronolog's native spec ratchet):
 *   pins `{ kind, specRef, engineRef, obligations, scope?, requireVerifiable, governance, onRefuted, verifierKeys?, threshold? }`
 *   so reducers may still be upgraded only while continuing to satisfy sealed invariants.
 *   Monotonicity: never removed or weakened (`obligations` append-only; `requireVerifiable`: false->true;
 *   `onRefuted`: 'advisory'->'freeze'; `governance`: 'builders'->'sealed'; `engineRef` immutable under
 *   `'sealed'`, or under `'builders'` migratable only after a non-empty faulted challenge on the old engine).
 * - By default, sealing any path on topic `T` ALSO seals `reducers[T]` (preventing
 *   leaky data locks via reducer swap) unless `allowMutableReducer: true` is explicit.
 * - Monotonicity (no removal or weakening) and enforcement are guaranteed by TopicKernel itself.
 * - On private logs `$seals.paths` may only name `$*` control topics (the kernel rejects anything
 *   else), so public state never names private paths. Public `$seals.specs` gates public `$reducers`
 *   transitions identically on blind hosts and full replicas.
 *
 * `privateSeals` is the private-partition counterpart: bound to the encrypted topic
 * `chronolog.seals.<group>` of key group `<group>` (`$reducers.topics[...].group`), it holds
 * `paths` for that group's topics only (never `specs` or `reducers`, preserving blind-host parity).
 */
export const STD_SEALS_SOURCE = `
const SPEC_CAS_OR_SALTED = /^(?:cas|salted):sha256-[0-9a-f]{64}$/;
const SPEC_CAS_ONLY = /^cas:sha256-[0-9a-f]{64}$/;
const SIGNING_KEY_HEX = /^[0-9a-f]{3904}$/;
const SPEC_KINDS = ['prop-suite', 'tla-check', 'tla-prove', 'lean-cert', 'external-audit'];

function normalizeSpecEntry(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (typeof raw.kind !== 'string' || !SPEC_KINDS.includes(raw.kind)) return null;
  if (typeof raw.specRef !== 'string' || !SPEC_CAS_OR_SALTED.test(raw.specRef)) return null;
  if (typeof raw.engineRef !== 'string' || !SPEC_CAS_ONLY.test(raw.engineRef)) return null;
  const obligations = Array.isArray(raw.obligations)
    ? Array.from(new Set(raw.obligations.filter(x => typeof x === 'string' && x.length > 0 && x.length <= 256))).sort()
    : [];
  const governance = raw.governance === 'sealed' ? 'sealed' : 'builders';
  const onRefuted = raw.onRefuted === 'freeze' ? 'freeze' : 'advisory';
  const requireVerifiable = raw.requireVerifiable === true;
  const out = {
    kind: raw.kind,
    specRef: raw.specRef,
    engineRef: raw.engineRef,
    obligations,
    requireVerifiable,
    governance,
    onRefuted,
  };
  if (raw.scope && typeof raw.scope === 'object' && !Array.isArray(raw.scope)) {
    out.scope = raw.scope;
  }
  if (Array.isArray(raw.verifierKeys)) {
    const keys = Array.from(new Set(raw.verifierKeys.filter(k => typeof k === 'string' && SIGNING_KEY_HEX.test(k)))).sort();
    if (keys.length > 0) out.verifierKeys = keys;
  }
  if (typeof raw.threshold === 'number' && Number.isSafeInteger(raw.threshold) && raw.threshold >= 1) {
    out.threshold = raw.threshold;
  }
  if (typeof raw.buildEngineRef === 'string' && SPEC_CAS_ONLY.test(raw.buildEngineRef)) {
    out.buildEngineRef = raw.buildEngineRef;
  }
  return out;
}

function normalizeSeals(state) {
  const s = state && typeof state === 'object' && !Array.isArray(state) ? state : {};
  const reducers = {};
  if (s.reducers && typeof s.reducers === 'object' && !Array.isArray(s.reducers)) {
    for (const [k, v] of Object.entries(s.reducers)) {
      if (v === true && typeof k === 'string' && k.length > 0) reducers[k] = true;
    }
  }
  const paths = {};
  if (s.paths && typeof s.paths === 'object' && !Array.isArray(s.paths)) {
    for (const [topic, rules] of Object.entries(s.paths)) {
      if (!rules || typeof rules !== 'object' || Array.isArray(rules)) continue;
      const clean = {};
      for (const [p, mode] of Object.entries(rules)) {
        if (typeof p === 'string' && p.length > 0 && (mode === 'frozen' || mode === 'append-only')) {
          clean[p] = mode;
        }
      }
      if (Object.keys(clean).length > 0) paths[topic] = clean;
    }
  }
  const specs = {};
  if (s.specs && typeof s.specs === 'object' && !Array.isArray(s.specs)) {
    for (const [topic, topicSpecs] of Object.entries(s.specs)) {
      if (!topicSpecs || typeof topicSpecs !== 'object' || Array.isArray(topicSpecs)) continue;
      const clean = {};
      for (const [specId, rawSpec] of Object.entries(topicSpecs)) {
        if (typeof specId !== 'string' || specId.length === 0 || specId.length > 128) continue;
        if (specId === '__proto__' || specId === 'constructor' || specId === 'prototype') continue;
        const norm = normalizeSpecEntry(rawSpec);
        if (norm !== null) clean[specId] = norm;
      }
      if (Object.keys(clean).length > 0) specs[topic] = clean;
    }
  }
  return Object.keys(specs).length > 0 ? { reducers, paths, specs } : { reducers, paths };
}

function validTopicName(topic) {
  return typeof topic === 'string' && topic.length > 0 && topic.length <= 128;
}

function validPathName(path) {
  if (typeof path !== 'string' || path.length === 0 || path.length > 256) return false;
  if (path === '*') return true;
  return path.split('.').every(seg => seg.length > 0 && seg !== '__proto__' && seg !== 'constructor' && seg !== 'prototype');
}

function validSpecId(specId) {
  return typeof specId === 'string' && specId.length > 0 && specId.length <= 128 &&
    specId !== '__proto__' && specId !== 'constructor' && specId !== 'prototype';
}

function applyPathSeal(reducers, paths, entry) {
  if (!entry || typeof entry !== 'object') return { ok: false, code: 'invalid_seal' };
  const topic = entry.topic;
  const path = entry.path;
  const mode = entry.mode === undefined ? 'frozen' : entry.mode;
  if (!validTopicName(topic) || !validPathName(path) || (mode !== 'frozen' && mode !== 'append-only')) {
    return { ok: false, code: 'invalid_seal' };
  }
  const topicPaths = { ...(paths[topic] || {}) };
  if (topicPaths[path] === 'frozen' && mode === 'append-only') {
    return { ok: false, code: 'seal_cannot_weaken' };
  }
  topicPaths[path] = mode;
  paths[topic] = topicPaths;
  if (entry.allowMutableReducer !== true) {
    reducers[topic] = true;
  }
  return { ok: true };
}

function applySpecSeal(reducers, specs, entry, ctx) {
  if (!entry || typeof entry !== 'object') return { ok: false, code: 'invalid_seal' };
  const topic = entry.topic;
  const specId = entry.specId;
  if (!validTopicName(topic) || !validSpecId(specId)) return { ok: false, code: 'invalid_seal' };
  if (entry.kind === 'tla-trace') return { ok: false, code: 'seal_trace_not_eligible' };
  const next = normalizeSpecEntry(entry);
  if (next === null) return { ok: false, code: 'invalid_seal' };
  if (next.governance === 'sealed' && (!Array.isArray(next.verifierKeys) || next.verifierKeys.length === 0)) {
    return { ok: false, code: 'sealed_governance_requires_verifier_keys' };
  }
  if (next.governance === 'sealed' && next.threshold !== undefined && next.threshold > next.verifierKeys.length) {
    return { ok: false, code: 'invalid_seal' };
  }
  const topicSpecs = { ...(specs[topic] || {}) };
  const prev = topicSpecs[specId];
  if (prev !== undefined) {
    if (prev.kind !== next.kind || prev.specRef !== next.specRef) {
      return { ok: false, code: 'seal_cannot_weaken' };
    }
    if (prev.requireVerifiable && !next.requireVerifiable) {
      return { ok: false, code: 'seal_cannot_weaken' };
    }
    if (prev.onRefuted === 'freeze' && next.onRefuted !== 'freeze') {
      return { ok: false, code: 'seal_cannot_weaken' };
    }
    if (prev.governance === 'sealed' && next.governance !== 'sealed') {
      return { ok: false, code: 'seal_cannot_weaken' };
    }
    for (const ob of prev.obligations) {
      if (!next.obligations.includes(ob)) return { ok: false, code: 'seal_cannot_weaken' };
    }
    if (prev.scope !== undefined) {
      const ns = next.scope;
      if (!ns || typeof ns !== 'object' || Array.isArray(ns)) return { ok: false, code: 'seal_cannot_weaken' };
      if (prev.kind === 'prop-suite') {
        if (Array.isArray(prev.scope.seeds)) {
          if (!Array.isArray(ns.seeds)) return { ok: false, code: 'seal_cannot_weaken' };
          const nSet = new Set(ns.seeds.map(x => JSON.stringify(x)));
          if (prev.scope.seeds.some(s => !nSet.has(JSON.stringify(s)))) return { ok: false, code: 'seal_cannot_weaken' };
        }
        if (typeof prev.scope.runsPerSeed === 'number' && (typeof ns.runsPerSeed !== 'number' || ns.runsPerSeed < prev.scope.runsPerSeed)) return { ok: false, code: 'seal_cannot_weaken' };
        if (typeof prev.scope.maxSteps === 'number' && (typeof ns.maxSteps !== 'number' || ns.maxSteps < prev.scope.maxSteps)) return { ok: false, code: 'seal_cannot_weaken' };
        if (typeof prev.scope.exportName === 'string' && ns.exportName !== prev.scope.exportName) return { ok: false, code: 'seal_cannot_weaken' };
      } else if (prev.kind === 'tla-check') {
        if (typeof prev.scope.configSha256 === 'string' && ns.configSha256 !== prev.scope.configSha256) return { ok: false, code: 'seal_cannot_weaken' };
        if (typeof prev.scope.mainModule === 'string' && ns.mainModule !== prev.scope.mainModule) return { ok: false, code: 'seal_cannot_weaken' };
        if (prev.scope.checkDeadlock === true && ns.checkDeadlock !== true) return { ok: false, code: 'seal_cannot_weaken' };
        if (typeof prev.scope.livenessCheck === 'string' && prev.scope.livenessCheck !== 'off' && (typeof ns.livenessCheck !== 'string' || ns.livenessCheck === 'off')) return { ok: false, code: 'seal_cannot_weaken' };
      } else if (prev.kind === 'lean-cert') {
        if (typeof prev.scope.contractHash === 'string' && ns.contractHash !== prev.scope.contractHash) return { ok: false, code: 'seal_cannot_weaken' };
        if (typeof prev.scope.exportName === 'string' && ns.exportName !== prev.scope.exportName) return { ok: false, code: 'seal_cannot_weaken' };
        if (typeof prev.scope.translatorRef === 'string' && ns.translatorRef !== prev.scope.translatorRef) return { ok: false, code: 'seal_cannot_weaken' };
        if (Array.isArray(prev.scope.axioms)) {
          if (!Array.isArray(ns.axioms)) return { ok: false, code: 'seal_cannot_weaken' };
          const pSet = new Set(prev.scope.axioms.map(x => JSON.stringify(x)));
          if (ns.axioms.some(a => !pSet.has(JSON.stringify(a)))) return { ok: false, code: 'seal_cannot_weaken' };
        }
      }
    }
    if (prev.engineRef !== next.engineRef) {
      if (prev.governance === 'sealed') return { ok: false, code: 'seal_cannot_weaken' };
      const builders = ctx.topic('$builders');
      const faultEntry = builders && builders.faults && builders.faults[prev.engineRef];
      if (!faultEntry || !Array.isArray(faultEntry.challenges) || faultEntry.challenges.length === 0) {
        return { ok: false, code: 'seal_engine_migration_requires_fault' };
      }
    }
    if (prev.buildEngineRef !== undefined && prev.buildEngineRef !== next.buildEngineRef) {
      if (next.buildEngineRef === undefined || prev.governance === 'sealed') return { ok: false, code: 'seal_cannot_weaken' };
      const builders = ctx.topic('$builders');
      const faultEntry = builders && builders.faults && builders.faults[prev.buildEngineRef];
      if (!faultEntry || !Array.isArray(faultEntry.challenges) || faultEntry.challenges.length === 0) {
        return { ok: false, code: 'seal_engine_migration_requires_fault' };
      }
    }
    if (prev.governance === 'sealed') {
      if (JSON.stringify(prev.verifierKeys || []) !== JSON.stringify(next.verifierKeys || []) ||
          (prev.threshold || 1) !== (next.threshold || 1)) {
        return { ok: false, code: 'seal_cannot_weaken' };
      }
    }
  }
  if (next.governance === 'sealed') {
    reducers['$builders'] = true;
    reducers['$seals'] = true;
  }
  topicSpecs[specId] = next;
  specs[topic] = topicSpecs;
  return { ok: true };
}

function finalizeSealsState(reducers, paths, specs) {
  return Object.keys(specs).length > 0 ? { reducers, paths, specs } : { reducers, paths };
}

export const monotonicSeals = {
  reduce(state, tx, ctx) {
    if (!ctx.can('administrator')) return { ok: false, code: 'admin_required' };
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      return { ok: false, code: 'invalid_input' };
    }
    const cur = normalizeSeals(state);
    const reducers = { ...cur.reducers };
    const paths = { ...cur.paths };
    const specs = { ...(cur.specs || {}) };

    if (input.action === 'sealReducer') {
      const list = Array.isArray(input.topics) ? input.topics : (typeof input.topic === 'string' ? [input.topic] : []);
      if (list.length === 0) return { ok: false, code: 'invalid_seal' };
      for (const t of list) {
        if (!validTopicName(t)) return { ok: false, code: 'invalid_seal' };
        reducers[t] = true;
      }
      return {
        ok: true,
        state: finalizeSealsState(reducers, paths, specs),
        events: [{ topic: '$seals.updated', payload: { reducers: list } }],
      };
    }

    if (input.action === 'sealPath') {
      const res = applyPathSeal(reducers, paths, input);
      if (!res.ok) return res;
      return {
        ok: true,
        state: finalizeSealsState(reducers, paths, specs),
        events: [{ topic: '$seals.updated', payload: { topic: input.topic, path: input.path, mode: input.mode || 'frozen' } }],
      };
    }

    if (input.action === 'sealSpec') {
      const res = applySpecSeal(reducers, specs, input, ctx);
      if (!res.ok) return res;
      return {
        ok: true,
        state: finalizeSealsState(reducers, paths, specs),
        events: [{ topic: '$seals.updated', payload: { topic: input.topic, specId: input.specId, kind: input.kind } }],
      };
    }

    if (input.action === 'seal') {
      const rList = Array.isArray(input.reducers) ? input.reducers : [];
      const pList = Array.isArray(input.paths) ? input.paths : [];
      const sList = Array.isArray(input.specs) ? input.specs : [];
      if (rList.length === 0 && pList.length === 0 && sList.length === 0) return { ok: false, code: 'invalid_seal' };
      for (const t of rList) {
        if (!validTopicName(t)) return { ok: false, code: 'invalid_seal' };
        reducers[t] = true;
      }
      for (const p of pList) {
        const res = applyPathSeal(reducers, paths, p);
        if (!res.ok) return res;
      }
      for (const s of sList) {
        const res = applySpecSeal(reducers, specs, s, ctx);
        if (!res.ok) return res;
      }
      return {
        ok: true,
        state: finalizeSealsState(reducers, paths, specs),
        events: [{ topic: '$seals.updated', payload: { reducerCount: rList.length, pathCount: pList.length, ...(sList.length > 0 ? { specCount: sList.length } : {}) } }],
      };
    }

    return { ok: false, code: 'unknown_action' };
  },

  query(state, input) {
    const cur = normalizeSeals(state);
    if (input && typeof input === 'object' && typeof input.topic === 'string') {
      const reducerSealed = cur.reducers[input.topic] === true;
      const topicPaths = cur.paths[input.topic] || {};
      const topicSpecs = (cur.specs && cur.specs[input.topic]) || {};
      if (typeof input.specId === 'string') {
        return {
          topic: input.topic,
          specId: input.specId,
          spec: topicSpecs[input.specId] || null,
        };
      }
      if (typeof input.path === 'string') {
        return {
          topic: input.topic,
          path: input.path,
          reducerSealed,
          mode: topicPaths[input.path] || topicPaths['*'] || null,
        };
      }
      return Object.keys(topicSpecs).length > 0
        ? { topic: input.topic, reducerSealed, paths: topicPaths, specs: topicSpecs }
        : { topic: input.topic, reducerSealed, paths: topicPaths };
    }
    return cur;
  },
};

export const privateSeals = {
  reduce(state, tx, ctx) {
    if (!ctx.can('administrator')) return { ok: false, code: 'admin_required' };
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'invalid_input' };
    const cur = normalizeSeals(state);
    const reducers = { ...cur.reducers };
    const paths = { ...cur.paths };
    if (input.action === 'sealReducer') {
      if (!validTopicName(input.topic)) return { ok: false, code: 'invalid_seal' };
      reducers[input.topic] = true;
      const next = Object.keys(reducers).length > 0 ? { reducers, paths } : { paths };
      return { ok: true, state: next, events: [{ topic: 'seals.updated', payload: { reducerCount: 1, pathCount: 0 } }] };
    }
    if (input.action === 'sealPath') {
      const res = applyPathSeal(reducers, paths, { ...input, allowMutableReducer: input.allowMutableReducer !== false });
      if (!res.ok) return res;
      const next = Object.keys(reducers).length > 0 ? { reducers, paths } : { paths };
      return { ok: true, state: next, events: [{ topic: 'seals.updated', payload: { pathCount: 1 } }] };
    }
    if (input.action === 'seal') {
      const rList = Array.isArray(input.reducers) ? input.reducers : [];
      const pList = Array.isArray(input.paths) ? input.paths : [];
      if (rList.length === 0 && pList.length === 0) return { ok: false, code: 'invalid_seal' };
      for (const t of rList) {
        if (!validTopicName(t)) return { ok: false, code: 'invalid_seal' };
        reducers[t] = true;
      }
      for (const p of pList) {
        const res = applyPathSeal(reducers, paths, { ...p, allowMutableReducer: p && p.allowMutableReducer !== false });
        if (!res.ok) return res;
      }
      const next = Object.keys(reducers).length > 0 ? { reducers, paths } : { paths };
      return { ok: true, state: next, events: [{ topic: 'seals.updated', payload: { ...(rList.length > 0 ? { reducerCount: rList.length } : {}), pathCount: pList.length } }] };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state, input) {
    const cur = normalizeSeals(state);
    if (input && typeof input === 'object' && typeof input.topic === 'string') {
      const reducerSealed = cur.reducers[input.topic] === true;
      const topicPaths = cur.paths[input.topic] || {};
      if (typeof input.path === 'string') {
        return Object.keys(cur.reducers).length > 0
          ? { topic: input.topic, path: input.path, reducerSealed, mode: topicPaths[input.path] || topicPaths['*'] || null }
          : { topic: input.topic, path: input.path, mode: topicPaths[input.path] || topicPaths['*'] || null };
      }
      return Object.keys(cur.reducers).length > 0
        ? { topic: input.topic, reducerSealed, paths: topicPaths }
        : { topic: input.topic, paths: topicPaths };
    }
    return Object.keys(cur.reducers).length > 0 ? { reducers: cur.reducers, paths: cur.paths } : { paths: cur.paths };
  },
};

export default monotonicSeals;
`.trimStart()
