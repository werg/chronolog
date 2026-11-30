import {
  checkSpecScopeMonotonicity,
  hasFaultedEngine,
  normalizeSealsState,
  normalizeSpecSeal,
  type JsonValue,
  type NormalizedSpecSeal,
} from '@chronolog/protocol'

export interface SealsCoreContext {
  readonly isAdmin: boolean
  readonly builders?: JsonValue
}

export type SealsCoreResult =
  | { readonly ok: true; readonly state: JsonValue; readonly events: readonly { readonly topic: string; readonly payload: JsonValue }[] }
  | { readonly ok: false; readonly code: string }

function validTopicName(topic: JsonValue | undefined): topic is string {
  return typeof topic === 'string' && topic.length > 0 && topic.length <= 128
}

function validPathName(path: JsonValue | undefined): path is string {
  if (typeof path !== 'string' || path.length === 0 || path.length > 256) return false
  if (path === '*') return true
  return path.split('.').every(seg => seg.length > 0 && seg !== '__proto__' && seg !== 'constructor' && seg !== 'prototype')
}

function validSpecId(specId: JsonValue | undefined): specId is string {
  return typeof specId === 'string' && specId.length > 0 && specId.length <= 128 &&
    specId !== '__proto__' && specId !== 'constructor' && specId !== 'prototype'
}

function applyPathSeal(
  reducers: Record<string, true>,
  paths: Record<string, Record<string, 'frozen' | 'append-only'>>,
  entry: JsonValue | undefined,
): { readonly ok: true } | { readonly ok: false; readonly code: string } {
  if (entry === null || entry === undefined || typeof entry !== 'object' || Array.isArray(entry)) {
    return { ok: false, code: 'invalid_seal' }
  }
  const obj = entry as Readonly<Record<string, JsonValue>>
  const topic = obj.topic
  const path = obj.path
  const mode = obj.mode === undefined ? 'frozen' : obj.mode
  if (!validTopicName(topic) || !validPathName(path) || (mode !== 'frozen' && mode !== 'append-only')) {
    return { ok: false, code: 'invalid_seal' }
  }
  const topicPaths = { ...(paths[topic] ?? {}) }
  if (topicPaths[path] === 'frozen' && mode === 'append-only') {
    return { ok: false, code: 'seal_cannot_weaken' }
  }
  topicPaths[path] = mode
  paths[topic] = topicPaths
  if (obj.allowMutableReducer !== true) {
    reducers[topic] = true
  }
  return { ok: true }
}

function applySpecSeal(
  reducers: Record<string, true>,
  specs: Record<string, Record<string, NormalizedSpecSeal>>,
  entry: JsonValue | undefined,
  ctx: SealsCoreContext,
): { readonly ok: true } | { readonly ok: false; readonly code: string } {
  if (entry === null || entry === undefined || typeof entry !== 'object' || Array.isArray(entry)) {
    return { ok: false, code: 'invalid_seal' }
  }
  const obj = entry as Readonly<Record<string, JsonValue>>
  const topic = obj.topic
  const specId = obj.specId
  if (!validTopicName(topic) || !validSpecId(specId)) return { ok: false, code: 'invalid_seal' }
  if (obj.kind === 'tla-trace') return { ok: false, code: 'seal_trace_not_eligible' }
  const next = normalizeSpecSeal(entry)
  if (next === null) return { ok: false, code: 'invalid_seal' }
  if (next.governance === 'sealed' && (!Array.isArray(next.verifierKeys) || next.verifierKeys.length === 0)) {
    return { ok: false, code: 'sealed_governance_requires_verifier_keys' }
  }
  if (next.governance === 'sealed' && next.threshold !== undefined && next.threshold > (next.verifierKeys?.length ?? 0)) {
    return { ok: false, code: 'invalid_seal' }
  }
  const topicSpecs = { ...(specs[topic] ?? {}) }
  const prev = topicSpecs[specId]
  if (prev !== undefined) {
    if (prev.kind !== next.kind || prev.specRef !== next.specRef) return { ok: false, code: 'seal_cannot_weaken' }
    if (prev.requireVerifiable && !next.requireVerifiable) return { ok: false, code: 'seal_cannot_weaken' }
    if (prev.onRefuted === 'freeze' && next.onRefuted !== 'freeze') return { ok: false, code: 'seal_cannot_weaken' }
    if (prev.governance === 'sealed' && next.governance !== 'sealed') return { ok: false, code: 'seal_cannot_weaken' }
    for (const ob of prev.obligations) {
      if (!next.obligations.includes(ob)) return { ok: false, code: 'seal_cannot_weaken' }
    }
    if (!checkSpecScopeMonotonicity(prev.kind, prev.scope, next.scope)) {
      return { ok: false, code: 'seal_cannot_weaken' }
    }
    if (prev.engineRef !== next.engineRef) {
      if (prev.governance === 'sealed') return { ok: false, code: 'seal_cannot_weaken' }
      if (!hasFaultedEngine(ctx.builders, prev.engineRef)) {
        return { ok: false, code: 'seal_engine_migration_requires_fault' }
      }
    }
    if (prev.buildEngineRef !== undefined && prev.buildEngineRef !== next.buildEngineRef) {
      if (next.buildEngineRef === undefined || prev.governance === 'sealed') {
        return { ok: false, code: 'seal_cannot_weaken' }
      }
      if (!hasFaultedEngine(ctx.builders, prev.buildEngineRef)) {
        return { ok: false, code: 'seal_engine_migration_requires_fault' }
      }
    }
    if (prev.governance === 'sealed') {
      if (
        JSON.stringify(prev.verifierKeys ?? []) !== JSON.stringify(next.verifierKeys ?? []) ||
        (prev.threshold ?? 1) !== (next.threshold ?? 1)
      ) {
        return { ok: false, code: 'seal_cannot_weaken' }
      }
    }
  }
  if (next.governance === 'sealed') {
    reducers.$builders = true
    reducers.$seals = true
  }
  topicSpecs[specId] = next
  specs[topic] = topicSpecs
  return { ok: true }
}

function finalizeSeals(
  reducers: Record<string, true>,
  paths: Record<string, Record<string, 'frozen' | 'append-only'>>,
  specs: Record<string, Record<string, NormalizedSpecSeal>>,
): JsonValue {
  return Object.keys(specs).length > 0
    ? ({ reducers, paths, specs } as unknown as JsonValue)
    : { reducers, paths }
}

/**
 * Pure, strictly-typed TypeScript reference implementation of `chronolog/seals:monotonicSeals.reduce`,
 * sharing normalization and monotonicity predicates directly with `@chronolog/protocol` (`seals-schema.ts`).
 */
//@ requires true
//@ ensures !ctx.isAdmin => (!res.ok && res.code === 'admin_required')
export function reduceMonotonicSealsCore(
  state: JsonValue | undefined,
  payload: JsonValue | undefined,
  ctx: SealsCoreContext,
): SealsCoreResult {
  if (!ctx.isAdmin) return { ok: false, code: 'admin_required' }
  if (payload === null || payload === undefined || typeof payload !== 'object' || Array.isArray(payload)) {
    return { ok: false, code: 'invalid_input' }
  }
  const input = payload as Readonly<Record<string, JsonValue>>
  const cur = normalizeSealsState(state)
  const reducers: Record<string, true> = { ...cur.reducers }
  const paths: Record<string, Record<string, 'frozen' | 'append-only'>> = {}
  for (const [k, v] of Object.entries(cur.paths)) paths[k] = { ...v }
  const specs: Record<string, Record<string, NormalizedSpecSeal>> = {}
  for (const [k, v] of Object.entries(cur.specs)) specs[k] = { ...v }

  if (input.action === 'sealReducer') {
    const list: readonly JsonValue[] = Array.isArray(input.topics) ? (input.topics as readonly JsonValue[]) : (typeof input.topic === 'string' ? [input.topic] : [])
    if (list.length === 0) return { ok: false, code: 'invalid_seal' }
    for (const t of list) {
      if (!validTopicName(t)) return { ok: false, code: 'invalid_seal' }
      reducers[t] = true
    }
    return {
      ok: true,
      state: finalizeSeals(reducers, paths, specs),
      events: [{ topic: '$seals.updated', payload: { reducers: list } }],
    }
  }
  if (input.action === 'sealPath') {
    const res = applyPathSeal(reducers, paths, input)
    if (!res.ok) return res
    return {
      ok: true,
      state: finalizeSeals(reducers, paths, specs),
      events: [{ topic: '$seals.updated', payload: { topic: input.topic ?? null, path: input.path ?? null, mode: input.mode || 'frozen' } }],
    }
  }
  if (input.action === 'sealSpec') {
    const res = applySpecSeal(reducers, specs, input, ctx)
    if (!res.ok) return res
    return {
      ok: true,
      state: finalizeSeals(reducers, paths, specs),
      events: [{ topic: '$seals.updated', payload: { topic: input.topic ?? null, specId: input.specId ?? null, kind: input.kind ?? null } }],
    }
  }
  if (input.action === 'seal') {
    const rList: readonly JsonValue[] = Array.isArray(input.reducers) ? (input.reducers as readonly JsonValue[]) : []
    const pList: readonly JsonValue[] = Array.isArray(input.paths) ? (input.paths as readonly JsonValue[]) : []
    const sList: readonly JsonValue[] = Array.isArray(input.specs) ? (input.specs as readonly JsonValue[]) : []
    if (rList.length === 0 && pList.length === 0 && sList.length === 0) return { ok: false, code: 'invalid_seal' }
    for (const t of rList) {
      if (!validTopicName(t)) return { ok: false, code: 'invalid_seal' }
      reducers[t] = true
    }
    for (const p of pList) {
      const res = applyPathSeal(reducers, paths, p)
      if (!res.ok) return res
    }
    for (const s of sList) {
      const res = applySpecSeal(reducers, specs, s, ctx)
      if (!res.ok) return res
    }
    return {
      ok: true,
      state: finalizeSeals(reducers, paths, specs),
      events: [{ topic: '$seals.updated', payload: { reducerCount: rList.length, pathCount: pList.length, ...(sList.length > 0 ? { specCount: sList.length } : {}) } }],
    }
  }
  return { ok: false, code: 'unknown_action' }
}
