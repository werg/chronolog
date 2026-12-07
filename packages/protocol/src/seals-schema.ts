import { canonicalJson, type JsonValue } from './v2.js'

const SPEC_SEAL_KINDS = new Set(['prop-suite', 'tla-check', 'tla-prove', 'lean-cert', 'external-audit'])
const SPEC_CAS_OR_SALTED_RE = /^(?:cas|salted):sha256-[0-9a-f]{64}$/u
const SPEC_CAS_ONLY_RE = /^cas:sha256-[0-9a-f]{64}$/u
const SIGNING_KEY_HEX = /^[0-9a-f]{3904}$/u

export type SpecSealKind = 'prop-suite' | 'tla-check' | 'tla-prove' | 'lean-cert' | 'external-audit'

export interface NormalizedSpecSeal {
  readonly kind: SpecSealKind
  readonly specRef: string
  readonly engineRef: string
  readonly obligations: readonly string[]
  readonly requireVerifiable: boolean
  readonly governance: 'builders' | 'sealed'
  readonly onRefuted: 'advisory' | 'freeze'
  readonly scope?: Readonly<Record<string, JsonValue>>
  readonly verifierKeys?: readonly string[]
  readonly threshold?: number
  readonly buildEngineRef?: string
}

export interface NormalizedSeals {
  readonly reducers: Readonly<Record<string, true>>
  readonly paths: Readonly<Record<string, Readonly<Record<string, 'frozen' | 'append-only'>>>>
  readonly specs: Readonly<Record<string, Readonly<Record<string, NormalizedSpecSeal>>>>
}

//@ requires true
//@ ensures res === null || (res.obligations.length >= 0 && (res.governance === 'builders' || res.governance === 'sealed'))
export function normalizeSpecSeal(raw: JsonValue | undefined): NormalizedSpecSeal | null {
  if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) return null
  const obj = raw as Readonly<Record<string, JsonValue>>
  if (typeof obj.kind !== 'string' || !SPEC_SEAL_KINDS.has(obj.kind)) return null
  if (typeof obj.specRef !== 'string' || !SPEC_CAS_OR_SALTED_RE.test(obj.specRef)) return null
  if (typeof obj.engineRef !== 'string' || !SPEC_CAS_ONLY_RE.test(obj.engineRef)) return null
  const obligations = Array.isArray(obj.obligations)
    ? [...new Set((obj.obligations as readonly JsonValue[]).filter((x): x is string => typeof x === 'string' && x.length > 0 && x.length <= 256))].sort()
    : []
  const governance: 'builders' | 'sealed' = obj.governance === 'sealed' ? 'sealed' : 'builders'
  const onRefuted: 'advisory' | 'freeze' = obj.onRefuted === 'freeze' ? 'freeze' : 'advisory'
  const requireVerifiable = obj.requireVerifiable === true
  const verifierKeys = Array.isArray(obj.verifierKeys)
    ? [...new Set((obj.verifierKeys as readonly JsonValue[]).filter((k): k is string => typeof k === 'string' && SIGNING_KEY_HEX.test(k)))].sort()
    : undefined
  const threshold = typeof obj.threshold === 'number' && Number.isSafeInteger(obj.threshold) && obj.threshold >= 1 ? obj.threshold : undefined
  const scope = obj.scope !== null && obj.scope !== undefined && typeof obj.scope === 'object' && !Array.isArray(obj.scope)
    ? obj.scope as Readonly<Record<string, JsonValue>>
    : undefined
  const buildEngineRef = typeof obj.buildEngineRef === 'string' && SPEC_CAS_ONLY_RE.test(obj.buildEngineRef) ? obj.buildEngineRef : undefined
  return {
    kind: obj.kind as SpecSealKind,
    specRef: obj.specRef,
    engineRef: obj.engineRef,
    obligations,
    requireVerifiable,
    governance,
    onRefuted,
    ...(scope === undefined ? {} : { scope }),
    ...(verifierKeys === undefined || verifierKeys.length === 0 ? {} : { verifierKeys }),
    ...(threshold === undefined ? {} : { threshold }),
    ...(buildEngineRef === undefined ? {} : { buildEngineRef }),
  }
}

const EMPTY_NORMALIZED_SEALS: NormalizedSeals = Object.freeze({
  reducers: Object.freeze({}),
  paths: Object.freeze({}),
  specs: Object.freeze({}),
})
const normalizedSealsMemo = new WeakMap<object, NormalizedSeals>()

//@ requires true
//@ ensures Object.keys(res.reducers).every(k => res.reducers[k] === true)
export function normalizeSealsState(raw: JsonValue | undefined): NormalizedSeals {
  if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) {
    return EMPTY_NORMALIZED_SEALS
  }
  const hit = normalizedSealsMemo.get(raw)
  if (hit !== undefined) return hit
  const reducers: Record<string, true> = {}
  const paths: Record<string, Record<string, 'frozen' | 'append-only'>> = {}
  const specs: Record<string, Record<string, NormalizedSpecSeal>> = {}
  const obj = raw as Readonly<Record<string, JsonValue>>
  if (obj.reducers && typeof obj.reducers === 'object' && !Array.isArray(obj.reducers)) {
    for (const [k, v] of Object.entries(obj.reducers)) {
      if (v === true && k.length > 0) reducers[k] = true
    }
  }
  if (obj.paths && typeof obj.paths === 'object' && !Array.isArray(obj.paths)) {
    for (const [topic, rules] of Object.entries(obj.paths)) {
      if (!rules || typeof rules !== 'object' || Array.isArray(rules)) continue
      const clean: Record<string, 'frozen' | 'append-only'> = {}
      for (const [p, mode] of Object.entries(rules)) {
        if (p.length > 0 && (mode === 'frozen' || mode === 'append-only')) clean[p] = mode
      }
      if (Object.keys(clean).length > 0) paths[topic] = clean
    }
  }
  if (obj.specs && typeof obj.specs === 'object' && !Array.isArray(obj.specs)) {
    for (const [topic, topicSpecs] of Object.entries(obj.specs)) {
      if (!topicSpecs || typeof topicSpecs !== 'object' || Array.isArray(topicSpecs)) continue
      const clean: Record<string, NormalizedSpecSeal> = {}
      for (const [specId, rawSpec] of Object.entries(topicSpecs)) {
        if (specId.length === 0 || specId.length > 128) continue
        const norm = normalizeSpecSeal(rawSpec)
        if (norm !== null) clean[specId] = norm
      }
      if (Object.keys(clean).length > 0) specs[topic] = clean
    }
  }
  const result: NormalizedSeals = Object.freeze({
    reducers: Object.freeze(reducers),
    paths: Object.freeze(paths),
    specs: Object.freeze(specs),
  })
  if (Object.isFrozen(raw)) normalizedSealsMemo.set(raw, result)
  return result
}

//@ requires true
//@ ensures beforeScope === undefined => res === true
export function checkSpecScopeMonotonicity(
  kind: SpecSealKind,
  beforeScope: Readonly<Record<string, JsonValue>> | undefined,
  afterScope: Readonly<Record<string, JsonValue>> | undefined,
): boolean {
  if (beforeScope === undefined) return true
  if (afterScope === undefined) return false
  if (kind === 'prop-suite') {
    if (Array.isArray(beforeScope.seeds)) {
      if (!Array.isArray(afterScope.seeds)) return false
      const beforeSeeds = beforeScope.seeds as readonly JsonValue[]
      const afterSeeds = afterScope.seeds as readonly JsonValue[]
      const afterSet = new Set(afterSeeds.map(x => canonicalJson(x)))
      if (beforeSeeds.some(s => !afterSet.has(canonicalJson(s)))) return false
    }
    if (typeof beforeScope.runsPerSeed === 'number' && (typeof afterScope.runsPerSeed !== 'number' || afterScope.runsPerSeed < beforeScope.runsPerSeed)) return false
    if (typeof beforeScope.maxSteps === 'number' && (typeof afterScope.maxSteps !== 'number' || afterScope.maxSteps < beforeScope.maxSteps)) return false
    if (typeof beforeScope.exportName === 'string' && afterScope.exportName !== beforeScope.exportName) return false
  } else if (kind === 'tla-check') {
    if (typeof beforeScope.configSha256 === 'string' && afterScope.configSha256 !== beforeScope.configSha256) return false
    if (typeof beforeScope.mainModule === 'string' && afterScope.mainModule !== beforeScope.mainModule) return false
    if (beforeScope.checkDeadlock === true && afterScope.checkDeadlock !== true) return false
    if (
      typeof beforeScope.livenessCheck === 'string' &&
      beforeScope.livenessCheck !== 'off' &&
      (typeof afterScope.livenessCheck !== 'string' || afterScope.livenessCheck === 'off')
    ) return false
  } else if (kind === 'lean-cert') {
    if (typeof beforeScope.contractHash === 'string' && afterScope.contractHash !== beforeScope.contractHash) return false
    if (typeof beforeScope.exportName === 'string' && afterScope.exportName !== beforeScope.exportName) return false
    if (typeof beforeScope.translatorRef === 'string' && afterScope.translatorRef !== beforeScope.translatorRef) return false
    if (Array.isArray(beforeScope.axioms)) {
      if (!Array.isArray(afterScope.axioms)) return false
      const beforeAxioms = beforeScope.axioms as readonly JsonValue[]
      const afterAxioms = afterScope.axioms as readonly JsonValue[]
      const beforeSet = new Set(beforeAxioms.map(x => canonicalJson(x)))
      if (afterAxioms.some(a => !beforeSet.has(canonicalJson(a)))) return false
    }
  }
  return true
}

export function hasFaultedEngine(buildersRaw: JsonValue | undefined, engineRef: string): boolean {
  if (buildersRaw === null || buildersRaw === undefined || typeof buildersRaw !== 'object' || Array.isArray(buildersRaw)) return false
  const faults = (buildersRaw as Readonly<Record<string, JsonValue>>).faults
  if (faults === null || faults === undefined || typeof faults !== 'object' || Array.isArray(faults)) return false
  const entry = (faults as Readonly<Record<string, JsonValue>>)[engineRef]
  if (entry === null || entry === undefined || typeof entry !== 'object' || Array.isArray(entry)) return false
  const challenges = (entry as Readonly<Record<string, JsonValue>>).challenges
  return Array.isArray(challenges) && challenges.length > 0
}

/**
 * Single canonical kernel-enforced `$seals` monotonicity validator (shared across `@chronolog/protocol`,
 * `TopicKernel`, and verification tests).
 */
//@ requires true
//@ ensures res.ok => Object.keys(normalizeSealsState(beforeRaw).reducers).every(t => normalizeSealsState(afterRaw).reducers[t] === true)
export function checkSealsMonotonicity(
  beforeRaw: JsonValue | undefined,
  afterRaw: JsonValue | undefined,
  buildersRaw?: JsonValue,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly detail: string } {
  const before = normalizeSealsState(beforeRaw)
  const after = normalizeSealsState(afterRaw)
  for (const topic of Object.keys(before.reducers)) {
    if (after.reducers[topic] !== true) {
      return { ok: false, code: 'seal:cannot_weaken', detail: `reducer:${topic}` }
    }
  }
  for (const [topic, rules] of Object.entries(before.paths)) {
    const afterRules = after.paths[topic]
    for (const [path, mode] of Object.entries(rules)) {
      const nextMode = afterRules?.[path]
      if (nextMode === undefined || (mode === 'frozen' && nextMode !== 'frozen')) {
        return { ok: false, code: 'seal:cannot_weaken', detail: `${topic}.${path}` }
      }
    }
  }
  for (const [topic, topicSpecs] of Object.entries(before.specs)) {
    const afterSpecs = after.specs[topic]
    for (const [specId, prev] of Object.entries(topicSpecs)) {
      const next = afterSpecs?.[specId]
      if (next === undefined) {
        return { ok: false, code: 'seal:cannot_weaken', detail: `spec:${topic}:${specId}` }
      }
      if (
        prev.kind !== next.kind ||
        prev.specRef !== next.specRef ||
        (prev.requireVerifiable && !next.requireVerifiable) ||
        (prev.onRefuted === 'freeze' && next.onRefuted !== 'freeze') ||
        (prev.governance === 'sealed' && next.governance !== 'sealed') ||
        prev.obligations.some(ob => !next.obligations.includes(ob)) ||
        !checkSpecScopeMonotonicity(prev.kind, prev.scope, next.scope)
      ) {
        return { ok: false, code: 'seal:cannot_weaken', detail: `spec:${topic}:${specId}` }
      }
      if (prev.engineRef !== next.engineRef) {
        if (prev.governance === 'sealed' || !hasFaultedEngine(buildersRaw, prev.engineRef)) {
          return { ok: false, code: 'seal:cannot_weaken', detail: `spec:${topic}:${specId}:engine` }
        }
      }
      if (prev.buildEngineRef !== undefined && prev.buildEngineRef !== next.buildEngineRef) {
        if (next.buildEngineRef === undefined || prev.governance === 'sealed' || !hasFaultedEngine(buildersRaw, prev.buildEngineRef)) {
          return { ok: false, code: 'seal:cannot_weaken', detail: `spec:${topic}:${specId}:buildEngine` }
        }
      }
      if (prev.governance === 'sealed') {
        const prevKeys = JSON.stringify(prev.verifierKeys ?? [])
        const nextKeys = JSON.stringify(next.verifierKeys ?? [])
        if (prevKeys !== nextKeys || (prev.threshold ?? 1) !== (next.threshold ?? 1)) {
          return { ok: false, code: 'seal:cannot_weaken', detail: `spec:${topic}:${specId}:governance` }
        }
      }
    }
  }
  // Constitutional invariant: any `governance: 'sealed'` spec MUST also seal `$builders` and `$seals`
  // reducers so a compromised administrator cannot replace `$builders` to wipe challenges/freezes!
  for (const [topic, topicSpecs] of Object.entries(after.specs)) {
    for (const [specId, spec] of Object.entries(topicSpecs)) {
      if (spec.governance === 'sealed' && (after.reducers.$builders !== true || after.reducers.$seals !== true)) {
        return { ok: false, code: 'seal:cannot_weaken', detail: `spec:${topic}:${specId}:requires_builders_and_seals_sealed` }
      }
    }
  }
  return { ok: true }
}
