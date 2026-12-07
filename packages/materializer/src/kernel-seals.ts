import {
  assertValidPrivateReducersConfig,
  assertValidReducersConfig,
  checkSpecScopeMonotonicity,
  CONTROL_FAMILIES,
  controlFamilyTopic,
  isControlTopic,
  isSigningPublicKeyHex,
  normalizeSealsState,
  privateControlFamilyBinding,
  type JsonValue,
  type NormalizedSpecSeal,
  type ReducersConfig,
} from '@chronolog/protocol'
import type { VerifyResultNode } from '@chronolog/records'
import { resolvedModuleRef } from './fuel-policy.js'
import { jsonDigest } from './json-tree.js'
import { isBuiltinOnlyStandardModule, STANDARD_MODULE_IMPORTS, STANDARD_MODULE_SOURCES } from './std-modules.js'

type TopicBindingConfig = ReducersConfig['topics'][string]

/** Canonical identity of a value: its Merkle content hash, memoized per container (O(new containers)). */
export function canonicalValueTag(val: JsonValue | undefined): string {
  if (val === undefined) return 'U'
  return `V:${jsonDigest(val).hash}`
}

const reducersConfigs = new WeakMap<object, { readonly config: ReducersConfig } | { readonly error: unknown }>()

/**
 * `assertValidReducersConfig`, memoized per `$reducers` state object (kernel topic states are
 * immutable, so one validation serves every op until `$reducers` itself changes).
 */
export function reducersConfigOf(raw: JsonValue | undefined): ReducersConfig {
  if (raw === null || typeof raw !== 'object') return assertValidReducersConfig(raw)
  let memo = reducersConfigs.get(raw)
  if (memo === undefined) {
    try { memo = { config: assertValidReducersConfig(raw) } } catch (error) { memo = { error } }
    reducersConfigs.set(raw, memo)
  }
  if ('error' in memo) throw memo.error
  return memo.config
}

/**
 * Resolve the effective `ReducersConfig` for an operation or query in `group` (`null` for public
 * control ops). On private logs, encrypted partitions merge public `$reducers` with the group's
 * encrypted `chronolog.reducers.<group>` topic and provide implicit bindings for
 * `chronolog.reducers.<group>` and `chronolog.seals.<group>` so private topics never leak into
 * public `$reducers`.
 */
const effectiveReducersMemo = new WeakMap<object, Map<string, { readonly priv: JsonValue | undefined; readonly config: ReducersConfig }>>()

export function effectiveReducersConfigOf(
  topics: Readonly<Record<string, JsonValue>>,
  group: string | null,
  privateLog: boolean,
): ReducersConfig {
  const pub = reducersConfigOf(topics.$reducers)
  if (!privateLog || group === null) return pub
  const privTopic = controlFamilyTopic('reducers', group)
  const privRaw = Object.hasOwn(topics, privTopic) ? topics[privTopic] : undefined
  const pubKey = topics.$reducers as object
  let byGroup = effectiveReducersMemo.get(pubKey)
  const cached = byGroup?.get(group)
  if (cached !== undefined && cached.priv === privRaw) return cached.config
  const priv = privRaw !== undefined && privRaw !== null
    ? assertValidPrivateReducersConfig(privRaw, pub.imports, group)
    : null
  // Public entries win: a group's private import map only adds specifiers. Were it to shadow one,
  // a public (possibly `$seals`-pinned) topic bound to that specifier would run other code for the
  // group's encrypted ops than public `$reducers` (and every seal check) names.
  const mergedImports: Record<string, string> = priv !== null ? { ...priv.imports, ...pub.imports } : { ...pub.imports }
  const mergedTopics: Record<string, TopicBindingConfig> = { ...pub.topics }
  if (priv !== null) {
    for (const [name, binding] of Object.entries(priv.topics)) {
      if (!Object.hasOwn(pub.topics, name)) mergedTopics[name] = binding
    }
  }
  for (const family of CONTROL_FAMILIES) {
    const topic = controlFamilyTopic(family, group)
    if (Object.hasOwn(mergedTopics, topic)) continue
    const binding = privateControlFamilyBinding(family, group, pub.imports)
    if (binding !== null) mergedTopics[topic] = binding
  }
  const unmetered = priv?.unmetered !== undefined
    ? [...new Set([...(pub.unmetered ?? []), ...priv.unmetered])].sort()
    : pub.unmetered
  const quarantined = priv?.quarantined !== undefined
    ? [...new Set([...(pub.quarantined ?? []), ...priv.quarantined])].sort()
    : pub.quarantined
  const config: ReducersConfig = {
    runtime: pub.runtime,
    imports: mergedImports,
    topics: mergedTopics,
    ...(pub.fuelPolicy !== undefined || priv?.fuelPolicy !== undefined ? { fuelPolicy: priv?.fuelPolicy ?? pub.fuelPolicy! } : {}),
    ...(unmetered !== undefined && unmetered.length > 0 ? { unmetered } : {}),
    ...(quarantined !== undefined && quarantined.length > 0 ? { quarantined } : {}),
    ...(pub.verifierFuel !== undefined ? { verifierFuel: pub.verifierFuel } : {}),
  }
  if (byGroup === undefined) {
    byGroup = new Map()
    effectiveReducersMemo.set(pubKey, byGroup)
  }
  byGroup.set(group, { priv: privRaw, config })
  return config
}

export function readTopicPath(root: JsonValue | undefined, path: string): JsonValue | undefined {
  if (path === '*' || path === '') return root
  let cur: JsonValue | undefined = root
  for (const seg of path.split('.')) {
    if (cur === null || cur === undefined || typeof cur !== 'object' || Array.isArray(cur)) return undefined
    const rec = cur as Readonly<Record<string, JsonValue>>
    if (!Object.hasOwn(rec, seg)) return undefined
    cur = rec[seg]
  }
  return cur
}

/** A seal on $builders.topicPolicies also pins the defaults its existing entries inherit. */
function changedSealedUpgradePolicy(before: JsonValue | undefined, after: JsonValue | undefined): string | null {
  const prev = readTopicPath(before, 'topicPolicies')
  if (prev === null || typeof prev !== 'object' || Array.isArray(prev)) return null
  const next = readTopicPath(after, 'topicPolicies')
  if (Object.hasOwn(prev, '*') && next !== null && typeof next === 'object' && !Array.isArray(next)) {
    const shadowed = Object.keys(next).find(topic => !Object.hasOwn(prev, topic))
    if (shadowed !== undefined) return `topicPolicies.${shadowed}`
  }
  const defaults = [
    ['authorities', 'builders', []],
    ['auditors', 'auditors', []],
    ['threshold', 'threshold', 1],
    ['requireAudit', 'requireAudit', false],
    ['requireMountApproval', 'requireMountApproval', null],
    ['requireVerifiable', 'requireVerifiable.reducers', false],
  ] as const
  for (const [field, path, fallback] of defaults) {
    const priorValue = readTopicPath(before, path) ?? fallback
    const nextValue = readTopicPath(after, path) ?? fallback
    if (canonicalValueTag(priorValue) === canonicalValueTag(nextValue)) continue
    for (const policy of Object.values(prev)) {
      if (policy !== null && typeof policy === 'object' && !Array.isArray(policy) &&
          readTopicPath(policy, 'allowAdminBypass') !== true && !Object.hasOwn(policy, field)) return path
    }
  }
  return null
}

/**
 * Deterministic identity of a topic's reducer binding, used by `$seals.reducers` pinning and the
 * `$admission.verify` presence memo. It is a pure function of `$reducers` (never of local CAS
 * contents): the binding's module reference, export and config plus the log-wide runtime
 * (engine + builtins) and the FULL import map, which is everything module resolution can consult
 * (`chronolog/*` overrides, package fallbacks to top-level imports, transitive bare specifiers).
 * Consequently a sealed reducer also freezes the import map; new topics can still be added with
 * direct `cas:sha256-...` module references in `$reducers.topics`.
 */
const reducerBindingTagMemo = new WeakMap<ReducersConfig, Map<string, string>>()

export function reducerBindingTagOfConfig(cfg: ReducersConfig, topic: string): string {
  let byTopic = reducerBindingTagMemo.get(cfg)
  if (byTopic === undefined) {
    byTopic = new Map()
    reducerBindingTagMemo.set(cfg, byTopic)
  }
  const hit = byTopic.get(topic)
  if (hit !== undefined) return hit
  const b = cfg.topics[topic]
  let tag: string
  if (b === undefined) tag = 'UNBOUND'
  else if (b.closedImports === true) {
    tag = canonicalValueTag({
      module: b.module,
      export: b.export ?? 'default',
      config: b.config ?? null,
      runtime: { js: cfg.runtime.js, builtins: cfg.runtime.builtins },
      closedImports: true,
    })
  } else {
    const resolved = resolvedModuleRef(cfg, b)
    if (isBuiltinOnlyStandardModule(resolved)) {
      tag = canonicalValueTag({
        module: resolved,
        export: b.export ?? 'default',
        config: b.config ?? null,
        runtime: { js: cfg.runtime.js, builtins: cfg.runtime.builtins },
        builtinOnlyStd: true,
      })
    } else {
      tag = canonicalValueTag({
        module: b.module,
        export: b.export ?? 'default',
        config: b.config ?? null,
        runtime: { js: cfg.runtime.js, builtins: cfg.runtime.builtins },
        imports: cfg.imports,
      })
    }
  }
  byTopic.set(topic, tag)
  return tag
}

export function reducerBindingTag(reducersRaw: JsonValue | undefined, topic: string): string {
  if (reducersRaw === undefined) return 'NONE'
  let cfg: ReducersConfig
  try { cfg = reducersConfigOf(reducersRaw) } catch { return 'INVALID' }
  return reducerBindingTagOfConfig(cfg, topic)
}

/**
 * Effective binding identity used by `$seals.specs` verification gates.
 * When `closedImports: true` is set on a direct `cas:sha256-…` binding, the QuickJS loader
 * forbids fallback to ambient `$reducers.imports`, so `imports` is excluded and unrelated topics
 * may edit `$reducers.imports` without invalidating this topic's spec seal.
 */
export function effectiveBindingIdentity(reducersRaw: JsonValue | undefined, topic: string): string {
  if (reducersRaw === undefined) return 'NONE'
  let cfg: ReducersConfig
  try { cfg = reducersConfigOf(reducersRaw) } catch { return 'INVALID' }
  const b = cfg.topics[topic]
  if (b === undefined) return 'UNBOUND'
  if (b.closedImports === true) {
    return canonicalValueTag({
      module: b.module,
      export: b.export ?? 'default',
      config: b.config ?? null,
      runtime: { js: cfg.runtime.js, builtins: cfg.runtime.builtins },
      closedImports: true,
    })
  }
  return reducerBindingTag(reducersRaw, topic)
}

export function directBindingTagOfConfig(cfg: ReducersConfig, topic: string): string {
  const b = cfg.topics[topic]
  if (b === undefined) return 'UNBOUND'
  return canonicalValueTag({ module: cfg.imports[b.module] ?? b.module, export: b.export ?? 'default', config: b.config ?? null })
}

/** The binding's own resolved module reference, export and config (diagnostics only). */
function directBindingTag(reducersRaw: JsonValue | undefined, topic: string): string {
  if (reducersRaw === undefined) return 'NONE'
  let cfg: ReducersConfig
  try { cfg = reducersConfigOf(reducersRaw) } catch { return 'INVALID' }
  return directBindingTagOfConfig(cfg, topic)
}

export function isParanoidAdmissionMode(admissionRaw: JsonValue | undefined): boolean {
  if (admissionRaw === null || admissionRaw === undefined || typeof admissionRaw !== 'object' || Array.isArray(admissionRaw)) return false
  const adm = (admissionRaw as Readonly<Record<string, JsonValue>>).admission
  if (adm === null || adm === undefined || typeof adm !== 'object' || Array.isArray(adm)) return false
  return (adm as Readonly<Record<string, JsonValue>>).mode === 'paranoid'
}

export function collectAdmissionAdmins(admissionRaw: JsonValue | undefined, atMs?: number): Set<string> {
  const admins = new Set<string>()
  if (admissionRaw === null || admissionRaw === undefined || typeof admissionRaw !== 'object' || Array.isArray(admissionRaw)) return admins
  const obj = admissionRaw as Readonly<Record<string, JsonValue>>
  const removedRaw = (obj.admission && typeof obj.admission === 'object' && !Array.isArray(obj.admission))
    ? (obj.admission as Readonly<Record<string, JsonValue>>).removed
    : undefined
  const removed = new Set<string>(Array.isArray(removedRaw) ? (removedRaw as readonly JsonValue[]).filter((x): x is string => typeof x === 'string') : [])
  const isExpired = (val: Readonly<Record<string, JsonValue>>): boolean =>
    typeof atMs === 'number' && Number.isFinite(atMs) && atMs > 0
    && typeof val.expiresAtMs === 'number' && Number.isFinite(val.expiresAtMs) && val.expiresAtMs <= atMs
  const addIfAdmin = (pk: string, val: JsonValue): void => {
    if (!isSigningPublicKeyHex(pk) || removed.has(pk)) return
    if (val !== null && typeof val === 'object' && !Array.isArray(val)) {
      const rec = val as Readonly<Record<string, JsonValue>>
      if (rec.administrator === true && !isExpired(rec)) admins.add(pk)
    }
  }
  // Support openAdmission (`admins: string[]`) and multisigAdmission (`signers: string[]`).
  for (const listField of ['admins', 'signers'] as const) {
    const list = obj[listField]
    if (Array.isArray(list)) {
      for (const pk of list) {
        if (typeof pk === 'string' && isSigningPublicKeyHex(pk) && !removed.has(pk)) admins.add(pk)
      }
    }
  }
  const members = obj.members
  if (Array.isArray(members)) {
    for (const m of members as readonly JsonValue[]) {
      if (m !== null && typeof m === 'object' && !Array.isArray(m) && typeof (m as Readonly<Record<string, JsonValue>>).publicKey === 'string') {
        addIfAdmin((m as Readonly<Record<string, JsonValue>>).publicKey as string, m)
      }
    }
  } else if (members !== null && members !== undefined && typeof members === 'object') {
    for (const [k, v] of Object.entries(members as Readonly<Record<string, JsonValue>>)) {
      if (/^[0-9a-f]{2}$/u.test(k) && v !== null && typeof v === 'object' && !Array.isArray(v)) {
        for (const [pk, mv] of Object.entries(v as Readonly<Record<string, JsonValue>>)) if (pk.slice(0, 2) === k) addIfAdmin(pk, mv)
      } else if (/^[0-9a-f]$/u.test(k) && v !== null && typeof v === 'object' && !Array.isArray(v)) {
        for (const [k2, leaf] of Object.entries(v as Readonly<Record<string, JsonValue>>)) {
          if (!/^[0-9a-f]$/u.test(k2) || leaf === null || typeof leaf !== 'object' || Array.isArray(leaf)) continue
          for (const [pk, mv] of Object.entries(leaf)) if (pk.slice(0, 2) === k + k2) addIfAdmin(pk, mv)
        }
      } else if (isSigningPublicKeyHex(k)) {
        addIfAdmin(k, v)
      }
    }
  }
  return admins
}

/**
 * Determine the effective settled refutation status & vote snapshot of a `$builders.challenges`
 * entry. When a settled `'claim-refuted'` or `'both-refuted'` challenge is `reopen`ed, its status
 * becomes `'open'` while its prior verdict is preserved in `rounds[rounds.length - 1]`; that prior
 * refutation MUST remain in force until the reopened round settles to `'claim-upheld'` or `'faulted'`.
 */
interface EffectiveRefutation {
  readonly status: 'claim-refuted' | 'both-refuted'
  readonly votes: JsonValue | undefined
  readonly resolvedOutput: JsonValue | undefined
  readonly proof: JsonValue | undefined
}

function countPinnedVotes(
  votes: JsonValue | undefined,
  targetOutput: JsonValue | undefined,
  pinned: ReadonlySet<string>,
): number {
  if (votes === null || votes === undefined || typeof votes !== 'object' || Array.isArray(votes)) return 0
  let agree = 0
  for (const [voter, out] of Object.entries(votes as Readonly<Record<string, JsonValue>>)) {
    if (pinned.has(voter) && out === targetOutput) agree++
  }
  return agree
}

/**
 * Determine whether a `$builders.challenges` entry currently refutes a topic binding, accounting
 * for BOTH reopened pending appeals AND pinned-verifier governance (`seal.governance === 'sealed'`):
 *
 * - For non-sealed governance (`'builders'`), the latest settled round (or last settled round while
 *   reopened) governs.
 * - For `seal.governance === 'sealed'`, once a round refutes the claim via `>= seal.threshold`
 *   votes from `seal.verifierKeys` (or a one-step proof), a mutable `$builders` quorum CANNOT clear
 *   the refutation: a later `'claim-upheld'` round clears it ONLY if `>= seal.threshold` of
 *   `seal.verifierKeys` vote for `claimedOutput` (or prove it), and a `'faulted'` transition clears
 *   it ONLY when `fault === seal.engineRef`!
 */
function effectiveRefutationForSeal(
  challenge: Readonly<Record<string, JsonValue>>,
  seal: NormalizedSpecSeal | undefined,
  expectedFaultEngine?: string,
): EffectiveRefutation | null {
  const roundsRaw = Array.isArray(challenge.rounds) ? challenge.rounds as readonly JsonValue[] : []
  const allRounds: Readonly<Record<string, JsonValue>>[] = []
  for (const r of roundsRaw) {
    if (r !== null && r !== undefined && typeof r === 'object' && !Array.isArray(r)) {
      allRounds.push(r as Readonly<Record<string, JsonValue>>)
    }
  }
  allRounds.push(challenge)

  if (seal === undefined || seal.governance !== 'sealed') {
    if (challenge.status === 'claim-refuted' || challenge.status === 'both-refuted') {
      return { status: challenge.status, votes: challenge.votes, resolvedOutput: challenge.resolvedOutput, proof: challenge.proof }
    }
    if (challenge.status === 'open' && allRounds.length >= 2) {
      const prev = allRounds[allRounds.length - 2]!
      if (prev.status === 'claim-refuted' || prev.status === 'both-refuted') {
        return { status: prev.status, votes: prev.votes, resolvedOutput: prev.resolvedOutput, proof: challenge.proof }
      }
    }
    return null
  }

  const pinned = new Set(seal.verifierKeys ?? [])
  const threshold = seal.threshold ?? 1
  const claimedOutput = challenge.claimedOutput
  const faultEngine = expectedFaultEngine === undefined ? seal.engineRef : expectedFaultEngine
  let activeRefutation: EffectiveRefutation | null = null

  for (const r of allRounds) {
    const status = r.status
    const hasProof = r.proof !== undefined && r.proof !== null
    if (status === 'claim-refuted' || status === 'both-refuted') {
      if (hasProof || countPinnedVotes(r.votes, r.resolvedOutput, pinned) >= threshold) {
        activeRefutation = { status, votes: r.votes, resolvedOutput: r.resolvedOutput, proof: r.proof }
      }
    } else if (status === 'claim-upheld') {
      if (hasProof || countPinnedVotes(r.votes, claimedOutput, pinned) >= threshold) {
        activeRefutation = null
      }
    } else if (status === 'faulted') {
      if (faultEngine.length > 0 && r.fault === faultEngine) {
        activeRefutation = null
      }
    }
  }
  return activeRefutation
}

export function isChallengeRefutingSeal(
  challenge: Readonly<Record<string, JsonValue>>,
  seal: NormalizedSpecSeal,
  expectedFaultEngine?: string,
): boolean {
  return effectiveRefutationForSeal(challenge, seal, expectedFaultEngine) !== null
}

export interface RefutedTopicBindingInfo {
  readonly topic: string
  readonly specId: string
  readonly drvRef: string
  readonly outputRef: string
  readonly challengeId: string
  readonly status: 'claim-refuted' | 'both-refuted'
  readonly frozen: boolean
}

/**
 * Pure-state inspection of active topic bindings whose verification claim is currently refuted in
 * `$builders.challenges` (`claim-refuted` or `both-refuted`, including while `reopen`ed awaiting a
 * new verdict or when mutable `$builders` governance attempted to clear a pinned-verifier refutation).
 */
export function findRefutedTopicBindings(topics: Readonly<Record<string, JsonValue>>, effective?: ReducersConfig): readonly RefutedTopicBindingInfo[] {
  const buildersRaw = topics.$builders
  if (buildersRaw === null || buildersRaw === undefined || typeof buildersRaw !== 'object' || Array.isArray(buildersRaw)) return []
  const challengesRaw = (buildersRaw as Readonly<Record<string, JsonValue>>).challenges
  if (challengesRaw === null || challengesRaw === undefined || typeof challengesRaw !== 'object' || Array.isArray(challengesRaw)) return []
  let cfg: ReducersConfig
  if (effective !== undefined) cfg = effective
  else { try { cfg = reducersConfigOf(topics.$reducers) } catch { return [] } }
  const seals = normalizeSealsState(topics.$seals)
  const paranoid = isParanoidAdmissionMode(topics.$admission)
  const out: RefutedTopicBindingInfo[] = []
  for (const [topic, binding] of Object.entries(cfg.topics)) {
    const topicSpecs = seals.specs[topic] ?? {}
    if (binding.verifications !== undefined) {
      for (const [specId, vref] of Object.entries(binding.verifications)) {
        const seal = topicSpecs[specId]
        for (const [cid, rawCh] of Object.entries(challengesRaw as Readonly<Record<string, JsonValue>>)) {
          if (rawCh === null || typeof rawCh !== 'object' || Array.isArray(rawCh)) continue
          const ch = rawCh as Readonly<Record<string, JsonValue>>
          if (ch.drvRef !== vref.drvRef || ch.claimedOutput !== vref.outputRef) continue
          const eff = effectiveRefutationForSeal(ch, seal)
          if (eff === null) continue
          const frozen = seal !== undefined && (seal.onRefuted === 'freeze' || paranoid)
          out.push({
            topic,
            specId,
            drvRef: vref.drvRef,
            outputRef: vref.outputRef,
            challengeId: cid,
            status: eff.status,
            frozen,
          })
        }
      }
    }
    // For `lean-cert` seals, a refuted required `kind: 'build'` claim `(binding.derivation, deployedModuleRef)`
    // ALSO refutes & freezes the topic (using `seal.buildEngineRef` for fault clearance, NOT `seal.engineRef`)!
    if (binding.derivation !== undefined) {
      const deployedModuleRef = resolvedModuleRef(cfg, binding)
      for (const [specId, seal] of Object.entries(topicSpecs)) {
        if (seal.kind !== 'lean-cert') continue
        const buildFaultEngine = seal.buildEngineRef ?? ''
        for (const [cid, rawCh] of Object.entries(challengesRaw as Readonly<Record<string, JsonValue>>)) {
          if (rawCh === null || typeof rawCh !== 'object' || Array.isArray(rawCh)) continue
          const ch = rawCh as Readonly<Record<string, JsonValue>>
          if (ch.drvRef !== binding.derivation || ch.claimedOutput !== deployedModuleRef) continue
          const eff = effectiveRefutationForSeal(ch, seal, buildFaultEngine)
          if (eff === null) continue
          const frozen = seal.onRefuted === 'freeze' || paranoid
          out.push({
            topic,
            specId,
            drvRef: binding.derivation,
            outputRef: deployedModuleRef,
            challengeId: cid,
            status: eff.status,
            frozen,
          })
        }
      }
    }
  }
  return out
}

export function verifyResultMatchesSeal(
  res: VerifyResultNode,
  seal: NormalizedSpecSeal,
  expectedBindingId: string,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly detail: string } {
  if (res.kind === 'tla-trace' || res.kind !== seal.kind) {
    return { ok: false, code: 'seal:spec_kind_mismatch', detail: `${res.kind}!=${seal.kind}` }
  }
  if (res.engineRef !== seal.engineRef) {
    return { ok: false, code: 'seal:spec_engine_mismatch', detail: res.engineRef }
  }
  if (res.specRef !== seal.specRef) {
    return { ok: false, code: 'seal:spec_ref_mismatch', detail: res.specRef }
  }
  if (res.bindingIdentity !== expectedBindingId) {
    return { ok: false, code: 'seal:spec_binding_mismatch', detail: res.bindingIdentity ?? 'null' }
  }
  const okVerdict = seal.kind === 'prop-suite'
    ? res.verdict === 'passed-bounded'
    : seal.kind === 'external-audit'
      ? (res.verdict === 'proved' || res.verdict === 'passed-bounded')
      : res.verdict === 'proved'
  if (!okVerdict) {
    return { ok: false, code: 'seal:spec_verdict_failed', detail: res.verdict }
  }
  const obMap = new Map(res.obligations.map(o => [o.name, o.status]))
  for (const reqOb of seal.obligations) {
    const st = obMap.get(reqOb)
    if (st !== 'proved' && st !== 'passed-bounded') {
      return { ok: false, code: 'seal:spec_obligation_unmet', detail: reqOb }
    }
  }
  if (seal.scope !== undefined && !checkSpecScopeMonotonicity(seal.kind, seal.scope, res.scope)) {
    return { ok: false, code: 'seal:spec_scope_unmet', detail: seal.kind }
  }
  return { ok: true }
}

export function checkSealsEnforced(
  beforeSealsRaw: JsonValue | undefined,
  beforeTopics: Readonly<Record<string, JsonValue>>,
  afterTopics: Readonly<Record<string, JsonValue>>,
  privateGroup: string | null = null,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly detail: string } {
  const seals = normalizeSealsState(beforeSealsRaw)
  const lockedReducers = Object.keys(seals.reducers)
  if (lockedReducers.length > 0) {
    const privTopic = privateGroup !== null ? controlFamilyTopic('reducers', privateGroup) : null
    const reducersChanged = beforeTopics.$reducers !== afterTopics.$reducers
      || (privTopic !== null && beforeTopics[privTopic] !== afterTopics[privTopic])
    if (reducersChanged) {
      let beforeCfg: ReducersConfig | null = null
      let afterCfg: ReducersConfig | null = null
      try { beforeCfg = effectiveReducersConfigOf(beforeTopics, privateGroup, privateGroup !== null) } catch { beforeCfg = null }
      try { afterCfg = effectiveReducersConfigOf(afterTopics, privateGroup, privateGroup !== null) } catch { afterCfg = null }
      const tagBefore = (topic: string) => beforeCfg !== null ? reducerBindingTagOfConfig(beforeCfg, topic) : reducerBindingTag(beforeTopics.$reducers, topic)
      const tagAfter = (topic: string) => afterCfg !== null ? reducerBindingTagOfConfig(afterCfg, topic) : reducerBindingTag(afterTopics.$reducers, topic)
      const violated = lockedReducers
        .filter(topic => tagBefore(topic) !== tagAfter(topic))
        .sort()
      if (violated.length > 0) {
        const directBefore = (topic: string) => beforeCfg !== null ? directBindingTagOfConfig(beforeCfg, topic) : directBindingTag(beforeTopics.$reducers, topic)
        const directAfter = (topic: string) => afterCfg !== null ? directBindingTagOfConfig(afterCfg, topic) : directBindingTag(afterTopics.$reducers, topic)
        // Report the sealed topics whose own module/export/config changed; fall back to every sealed
        // topic invalidated only by a shared import-map or runtime change.
        const direct = violated.filter(topic => directBefore(topic) !== directAfter(topic))
        return { ok: false, code: 'seal:reducer_locked', detail: (direct.length > 0 ? direct : violated).join(',') }
      }
    }
  }
  for (const [topic, rules] of Object.entries(seals.paths)) {
    if (beforeTopics[topic] === afterTopics[topic]) continue
    for (const [path, mode] of Object.entries(rules)) {
      const bVal = readTopicPath(beforeTopics[topic], path)
      const aVal = readTopicPath(afterTopics[topic], path)
      if (topic === '$builders' && path === 'topicPolicies') {
        const changed = changedSealedUpgradePolicy(beforeTopics[topic], afterTopics[topic])
        if (changed !== null) return { ok: false, code: 'seal:upgrade_policy_locked', detail: `$builders.${changed}` }
      }
      if (mode === 'frozen') {
        if (canonicalValueTag(bVal) !== canonicalValueTag(aVal)) {
          return { ok: false, code: 'seal:path_frozen', detail: `${topic}.${path}` }
        }
      } else {
        // append-only
        if (bVal === undefined || bVal === null) continue
        if (Array.isArray(bVal)) {
          if (!Array.isArray(aVal) || aVal.length < bVal.length) {
            return { ok: false, code: 'seal:path_append_only', detail: `${topic}.${path}` }
          }
          const bArr = bVal as readonly JsonValue[]
          const aArr = aVal as readonly JsonValue[]
          for (let i = 0; i < bArr.length; i++) {
            if (canonicalValueTag(bArr[i]) !== canonicalValueTag(aArr[i])) {
              return { ok: false, code: 'seal:path_append_only', detail: `${topic}.${path}[${i}]` }
            }
          }
        } else if (typeof bVal === 'object') {
          if (aVal === null || aVal === undefined || typeof aVal !== 'object' || Array.isArray(aVal)) {
            return { ok: false, code: 'seal:path_append_only', detail: `${topic}.${path}` }
          }
          const aObj = aVal as Readonly<Record<string, JsonValue>>
          for (const [k, v] of Object.entries(bVal)) {
            if (!Object.hasOwn(aObj, k) || canonicalValueTag(v) !== canonicalValueTag(aObj[k])) {
              return { ok: false, code: 'seal:path_append_only', detail: `${topic}.${path}.${k}` }
            }
          }
        } else if (canonicalValueTag(bVal) !== canonicalValueTag(aVal)) {
          return { ok: false, code: 'seal:path_append_only', detail: `${topic}.${path}` }
        }
      }
    }
  }
  return { ok: true }
}

/**
 * Standard modules whose module graph never imports `chronolog:sqlite` (scanned from the sources:
 * a module qualifies when it does not import SQLite and every standard module it imports qualifies).
 */
const SQLITE_FREE_STD_REFS: ReadonlySet<string> = (() => {
  const imports = new Map<string, string[]>()
  for (const [spec, src] of Object.entries(STANDARD_MODULE_SOURCES)) {
    imports.set(spec, [...src.matchAll(/from\s+['"](chronolog[/:][a-z-]+)['"]/gu)].map(m => m[1]!))
  }
  const free = new Map<string, boolean>()
  const isFree = (spec: string, seen: Set<string>): boolean => {
    if (free.has(spec)) return free.get(spec)!
    if (seen.has(spec)) return true
    seen.add(spec)
    const deps = imports.get(spec)
    const ok = deps !== undefined && deps.every(d => d === 'chronolog:crypto' || d === 'chronolog:cas' || (d.startsWith('chronolog/') && isFree(d, seen)))
    free.set(spec, ok)
    return ok
  }
  const out = new Set<string>()
  for (const spec of imports.keys()) if (isFree(spec, new Set())) out.add(STANDARD_MODULE_IMPORTS[spec]!)
  return out
})()
const SPEC_OF_STD_REF: ReadonlyMap<string, string> = new Map(Object.entries(STANDARD_MODULE_IMPORTS).map(([spec, ref]) => [ref, spec]))

const controlSqliteMemo = new WeakMap<object, boolean>()
/**
 * Whether a control (`$*`) binding of this `$reducers` state could load `chronolog:sqlite`: false
 * only when every control binding, and every standard module those import through this import
 * map, is a SQLite-free standard module.
 */
export function controlMayUseSqlite(reducersRaw: JsonValue | undefined): boolean {
  if (reducersRaw === null || reducersRaw === undefined || typeof reducersRaw !== 'object') return true
  const hit = controlSqliteMemo.get(reducersRaw)
  if (hit !== undefined) return hit
  let result = false
  try {
    const config = reducersConfigOf(reducersRaw)
    for (const [topic, binding] of Object.entries(config.topics)) {
      if (!isControlTopic(topic)) continue
      const ref = resolvedModuleRef(config, binding)
      if (!SQLITE_FREE_STD_REFS.has(ref)) { result = true; break }
      // Every standard module the graph imports must resolve, through this import map, to a
      // SQLite-free standard source as well.
      const todo = [SPEC_OF_STD_REF.get(ref)!]
      const seen = new Set<string>()
      while (todo.length > 0 && !result) {
        const spec = todo.pop()!
        if (seen.has(spec)) continue
        seen.add(spec)
        for (const m of STANDARD_MODULE_SOURCES[spec]!.matchAll(/from\s+['"](chronolog\/[a-z-]+)['"]/gu)) {
          const depRef = config.imports[m[1]!] ?? ''
          if (!SQLITE_FREE_STD_REFS.has(depRef)) { result = true; break }
          todo.push(SPEC_OF_STD_REF.get(depRef)!)
        }
      }
      if (result) break
    }
  } catch {
    result = true
  }
  controlSqliteMemo.set(reducersRaw, result)
  return result
}
