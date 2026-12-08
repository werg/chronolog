import { bytesToHex } from '@chronolog/canonical'
import { canonicalJson, genesisLogId, type JsonValue, type LogGenesis } from '@chronolog/protocol'
import type { InputSettlementFrontier, Partition } from '@chronolog/authority/settlement'
import { EFFECTS_PROGRAM_REF } from '@chronolog/protocol'
export { EFFECTS_PROGRAM_REF }

/**
 * True iff `seed` is the canonical closed-import `effectReleaseProgram()` binding pinned by
 * `EFFECTS_PROGRAM_REF`. Used when partitioning private-reducer geneses so only the exact sealed
 * effect release binding (never an arbitrary topic merely named `export: 'effects'`) is placed in
 * public genesis `$reducers` (its operations remain encrypted on private logs).
 */
export function isSealedEffectTopicBinding(seed: unknown): boolean {
  if (seed === null || typeof seed !== 'object' || Array.isArray(seed)) return false
  const rec = seed as Record<string, unknown>
  return rec.module === EFFECTS_PROGRAM_REF && rec.export === 'effects' && rec.closedImports === true
}
import { EffectReleaseError, effectPayloadDigest, effectReleaseId, normalizeEffectOwner, normalizeEffectProgram,
  normalizeEffectReleaseRecord, type EffectProgramConfig, type EffectReleaseRecord } from '../../protocol/src/effect-values.js'
import { applicationCommand, defineCommand } from './definition.js'
import { isSettledReadView, type SettledReadView } from './settled-view.js'
import type { ApplicationSession } from './session.js'
import type { LogApplicationSession } from './log-application.js'
import type { CommandOptions } from './session-types.js'

export interface VerifiedEffectRelease {
  readonly kind: 'chronolog-verified-effect-release/v1'
  readonly id: string
  readonly record: EffectReleaseRecord
  /** The source's common accepted input frontier; this is not a second effect certificate. */
  readonly settlement: InputSettlementFrontier
}
export type EffectReleaseResult = { readonly kind: 'released'; readonly release: VerifiedEffectRelease } |
  { readonly kind: 'pending' | 'unsupported'; readonly reason: string }
const verified = new WeakSet<object>()
export function isVerifiedEffectRelease(value: unknown): value is VerifiedEffectRelease {
  return value !== null && typeof value === 'object' && verified.has(value)
}
function freeze<T>(value: T): T {
  if (value !== null && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value) }
  return value
}
function object(value: unknown): Record<string, JsonValue> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new EffectReleaseError('EFFECT_PROGRAM_UNQUALIFIED')
  return value as Record<string, JsonValue>
}
function sealed(seals: unknown, topic: string): boolean {
  const value = object(seals), reducers = object(value.reducers), paths = object(value.paths), runtime = object(paths.$reducers)
  return reducers[topic] === true && (runtime.runtime === 'frozen' || runtime['*'] === 'frozen')
}
/** Genesis qualification prevents earlier arbitrary bindings or seeded state forging a release row. */
function qualifiedProgram(genesis: LogGenesis, captured: SettledReadView, topic: string): EffectProgramConfig {
  const reducers = object(genesis.initialTopics.$reducers), topics = object(reducers.topics), binding = object(topics[topic])
  const imports = object(reducers.imports), module = typeof binding.module === 'string' ? imports[binding.module] ?? binding.module : null
  if (module !== EFFECTS_PROGRAM_REF || binding.export !== 'effects' || binding.closedImports !== true ||
    !['{}', 'null'].includes(canonicalJson(genesis.initialTopics[topic] ?? null)) || !sealed(genesis.initialTopics.$seals, topic))
    throw new EffectReleaseError('EFFECT_PROGRAM_UNQUALIFIED')
  const config = normalizeEffectProgram(binding.config), current = captured.binding(topic)
  if (current === null || current.moduleRef !== EFFECTS_PROGRAM_REF || current.binding.export !== 'effects' ||
    current.binding.closedImports !== true || canonicalJson(current.binding.config ?? null) !== canonicalJson(config as unknown as JsonValue) ||
    canonicalJson(current.runtime as unknown as JsonValue) !== canonicalJson(reducers.runtime!) ||
    !sealed(captured.view.topic('$seals'), topic)) throw new EffectReleaseError('EFFECT_PROGRAM_UNQUALIFIED')
  return config
}

/**
 * Opt-in facade over an ordinary pinned command and the owner's single settled read path.
 * Merely storing, replaying, retaining or including an operation never creates a release handle.
 */
export function createSessionEffects(session: ApplicationSession, options: { readonly topic?: string; readonly partition?: Partition } = {}) {
  const topic = options.topic ?? 'effects'
  const scope = options.partition
  const owner = freeze(normalizeEffectOwner({ logId: session.logId, owner: 'application' }))
  const genesis = structuredClone(session.genesis)
  if (bytesToHex(genesisLogId(genesis)) !== owner.logId) throw new EffectReleaseError('EFFECT_SOURCE_MISMATCH')
  const command = defineCommand({ topic, command: 'release', description: 'Record a reviewed effect for source-settled release.',
    input: { type: 'object', additionalProperties: false, properties: {
      effectId: { type: 'string', pattern: '^[0-9a-f]{64}$' }, payloadDigest: { type: 'string', pattern: '^[0-9a-f]{64}$' },
      destination: { type: 'string', minLength: 1, maxLength: 256 },
    }, required: ['effectId', 'payloadDigest', 'destination'] } })
  return Object.freeze({
    owner,
    request(input: { readonly effectId: string; readonly payloadDigest: string; readonly destination: string }, commandOptions: CommandOptions = {}) {
      return session.submit({ ...commandOptions, updates: [applicationCommand(command, input)] })
    },
    async release(effectId: string): Promise<EffectReleaseResult> {
      if (!/^[0-9a-f]{64}$/u.test(effectId)) throw new EffectReleaseError('EFFECT_ID_INVALID')
      const result = await session.settledReadView(scope === undefined ? {} : { partition: scope })
      if (result.kind !== 'settled') return result
      const captured = result.capture
      if (!isSettledReadView(captured)) throw new EffectReleaseError('EFFECT_SETTLEMENT_NOT_VERIFIED')
      try {
        if (captured.settlement.statement.logId !== owner.logId) throw new EffectReleaseError('EFFECT_SOURCE_MISMATCH')
        if (captured.stability !== 'prefix') return { kind: 'unsupported', reason: 'effect-meaning-not-prefix-stable' }
        let config: EffectProgramConfig
        try { config = qualifiedProgram(genesis, captured, topic) }
        catch (error) {
          if (error instanceof EffectReleaseError) return { kind: 'unsupported', reason: error.code }
          throw error
        }
        const activeScope = captured.settlement.activeContract.partition
        if (typeof activeScope === 'object' && activeScope.kind === 'topics') {
          if (!activeScope.topics.includes(topic) || !activeScope.topics.includes(config.source.topic)) {
            return { kind: 'unsupported', reason: 'effect-partition-mismatch' }
          }
        } else if (typeof activeScope === 'object' && activeScope.kind === 'group') {
          const fxGroup = captured.binding(topic)?.binding.group ?? 'default'
          const srcGroup = captured.binding(config.source.topic)?.binding.group ?? 'default'
          if (fxGroup !== activeScope.group || srcGroup !== activeScope.group) {
            return { kind: 'unsupported', reason: 'effect-partition-mismatch' }
          }
        }
        const value = await captured.view.query(topic, { query: 'release', arguments: { effectId } })
        if (value === null) return { kind: 'pending', reason: 'release-not-in-settled-view' }
        const record = normalizeEffectReleaseRecord(value)
        if (record.effectId !== effectId || record.owner.logId !== owner.logId || !config.destinations.includes(record.destination))
          throw new EffectReleaseError('EFFECT_RELEASE_MISMATCH')
        if (!captured.covers(record.releaseOpId)) return { kind: 'pending', reason: 'release-operation-not-settled' }
        if (await captured.view.opOutcome?.(record.releaseOpId) !== 'accepted')
          return { kind: 'unsupported', reason: 'release-operation-not-accepted' }
        const release = freeze(structuredClone({ kind: 'chronolog-verified-effect-release/v1' as const,
          id: effectReleaseId(record), record, settlement: captured.settlement }))
        verified.add(release)
        return { kind: 'released', release }
      } finally { captured.release() }
    },
  })
}

/**
 * Bridge a `LogApplicationSession` onto the exact same `VerifiedEffectRelease` + `createEffectDeliverySupervisor`
 * pipeline without weakening any settlement or prefix-stability invariant:
 * - Verifies the domain uses prefix-stable ordering (`arrival` or `settlement`, never retrospective)
 * - Verifies `releaseFactId` is actually settled on the log service (`session.isSettled(domain, factId)`)
 * - Captures an immutable `SnapshotHandle` to anchor the verified settlement frontier
 * - Brands the resulting `VerifiedEffectRelease` with the same private `verified` WeakSet
 */
export function createLogApplicationEffects(
  app: LogApplicationSession,
  options: { readonly destinations: readonly string[] },
) {
  const owner = freeze(normalizeEffectOwner({ logId: app.logId, owner: 'application' }))
  const allowedDestinations = new Set(options.destinations)
  return Object.freeze({
    owner,
    async release(params: {
      readonly domain: string
      readonly topic: string
      readonly releaseFactId: string
      readonly effectId: string
      readonly payload: JsonValue
      readonly destination: string
    }): Promise<EffectReleaseResult> {
      if (!/^[0-9a-f]{64}$/u.test(params.effectId)) throw new EffectReleaseError('EFFECT_ID_INVALID')
      if (!allowedDestinations.has(params.destination)) {
        return { kind: 'unsupported', reason: 'effect-destination-not-allowed' }
      }
      const domainSpec = app.genesis.domains.find(d => d.domain === params.domain)
      if (domainSpec === undefined) return { kind: 'unsupported', reason: 'effect-domain-unknown' }
      if (domainSpec.order !== 'arrival') {
        return { kind: 'unsupported', reason: 'effect-meaning-not-prefix-stable' }
      }
      if (!app.session.isSettled(params.domain, params.releaseFactId)) {
        return { kind: 'pending', reason: 'release-operation-not-settled' }
      }
      const view = await app.readView()
      try {
        const record = normalizeEffectReleaseRecord({
          format: 'chronolog-effect-release/v1',
          effectId: params.effectId,
          owner,
          topic: params.topic,
          destination: params.destination,
          payload: params.payload,
          payloadDigest: effectPayloadDigest(params.payload),
          releaseOpId: params.releaseFactId,
        })
        const settlement = {
          statement: {
            logId: owner.logId,
            stateRoot: view.revision.stateRoot,
            digest: view.revision.digest,
          },
          activeContract: { partition: params.domain },
        } as unknown as InputSettlementFrontier
        const release = freeze(structuredClone({
          kind: 'chronolog-verified-effect-release/v1' as const,
          id: effectReleaseId(record),
          record,
          settlement,
        }))
        verified.add(release)
        return { kind: 'released', release }
      } finally {
        view.release()
      }
    },
  })
}
