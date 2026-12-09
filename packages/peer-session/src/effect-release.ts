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
import { EffectReleaseError, effectReleaseId, normalizeEffectOwner, normalizeEffectProgram,
  normalizeEffectReleaseRecord, type EffectOwner, type EffectProgramConfig, type EffectReleaseRecord } from '../../protocol/src/effect-values.js'
import { applicationCommand, defineCommand } from './definition.js'
import { isSettledReadView, type SettledReadView } from './settled-view.js'
import type { ApplicationSession } from './session.js'
import type { LogApplicationSession, LogOperation } from './log-application.js'
import type { CommandOptions } from './session-types.js'

/**
 * Where a released effect's decision settled: an application session's common accepted input
 * frontier, or a log's final prefix (`LogSession.queryFinal`: the last settled entry of the domain
 * the release was read at, every entry up to it pulled and folded). Neither is a second effect
 * certificate.
 */
export type EffectSettlement =
  | ({ readonly kind: 'input-frontier' } & InputSettlementFrontier)
  | {
      readonly kind: 'log-final'
      readonly logId: string
      readonly domain: string
      readonly height: number
      readonly position: number
      /** The entry's statement time; null when the cut is the checkpoint the fold started from. */
      readonly statementTimeMs: number | null
    }

export interface VerifiedEffectRelease {
  readonly kind: 'chronolog-verified-effect-release/v1'
  readonly id: string
  readonly record: EffectReleaseRecord
  readonly settlement: EffectSettlement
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

const RELEASE_COMMAND = defineCommand({ topic: 'effects', command: 'release', description: 'Record a reviewed effect for source-settled release.',
  input: { type: 'object', additionalProperties: false, properties: {
    effectId: { type: 'string', pattern: '^[0-9a-f]{64}$' }, payloadDigest: { type: 'string', pattern: '^[0-9a-f]{64}$' },
    destination: { type: 'string', minLength: 1, maxLength: 256 },
  }, required: ['effectId', 'payloadDigest', 'destination'] } })

/** A reviewed effect decision: release `effectId` (a program's `ctx.effectId(slot, generation)`) to `destination`. */
export interface EffectReleaseRequest { readonly effectId: string; readonly payloadDigest: string; readonly destination: string }

/** What a source of verified releases offers a sink or a delivery pass. */
export interface EffectSource {
  readonly owner: EffectOwner
  release(effectId: string): Promise<EffectReleaseResult>
}

/** Effects of a v2 `ApplicationSession`: released at its common accepted input frontier. */
export interface ApplicationSessionEffects extends EffectSource {
  request(input: EffectReleaseRequest, commandOptions?: CommandOptions): ReturnType<ApplicationSession['submit']>
}

/** A page of a log's final releases, in the order the effects program recorded them (`LogSessionEffects.releases`). */
export type EffectReleasePage =
  | { readonly kind: 'final'; readonly releases: readonly VerifiedEffectRelease[]; readonly next: number; readonly more: boolean }
  | { readonly kind: 'pending' | 'unsupported'; readonly reason: string }

/** Effects of a page log (`LogApplicationSession`): released from the log's final prefix. */
export interface LogSessionEffects extends EffectSource {
  readonly topic: string
  request(input: EffectReleaseRequest, options?: { readonly operationId?: string }): Promise<LogOperation>
  /** Releases recorded after sequence number `after` (0: from the first), at most `limit` (1..256, default 64). */
  releases(options?: { readonly after?: number; readonly limit?: number }): Promise<EffectReleasePage>
}

function isLogApplicationSession(session: ApplicationSession | LogApplicationSession): session is LogApplicationSession {
  return Array.isArray((session.genesis as { readonly domains?: unknown }).domains)
}

/**
 * Opt-in facade over an ordinary pinned command and the owner's single settled read path, for a
 * v2 `ApplicationSession` or a page log's `LogApplicationSession`. Either way a program names an
 * effect by `ctx.effectId(slot, generation)` (the request identity, so a retried request names the
 * same effect), the sealed `chronolog/effects` program records one reviewed release per effect id,
 * and `release` hands out a `VerifiedEffectRelease` only once that record is settled. Merely
 * storing, replaying, retaining or including an operation never creates a release handle.
 */
export function createSessionEffects(session: LogApplicationSession, options?: { readonly topic?: string }): LogSessionEffects
export function createSessionEffects(session: ApplicationSession, options?: { readonly topic?: string; readonly partition?: Partition }): ApplicationSessionEffects
export function createSessionEffects(session: ApplicationSession | LogApplicationSession,
  options: { readonly topic?: string; readonly partition?: Partition } = {}): ApplicationSessionEffects | LogSessionEffects {
  if (isLogApplicationSession(session)) return createLogSessionEffects(session, options.topic ?? 'effects')
  const topic = options.topic ?? 'effects'
  const scope = options.partition
  const owner = freeze(normalizeEffectOwner({ logId: session.logId, owner: 'application' }))
  const genesis = structuredClone(session.genesis)
  if (bytesToHex(genesisLogId(genesis)) !== owner.logId) throw new EffectReleaseError('EFFECT_SOURCE_MISMATCH')
  const command = { ...RELEASE_COMMAND, topic }
  return Object.freeze({
    owner,
    request(input: EffectReleaseRequest, commandOptions: CommandOptions = {}) {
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
        return verifiedRelease(record, { kind: 'input-frontier' as const, ...captured.settlement })
      } finally { captured.release() }
    },
  })
}

function verifiedRelease(record: EffectReleaseRecord, settlement: EffectSettlement): EffectReleaseResult {
  const release = freeze(structuredClone({ kind: 'chronolog-verified-effect-release/v1' as const, id: effectReleaseId(record), record, settlement }))
  verified.add(release)
  return { kind: 'released', release }
}

/**
 * The page log's half. Its finality is the domain's final prefix (`LogSession.queryFinal`), so a
 * release is read from the settled fold only when every fact up to it is pulled and folded, and
 * only on a domain whose settled order is its arrival order (a prefix no later fact reorders).
 * The effects topic must run the closed `chronolog/effects` program (`EFFECTS_PROGRAM_REF`, export
 * `effects`) with `bind` sealed on it, in the same domain as its source topic; the program that
 * answered at the final cut must be the one bound now. What a log administrator binds is what the
 * log runs: the seal pins the effects program from then on.
 */
function createLogSessionEffects(app: LogApplicationSession, topic: string): LogSessionEffects {
  const owner = freeze(normalizeEffectOwner({ logId: app.logId, owner: 'application' }))
  const command = { ...RELEASE_COMMAND, topic }
  type Read = { readonly kind: 'final'; readonly value: unknown; readonly config: EffectProgramConfig; readonly settlement: EffectSettlement } |
    { readonly kind: 'pending' | 'unsupported'; readonly reason: string }
  const readFinal = async (input: JsonValue): Promise<Read> => {
    const domain = app.session.domainOfTopic(topic)
    if (domain === undefined) return { kind: 'unsupported', reason: 'effect-topic-unknown' }
    if (app.genesis.domains.find(d => d.domain === domain)?.order !== 'arrival') {
      return { kind: 'unsupported', reason: 'effect-meaning-not-prefix-stable' }
    }
    const authority = app.session.authority?.latest().registers
    const bound = authority?.bindings.get(topic)
    if (authority === undefined || bound === undefined || bound.module !== EFFECTS_PROGRAM_REF || bound.exportName !== 'effects' ||
      !authority.isSealed('bind', topic)) return { kind: 'unsupported', reason: 'EFFECT_PROGRAM_UNQUALIFIED' }
    let config: EffectProgramConfig
    try { config = normalizeEffectProgram(bound.config) }
    catch (error) {
      if (error instanceof EffectReleaseError) return { kind: 'unsupported', reason: 'EFFECT_PROGRAM_UNQUALIFIED' }
      throw error
    }
    if (app.session.domainOfTopic(config.source.topic) !== domain) return { kind: 'unsupported', reason: 'effect-partition-mismatch' }
    const read = await app.session.queryFinal(domain, topic, input)
    if (read.kind !== 'final') return { kind: 'pending', reason: `final-${read.reason}` }
    if (read.binding.programHash !== bound.programHash) return { kind: 'pending', reason: 'effect-program-not-final' }
    return { kind: 'final', value: read.value, config,
      settlement: { kind: 'log-final', logId: owner.logId, domain, height: read.cut.height, position: read.cut.position, statementTimeMs: read.cut.statementTimeMs } }
  }
  const check = (value: unknown, config: EffectProgramConfig): EffectReleaseRecord => {
    const record = normalizeEffectReleaseRecord(value)
    if (record.owner.logId !== owner.logId || !config.destinations.includes(record.destination)) throw new EffectReleaseError('EFFECT_RELEASE_MISMATCH')
    return record
  }
  return Object.freeze({
    owner,
    topic,
    request(input: EffectReleaseRequest, options: { readonly operationId?: string } = {}) {
      const update = applicationCommand(command, input)
      return app.submit({ updates: [{ topic, command: 'release', input: update.input }], ...(options.operationId !== undefined ? { operationId: options.operationId } : {}) })
    },
    async release(effectId: string): Promise<EffectReleaseResult> {
      if (!/^[0-9a-f]{64}$/u.test(effectId)) throw new EffectReleaseError('EFFECT_ID_INVALID')
      const read = await readFinal({ query: 'release', arguments: { effectId } })
      if (read.kind !== 'final') return read
      if (read.value === null) return { kind: 'pending', reason: 'release-not-in-final-view' }
      const record = check(read.value, read.config)
      if (record.effectId !== effectId) throw new EffectReleaseError('EFFECT_RELEASE_MISMATCH')
      return verifiedRelease(record, read.settlement)
    },
    async releases(options: { readonly after?: number; readonly limit?: number } = {}): Promise<EffectReleasePage> {
      const after = options.after ?? 0, limit = options.limit ?? 64
      if (!Number.isSafeInteger(after) || after < 0 || !Number.isSafeInteger(limit) || limit < 1 || limit > 256) throw new EffectReleaseError('EFFECT_LIST_INVALID')
      const read = await readFinal({ query: 'releases', arguments: { after, limit } })
      if (read.kind !== 'final') return read
      const page = read.value as { readonly records?: unknown; readonly next?: unknown } | null
      if (page === null || !Array.isArray(page.records) || !Number.isSafeInteger(page.next) || (page.next as number) < after) throw new EffectReleaseError('EFFECT_RELEASE_MISMATCH')
      const releases = page.records.map(value => {
        const result = verifiedRelease(check(value, read.config), read.settlement)
        return (result as { readonly release: VerifiedEffectRelease }).release
      })
      return { kind: 'final', releases, next: page.next as number, more: releases.length === limit }
    },
  })
}
