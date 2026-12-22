import { EFFECTS_PROGRAM_REF, type JsonValue } from '@chronolog/protocol'
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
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
import type { LogApplicationSession, LogOperation } from './log-application.js'
import type { LogSession } from './log-session.js'
import { canBeFinal } from './log-session-types.js'

/**
 * Where a released effect's decision settled: the log's final prefix (`LogSession.queryFinal`: the
 * last settled entry of the domain the release was read at, every entry up to it pulled and
 * folded). It is not a second effect certificate.
 */
export interface EffectSettlement {
  readonly kind: 'log-final'
  readonly logId: string
  readonly domain: string
  readonly throughMs: number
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

export type EffectReleasePage =
  | { readonly kind: 'final'; readonly releases: readonly VerifiedEffectRelease[]; readonly next: number; readonly more: boolean }
  | { readonly kind: 'pending' | 'unsupported'; readonly reason: string }

/** The verified releases of a log, read from its final prefix (`readSessionEffects`). */
export interface LogEffectReader extends EffectSource {
  readonly topic: string
  /** Releases recorded after sequence number `after` (0: from the first), at most `limit` (1..256, default 64). */
  releases(options?: { readonly after?: number; readonly limit?: number }): Promise<EffectReleasePage>
}

/** Effects of a page log (`LogApplicationSession`): requested by a write, released from the log's final prefix. */
export interface LogSessionEffects extends LogEffectReader {
  request(input: EffectReleaseRequest, options?: { readonly operationId?: string }): Promise<LogOperation>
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
export interface SessionEffectsOptions {
  /** The topic bound to the `chronolog/effects` program (default `effects`). */
  readonly topic?: string
}

const SESSION_EFFECTS_OPTIONS = optionKeys<SessionEffectsOptions>()(['topic'])

/**
 * Opt-in effects of a page log. A program names an effect by `ctx.effectId(slot, generation)` (the
 * request identity, so a retried request names the same effect), the sealed `chronolog/effects`
 * program records one reviewed release per effect id, and `release` hands out a
 * `VerifiedEffectRelease` only once that record is in the final prefix. Merely storing, replaying,
 * retaining or including a fact never creates a release handle.
 */
export function createSessionEffects(app: LogApplicationSession, options: SessionEffectsOptions = {}): LogSessionEffects {
  assertKnownOptions(options, SESSION_EFFECTS_OPTIONS, 'createSessionEffects')
  const reader = readSessionEffects(app.session, options)
  const { topic } = reader
  const command = { ...RELEASE_COMMAND, topic }
  return Object.freeze({
    ...reader,
    request(input: EffectReleaseRequest, options: { readonly operationId?: string } = {}) {
      const update = applicationCommand(command, input)
      return app.submit({ updates: [{ topic, command: 'release', input: update.input }], ...(options.operationId !== undefined ? { operationId: options.operationId } : {}) })
    },
  })
}

/**
 * The reading half alone, over any `LogSession`: a replica with no service, synced from peers,
 * verifies a release by its own final prefix exactly as an application session does.
 */
export function readSessionEffects(session: LogSession, options: SessionEffectsOptions = {}): LogEffectReader {
  assertKnownOptions(options, SESSION_EFFECTS_OPTIONS, 'readSessionEffects')
  const topic = options.topic ?? 'effects'
  const owner = freeze(normalizeEffectOwner({ logId: session.logId, owner: 'application' }))
  type Read = { readonly kind: 'final'; readonly value: unknown; readonly config: EffectProgramConfig; readonly settlement: EffectSettlement } |
    { readonly kind: 'pending' | 'unsupported'; readonly reason: string }
  const readFinal = async (input: JsonValue): Promise<Read> => {
    const domain = session.domainOfTopic(topic)
    if (domain === undefined) return { kind: 'unsupported', reason: 'effect-topic-unknown' }
    // The final prefix of a domain with signers is stable (no fact enters at or before its cut); one with none is never final
    if (!canBeFinal(session.finality(domain))) {
      return { kind: 'unsupported', reason: 'effect-domain-never-final' }
    }
    const authority = session.authority?.latest().registers
    const bound = authority?.bindings.get(topic)
    if (authority === undefined || bound === undefined || bound.module !== EFFECTS_PROGRAM_REF || bound.exportName !== 'effects' ||
      !authority.isSealed('bind', topic)) return { kind: 'unsupported', reason: 'EFFECT_PROGRAM_UNQUALIFIED' }
    let config: EffectProgramConfig
    try { config = normalizeEffectProgram(bound.config) }
    catch (error) {
      if (error instanceof EffectReleaseError) return { kind: 'unsupported', reason: 'EFFECT_PROGRAM_UNQUALIFIED' }
      throw error
    }
    if (session.domainOfTopic(config.source.topic) !== domain) return { kind: 'unsupported', reason: 'effect-partition-mismatch' }
    const read = await session.queryFinal(domain, topic, input)
    if (read.kind !== 'final') return { kind: 'pending', reason: `final-${read.reason}` }
    if (read.binding.programHash !== bound.programHash) return { kind: 'pending', reason: 'effect-program-not-final' }
    return { kind: 'final', value: read.value, config,
      settlement: { kind: 'log-final', logId: owner.logId, domain, throughMs: read.cut.throughMs } }
  }
  const check = (value: unknown, config: EffectProgramConfig): EffectReleaseRecord => {
    const record = normalizeEffectReleaseRecord(value)
    if (record.owner.logId !== owner.logId || !config.destinations.includes(record.destination)) throw new EffectReleaseError('EFFECT_RELEASE_MISMATCH')
    return record
  }
  return Object.freeze({
    owner,
    topic,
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
