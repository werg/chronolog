/**
 * What topics set, and the domains that follow from it (docs/ONE_TREE.md, docs/SOVEREIGN_DOMAINS.md §1, §5, §6).
 *
 * The genesis states settings by topic (who orders, who reads, limits) and the rule set
 * the log starts under; the authority domain rotates them later (a step of its signers, `domain_finality`,
 * `domain_privacy`, `authority_rules`). This module holds the shapes' checks, shared by `createLog`,
 * the genesis check and the authority fold, so that all three refuse the same records.
 */
import type { TopicIntroducer } from '@chronolog/kernel'
import { STANDARD_AUTHORITY_RULES_REF } from '@chronolog/authority'
import { DEFAULT_COST_SCHEDULE, type CostSchedule, type FactLabel, type OutboxRow, type ShownCheck } from '@chronolog/kernel'
import { assertKnownOptions, compareBytes, domainLookup, isTemplate, isTopicName, optionKeys, principalOf, ROOT_TOPIC, utf8, type PrincipalId } from '@chronolog/canonical'
import { AUTHORITY_DOMAIN } from './authority-values.js'
import { assertSettlementOptions, DEFAULT_SETTLEMENT, resolveSettlement, settlementPolicyProblem, type SettlementPolicy } from './log-anchors.js'
import type { AnchorBinding, DomainPrivacy, DomainRecord, LogSettings, OrderingLane, TopicOptions, TopicSettings, VerifierBinding } from './log-session-types.js'
import { REGISTRY_NAME, SEQUENCE_REGISTRY, STANDARD_REGISTRY, STANDARD_USES } from './program-registry.js'
import { genesisSignersProblem, type GenesisSigners } from './authority-signers.js'
import { isSequencePolicy, sequenceMembers, sequencePolicyProblem, type SequencePolicy } from './settled-sequence.js'

/** The position the genesis seeds every authority register at (`from` of a register's first segment). */
export const GENESIS_POSITION = 0

/** Most fuel one fact may spend folding when its domain names no `factFuel` (`ctx.meter` units). */
export const DEFAULT_FACT_FUEL = 1_000_000
/** The most a domain's `factFuel` may be. */
export const MAX_FACT_FUEL = 100_000_000

/** The most UTF-8 bytes an authority rule set's source may carry inline. */
export const RULE_SOURCE_MAX_BYTES = 64 * 1024

export const DEFAULT_DOMAIN_PRIVACY: DomainPrivacy = Object.freeze({
  content: 'public',
  authorTime: 'shown',
})

/** The anchor-quorum binding of a settlement policy (`notaryPolicy`, `committeePolicy` and the default): of a copy, so what its caller does with `policy` later changes no log. */
export function anchorBinding(policy: SettlementPolicy = DEFAULT_SETTLEMENT): AnchorBinding {
  return { verifier: 'anchor-quorum', policy: structuredClone(policy) }
}

/** The binding of a policy of either kind: a sequence policy's under the verifier of its kind. */
export function finalityBinding(policy: SettlementPolicy | SequencePolicy = DEFAULT_SETTLEMENT): VerifierBinding {
  return isSequencePolicy(policy) ? { verifier: policy.kind, policy } : anchorBinding(policy)
}

/** Whether voters settle each topic of a domain under this binding by itself. */
export const settlesTopics = ({ policy }: VerifierBinding): boolean => policy !== 'none' && !isSequencePolicy(policy) && policy.settles === 'topics'

/** The times that every place is named after where topics are settled singly, or null: they stay as the domain's first policy has them. */
export function topicTimes(binding: VerifierBinding): string | null {
  if (!settlesTopics(binding)) return null
  const { closingEveryMs, quietMs, maxFutureSkewMs } = resolveSettlement(binding.policy)!
  return `${closingEveryMs}/${quietMs}/${maxFutureSkewMs}`
}

/** The lane a finality policy orders: a sequence policy certifies batches, any other finalizes authored order. */
export function laneOfPolicy(policy: VerifierBinding['policy']): OrderingLane {
  return isSequencePolicy(policy) ? 'settled-sequence' : 'authored-order'
}

/** Whether a domain with these finality segments has an order of its own, or had one. */
export const hasOrder = (segments: readonly { readonly verifier: VerifierBinding }[] | undefined): boolean => segments?.some(s => isSequencePolicy(s.verifier.policy)) === true

/** Who orders under a finality, and by what kind of agreement: only a step of the log's signers changes it. Empty: nobody does. */
export const whoOrders = ({ policy }: VerifierBinding): string =>
  isSequencePolicy(policy) ? [policy.kind, ...sequenceMembers(policy).map(m => `${m.key}:${m.weight}`)].join() : ''

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array) && !(v instanceof Map)
const onlyKeys = (v: Record<string, unknown>, allowed: readonly string[]): boolean =>
  Object.keys(v).every(k => allowed.includes(k))

const GROUP_LABEL = /^(?:default|[0-9a-f]{64})$/u

/** The most registry names one domain lists. */
const MAX_USES = 64

/**
 * Why `binding` is not a verifier binding, or null: a 'finality' registry name (resolved by the fold
 * where the binding starts) with a valid, plain anchor or sequence policy.
 */
export function verifierBindingProblem(binding: unknown): string | null {
  if (!isPlainObject(binding) || !onlyKeys(binding, ['verifier', 'policy'])) return 'a binding is { verifier, policy }'
  if (typeof binding['verifier'] !== 'string' || !REGISTRY_NAME.test(binding['verifier'])) return `unknown verifier ${String(binding['verifier'])}`
  const policy = binding['policy']
  if (isSequencePolicy(policy)) return sequencePolicyProblem(policy)
  if (policy !== 'none') {
    if (!isPlainObject(policy) || !onlyKeys(policy, ['signers', 'quorum', 'quietMs', 'intervalMs', 'maxFutureSkewMs', 'equivocators', 'settles', 'closingEveryMs'])) return 'malformed policy'
    if (!isPlainObject(policy['signers']) || !onlyKeys(policy['signers'], ['roles', 'roleWeight', 'keys', 'present'])) return 'malformed policy signers'
  }
  return settlementPolicyProblem(policy as SettlementPolicy)
}

/** Why these are not a domain's readers, or null. */
function readersProblem(content: unknown): string | null {
  return content === 'public' || (isPlainObject(content) && onlyKeys(content, ['group']) && typeof content['group'] === 'string' && GROUP_LABEL.test(content['group'])) ? null
    : "readers are 'public' or { group } with a key-group label"
}
const authorTimeProblem = (time: unknown): string | null => time === 'shown' || time === 'sealed' ? null : "authorTime is 'shown' or 'sealed'"

/** Why `privacy` is not a domain privacy record (every field, nothing else), or null. */
export function domainPrivacyProblem(privacy: unknown): string | null {
  if (!isPlainObject(privacy) || !onlyKeys(privacy, ['content', 'authorTime'])) return 'malformed privacy'
  return readersProblem(privacy['content']) ?? authorTimeProblem(privacy['authorTime'])
}

/**
 * Why `uses` is not a list of registry names a domain uses, or null: at most 64, ascending and
 * distinct (one encoding per set, as the authority registers commit it).
 */
export function usesProblem(uses: unknown): string | null {
  if (!Array.isArray(uses) || uses.length > MAX_USES || !uses.every(n => typeof n === 'string' && REGISTRY_NAME.test(n))) {
    return `uses is a list of at most ${MAX_USES} registry names`
  }
  for (let i = 1; i < uses.length; i++) {
    if (!((uses[i - 1] as string) < (uses[i] as string))) return 'uses is ascending and distinct'
  }
  return null
}

/**
 * Why a genesis binding cannot start a domain, or null: its verifier must be a standard 'finality'
 * entry (a log's own entries come after its genesis) the domain lists, a sequence policy's the
 * embedded verifier of its kind.
 */
function genesisBindingProblem(binding: VerifierBinding, uses: readonly string[]): string | null {
  const known = isSequencePolicy(binding.policy) ? binding.verifier === binding.policy.kind && SEQUENCE_REGISTRY.has(binding.verifier)
    : STANDARD_REGISTRY.get(binding.verifier)?.registry === 'finality'
  if (!known) return `REGISTRY_NAME_UNKNOWN: no finality verifier ${binding.verifier}`
  if (!uses.includes(binding.verifier)) return `REGISTRY_NAME_UNLISTED: ${binding.verifier} is not listed`
  return null
}

/** Why `limits` are none that a topic can set, or null. */
function limitsProblem(limits: unknown): string | null {
  if (!isPlainObject(limits) || !onlyKeys(limits, ['fuel'])) return 'limits are { fuel }'
  const { fuel } = limits
  return fuel === undefined || (typeof fuel === 'number' && Number.isSafeInteger(fuel) && fuel > 0 && fuel <= MAX_FACT_FUEL) ? null : `limits.fuel is an integer in 1..${MAX_FACT_FUEL}`
}

/** Why these are not the settings of one topic, or null. */
function topicSettingsProblem(name: string, settings: unknown): string | null {
  if (!isPlainObject(settings) || !onlyKeys(settings, name === AUTHORITY_DOMAIN ? ['order'] : ['order', 'readers', 'authorTime', 'limits', 'allows'])) return 'malformed settings'
  const { order, readers, authorTime, limits, allows } = settings
  if (name === ROOT_TOPIC || name === AUTHORITY_DOMAIN) {
    if (order === undefined) return 'it has an order'
    // What a build allows by default changes with it, and a log's root goes by what it says itself
    if (name === ROOT_TOPIC && allows === undefined) return 'the root says what it allows'
  } else if (!isTopicName(name) || isTemplate(name)) return 'no topic can have this name'
  else if (order === undefined && readers === undefined) return 'it sets an order or readers'
  return (order === undefined ? null : verifierBindingProblem(order)) ?? (readers === undefined ? null : readersProblem(readers)) ?? (authorTime === undefined ? null : authorTimeProblem(authorTime))
    ?? (limits === undefined ? null : limitsProblem(limits)) ?? (allows === undefined ? null : usesProblem(allows))
}

/** What a log's settings come to. */
export interface LogDomains {
  /** Every domain once, that of the rules first and the root's after it. */
  readonly all: readonly DomainRecord[]
  /** Those that hold topics: all but the rules'. */
  readonly records: readonly DomainRecord[]
  readonly get: (domain: string) => DomainRecord | undefined
  /** The domain that a name is in: the nearest name at or above it that begins one, else the root (`domainLookup`). */
  readonly of: (name: string) => string
}
const DOMAINS = new WeakMap<LogSettings, LogDomains>()

/** The domains of a log with these settings, made once for each. */
export function domainsOf({ settings }: { readonly settings: LogSettings }): LogDomains {
  let made = DOMAINS.get(settings)
  if (made === undefined) {
    // A name stands before all below it, so what a topic goes by is there already
    const names = Object.keys(settings).filter(name => name !== ROOT_TOPIC && name !== AUTHORITY_DOMAIN).sort((a, b) => compareBytes(utf8(a), utf8(b)))
    const of = domainLookup(new Set(names)), found = new Map<string, DomainRecord>()
    const add = (domain: string, own: TopicSettings, above: Omit<DomainRecord, 'domain' | 'finality'> & { readonly finality?: VerifierBinding }): DomainRecord => {
      const factFuel = own.limits?.fuel ?? above.factFuel
      const record = {
        domain, finality: own.order ?? above.finality!,
        privacy: { content: own.readers ?? above.privacy.content, authorTime: own.authorTime ?? above.privacy.authorTime },
        ...(factFuel === undefined ? {} : { factFuel }), uses: own.allows ?? above.uses,
      }
      found.set(domain, record)
      return record
    }
    const none = { privacy: DEFAULT_DOMAIN_PRIVACY, uses: STANDARD_USES }
    const rules = add(AUTHORITY_DOMAIN, settings[AUTHORITY_DOMAIN]!, none), records = [add(ROOT_TOPIC, settings[ROOT_TOPIC]!, none)]
    for (const name of names) records.push(add(name, settings[name]!, found.get(of(name.slice(0, Math.max(0, name.lastIndexOf('/')))))!))
    DOMAINS.set(settings, made = { all: [rules, ...records], records, get: domain => found.get(domain), of })
  }
  return made
}

/**
 * Why a key that orders a domain is not free for it (`ORDERING_KEY_IN_USE`), or null. Batches and
 * committee votes are signed with a key that signs nothing else, so whoever steals it writes for
 * nobody, and replacing it touches no device. `policies`: every finality policy the log has or had.
 * `use`: what else the log knows the key as.
 */
export function orderingKeyProblem(policies: Iterable<VerifierBinding['policy']>, use: (keyHex: string) => string | null): string | null {
  const orders = new Set<string>(), closes = new Set<string>()
  for (const policy of policies) {
    if (isSequencePolicy(policy)) for (const m of sequenceMembers(policy)) orders.add(m.key)
    else if (policy !== 'none') for (const k of policy.signers.keys ?? []) closes.add(typeof k === 'string' ? k : k.key)
  }
  for (const key of orders) {
    const other = closes.has(principalOf(key)) ? 'signs what makes a domain in authored order final' : use(key)
    if (other !== null) return `ORDERING_KEY_IN_USE: a key that orders a domain signs nothing else, and ${key.slice(0, 16)} ${other}`
  }
  return null
}

/**
 * Why a genesis's records cannot start a log, or null: the settings of each topic valid, those of the root and the rules there,
 * the rule set the standard one, the finality of the rules in authored order, and no key that orders a
 * domain used for anything else.
 */
export function genesisRecordsProblem(genesis: {
  readonly authorityRules: unknown
  readonly signers: unknown
  readonly settings: unknown
  readonly creator: PrincipalId
  readonly grants: readonly { readonly subject: string }[]
  readonly trustedIssuers: readonly string[]
}): string | null {
  if (genesis.authorityRules !== STANDARD_AUTHORITY_RULES_REF) return 'AUTHORITY_RULES_UNKNOWN: the genesis starts under the standard rule set'
  const signers = genesisSignersProblem(genesis.signers)
  if (signers !== null) return `GENESIS_SIGNERS_INVALID: ${signers}`
  const { settings } = genesis
  if (!isPlainObject(settings) || !Object.hasOwn(settings, ROOT_TOPIC) || !Object.hasOwn(settings, AUTHORITY_DOMAIN)) return `SETTINGS_INVALID: a log sets something for ${ROOT_TOPIC} and for ${AUTHORITY_DOMAIN}`
  for (const [name, own] of Object.entries(settings)) {
    const problem = topicSettingsProblem(name, own)
    if (problem !== null) return `SETTINGS_INVALID: ${name}: ${problem}`
  }
  const { all } = domainsOf(genesis as { readonly settings: LogSettings }), [{ finality }] = all as readonly [DomainRecord]
  if (isSequencePolicy(finality.policy)) return `SETTINGS_INVALID: ${AUTHORITY_DOMAIN}: it stays in authored order`
  if (settlesTopics(finality)) return `SETTINGS_INVALID: ${AUTHORITY_DOMAIN}: it has no topics to settle`
  for (const r of all) {
    const binding = genesisBindingProblem(r.finality, r.uses)
    if (binding !== null) return binding
    const present = resolveSettlement(r.finality.policy)?.oneLiarIn ?? null
    if (present !== null && resolveSettlement(finality.policy)?.oneLiarIn !== present) return `SETTINGS_INVALID: ${r.domain}: members vote while they are there only where they do so in ${AUTHORITY_DOMAIN} too`
  }
  const policies = all.map(r => r.finality.policy)
  const { devices, proofs, helpers, by, roots, list } = genesis.signers as GenesisSigners
  const signs = new Set([...devices, ...Object.keys(proofs), ...Object.keys(helpers?.weights ?? {}), ...by, ...roots.keys, ...list.keys])
  return orderingKeyProblem(policies, key => principalOf(key) === genesis.creator ? 'is the creator’s device'
    : genesis.trustedIssuers.includes(key) ? 'signs guests in'
      : signs.has(principalOf(key)) ? 'has a say in who signs'
        : genesis.grants.some(g => g.subject === `pid:${principalOf(key)}`) ? 'holds a role' : null)
}

/** Throw the refusal `genesisRecordsProblem` names, if any. */
export function assertGenesisRecords(genesis: Parameters<typeof genesisRecordsProblem>[0]): void {
  const problem = genesisRecordsProblem(genesis)
  if (problem !== null) throw new Error(problem)
}

const TOPIC_OPTIONS = optionKeys<TopicOptions>()(['order', 'readers', 'authorTime', 'limits', 'allows'])
const READERS_OPTIONS = optionKeys<Exclude<DomainPrivacy['content'], 'public'>>()(['group'])
const LIMITS_OPTIONS = optionKeys<NonNullable<TopicSettings['limits']>>()(['fuel'])

/**
 * A genesis's settings from `createLog`'s: the root and the rules under `finality` where they name no order, the root with all that it allows
 * said (`STANDARD_USES`), and a topic under a sequence verifier that nothing above it allows with that one added. Refuses an option it does not
 * know (`OPTION_UNKNOWN:<key>`), at each level.
 */
export function settingsOf(options: Readonly<Record<string, TopicOptions>>, finality: SettlementPolicy): LogSettings {
  const out: [string, TopicSettings][] = []
  const allowed = new Map<string, readonly string[]>(), begin = new Set(Object.keys(options)), of = domainLookup(begin)
  for (const name of new Set([AUTHORITY_DOMAIN, ROOT_TOPIC, ...[...begin].sort()])) {
    const given = Object.hasOwn(options, name) ? options[name]! : {}, where = `settings of ${name}`
    assertKnownOptions(given, TOPIC_OPTIONS, where)
    if (!isSequencePolicy(given.order)) assertSettlementOptions(given.order, `${where} order`)
    assertKnownOptions(given.readers, READERS_OPTIONS, `${where} readers`)
    assertKnownOptions(given.limits, LIMITS_OPTIONS, `${where} limits`)
    const isRoot = name === ROOT_TOPIC, { order = isRoot || name === AUTHORITY_DOMAIN ? finality : undefined, ...own } = given
    const above = isRoot ? STANDARD_USES : allowed.get(of(name.slice(0, Math.max(0, name.lastIndexOf('/'))))) ?? STANDARD_USES
    const binding = order === undefined ? undefined : finalityBinding(order)
    const allows = own.allows ?? (binding !== undefined && !above.includes(binding.verifier) ? [...above, binding.verifier].sort() : above)
    allowed.set(name, allows)
    out.push([name, { ...own, ...(binding === undefined ? {} : { order: binding }), ...(isRoot || (name !== AUTHORITY_DOMAIN && allows !== above) ? { allows } : {}) }])
  }
  return Object.fromEntries(out)
}

/** `createLog`'s options for a log that starts with these settings (a copy of a log keeps them). */
export const settingsOptionsOf = (settings: LogSettings): Record<string, TopicOptions> =>
  Object.fromEntries(Object.entries(settings).map(([name, { order, ...own }]) => [name, { ...own, ...(order === undefined ? {} : { order: order.policy }) }]))

/** The fact label a domain's content travels under: `public`, or its key group. */
export function domainLabel(record: Pick<DomainRecord, 'privacy'>): FactLabel
export function domainLabel(record: Pick<DomainRecord, 'privacy'> | undefined): FactLabel | undefined
export function domainLabel(record: Pick<DomainRecord, 'privacy'> | undefined): FactLabel | undefined {
  if (record === undefined) return undefined
  const content = record.privacy.content
  return content === 'public' ? 'public' : content.group
}

/** A domain's per-fact fuel budget. */
export function factFuelOf(record: Pick<DomainRecord, 'factFuel'> | undefined): number {
  return record?.factFuel ?? DEFAULT_FACT_FUEL
}

/**
 * What a domain's fold engine is built from: its name and label, its log (and the log's
 * family root, once its genesis is known), and a cost schedule whose per-fact cap admits the
 * domain's `factFuel` (the default schedule while it fits).
 */
export function foldEngineOptionsOf(record: DomainRecord, log: {
  readonly logId: string
  readonly familyRootLogId?: string
  readonly shown?: ShownCheck
  readonly introducer?: TopicIntroducer
  readonly privateOutboxMarks?: (domain: string, receiver: string, id: string, row: OutboxRow, targetTopic: string, ownLog: Uint8Array) => readonly Uint8Array[]
}): {
  readonly domain: string
  readonly label: FactLabel
  readonly logId: string
  readonly familyRootLogId?: string
  readonly costSchedule?: CostSchedule
  readonly shown?: ShownCheck
  readonly privateOutboxMarks?: (receiver: string, id: string, row: OutboxRow, targetTopic: string, ownLog: Uint8Array) => readonly Uint8Array[]
} {
  const fuel = factFuelOf(record)
  const privMarks = log.privateOutboxMarks
  return {
    domain: record.domain,
    label: domainLabel(record),
    logId: log.logId,
    ...(log.familyRootLogId !== undefined ? { familyRootLogId: log.familyRootLogId } : {}),
    ...(log.shown !== undefined ? { shown: log.shown } : {}),
    ...(log.introducer !== undefined ? { introducer: log.introducer } : {}),
    ...(privMarks !== undefined ? {
      privateOutboxMarks: (receiver, id, row, targetTopic, ownLog) => privMarks(record.domain, receiver, id, row, targetTopic, ownLog),
    } : {}),
    ...(fuel > DEFAULT_COST_SCHEDULE.perPartMaxFuel ? {
      costSchedule: {
        ...DEFAULT_COST_SCHEDULE,
        perPartMaxFuel: fuel,
        perFactMaxFuel: Math.max(DEFAULT_COST_SCHEDULE.perFactMaxFuel, fuel),
      },
    } : {}),
  }
}

/** The segment in force at `position`: the last starting at or before it (the first one before any). */
export function segmentAt<S extends { readonly from: number }>(segments: readonly S[] | undefined, position: number): S | undefined {
  if (segments === undefined || segments.length === 0) return undefined
  let found = segments[0]!
  for (const s of segments) {
    if (s.from > position) break
    found = s
  }
  return found
}

export type { AnchorBinding, DomainPrivacy, DomainRecord, OrderingLane, VerifierBinding }
