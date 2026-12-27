/**
 * What topics set, and the domains that follow from it (docs/ONE_TREE.md, docs/SOVEREIGN_DOMAINS.md §1, §5, §6).
 *
 * The genesis states settings by topic (who orders, who reads, limits) and the rule set
 * the log starts under; the rules change them later (`settings`, and who orders by a step of the log's signers; `authority_rules`).
 * This module holds the shapes' checks and works the domains out, for `createLog`, the genesis check and the rules alike,
 * so that all three refuse the same settings and come to the same domains.
 */
import type { TopicIntroducer } from '@chronolog/kernel'
import { STANDARD_AUTHORITY_RULES_REF } from '@chronolog/authority'
import { encodeKernelCbor, type FactLabel, type GuestLimits, type OutboxRow, type ShownCheck } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, assertKnownOptions, compareBytes, domainLookup, equalBytes, isTemplate, isTopicName, optionKeys, principalOf, ROOT_TOPIC, utf8, type PrincipalId, type StepName } from '@chronolog/canonical'
import { tryParseCasRef } from '@chronolog/records'
import type { FinalitySegment } from './datalog-authority.js'
import { DEFAULT_GUEST_LIMITS, parseGuestLimits } from './authority-values.js'
import { assertSettlementOptions, DEFAULT_SETTLEMENT, resolveSettlement, settlementPolicyProblem, type SettlementPolicy } from './log-anchors.js'
import type { AnchorBinding, DomainPrivacy, DomainRecord, LogSettings, OrderingLane, TopicLimits, TopicOptions, TopicSettings, VerifierBinding } from './log-session-types.js'
import { REGISTRY_NAME, SEQUENCE_REGISTRY, STANDARD_REGISTRY, STANDARD_USES } from './program-registry.js'
import { genesisSignersProblem, type GenesisSigners } from './authority-signers.js'
import { isSequencePolicy, sequenceMembers, sequencePolicyProblem, type SequencePolicy } from './settled-sequence.js'

/** The position the genesis seeds every authority register at (`from` of a register's first segment). */
export const GENESIS_POSITION = 0

/** Most fuel one fact may spend folding where nothing says otherwise (`ctx.meter` units). */
export const DEFAULT_FACT_FUEL = 1_000_000
/** The most that `limits.fuel` can be. */
export const MAX_FACT_FUEL = 100_000_000

/** The most UTF-8 bytes an authority rule set's source may carry inline. */
export const RULE_SOURCE_MAX_BYTES = 64 * 1024

/** The longest that a branch goes on without the rules (`TopicSettings.rulesMs`): ten years. */
const MAX_RULES_MS = 3_650 * 86_400_000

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
  if (!isPlainObject(limits) || !onlyKeys(limits, ['fuel', 'guests'])) return 'limits are { fuel, guests }'
  const { fuel, guests } = limits
  if (fuel !== undefined && !(typeof fuel === 'number' && Number.isSafeInteger(fuel) && fuel > 0 && fuel <= MAX_FACT_FUEL)) return `limits.fuel is an integer in 1..${MAX_FACT_FUEL}`
  return guests === undefined || parseGuestLimits(guests) !== null ? null : 'limits.guests are none'
}
const rulesMsProblem = (ms: unknown): string | null => Number.isSafeInteger(ms) && (ms as number) > 0 && (ms as number) <= MAX_RULES_MS ? null : `rulesMs is an integer in 1..${MAX_RULES_MS}`

const SETTINGS = { order: verifierBindingProblem, readers: readersProblem, authorTime: authorTimeProblem, limits: limitsProblem, allows: usesProblem, rulesMs: rulesMsProblem } as const satisfies Record<keyof TopicSettings, (value: unknown) => string | null>

/** Why these are no settings, whichever topic they are for, or null: each valid by itself. */
export function settingsProblem(settings: unknown): string | null {
  if (!isPlainObject(settings) || !onlyKeys(settings, Object.keys(SETTINGS))) return 'malformed settings'
  for (const [name, problem] of Object.entries(SETTINGS)) {
    const why = settings[name] === undefined ? null : problem(settings[name])
    if (why !== null) return why
  }
  return null
}

/** The name whose settings those of `name` go on from, where there are any: `game/*` for `game/7` (`TopicSettings`). */
export const templateAbove = (name: string): string => `${name.slice(0, Math.max(0, name.lastIndexOf('/')))}/*`
/** Whether settings can stand under `name`: a topic, or all right below one. */
export const isSettingsName = (name: string): boolean => { const own = name.endsWith('/*') ? name.slice(0, -2) : name; return isTopicName(own) && !isTemplate(own) }

/** Why these are not the settings that `name` can begin with, or null. */
function topicSettingsProblem(name: string, settings: unknown): string | null {
  const problem = settingsProblem(settings)
  if (problem !== null) return problem
  const { order, readers, allows } = settings as TopicSettings
  if (name === ROOT_TOPIC || name === AUTHORITY_DOMAIN) {
    if (order === undefined) return 'it has an order'
    if (name === AUTHORITY_DOMAIN) return onlyKeys(settings as Record<string, unknown>, ['order']) ? null : 'the rules have an order and nothing else'
    // What a build allows by default changes with it, and a log's root goes by what it says itself
    return allows === undefined ? 'the root says what it allows' : null
  }
  if (!isSettingsName(name)) return 'no topic can have this name'
  return order === undefined && readers === undefined ? 'it sets an order or readers' : null
}

/** A guest limit is tighter where it is less, and these two where they are longer. */
const LONGER: ReadonlySet<string> = new Set<keyof GuestLimits>(['windowMs', 'newKeyMs'])
const tighter = (name: string, a: number, b: number): number => (LONGER.has(name) ? Math.max(a, b) : Math.min(a, b))
/** What guests may write under these limits. */
export const guestsOf = (limits: TopicLimits): GuestLimits => ({ ...DEFAULT_GUEST_LIMITS, ...limits.guests })
/** Most fuel one fact may spend folding under these limits. */
export const fuelOf = (limits: TopicLimits | undefined): number => limits?.fuel ?? DEFAULT_FACT_FUEL

/** What is left of a topic's own limits below these. */
function limitsWithin({ fuel, guests }: TopicLimits, above: TopicLimits): TopicLimits {
  const most = fuel === undefined ? above.fuel : Math.min(fuel, fuelOf(above)), all = guestsOf(above) as unknown as Readonly<Record<string, number>>
  const counts = guests === undefined ? above.guests : { ...above.guests, ...Object.fromEntries(Object.entries(guests).map(([name, n]) => [name, tighter(name, n, all[name]!)])) }
  return { ...(most === undefined ? {} : { fuel: most }), ...(counts === undefined ? {} : { guests: counts }) }
}

/** Why a topic can't set this below a topic that comes to `above`: what one may use and how much of it only gets less on the way down. Null: it can. */
export function widerProblem({ limits, allows }: TopicSettings, above: Pick<DomainRecord, 'domain' | 'limits' | 'uses'>): string | null {
  const more = allows?.filter(name => !above.uses.includes(name)) ?? []
  if (more.length > 0) return `${above.domain} does not allow ${more.join(', ')}`
  if (limits === undefined) return null
  const { fuel, guests } = limits, all = guestsOf(above.limits) as unknown as Readonly<Record<string, number>>
  if (fuel !== undefined && fuel > fuelOf(above.limits)) return `${above.domain} gives a fact ${fuelOf(above.limits)} fuel`
  const looser = Object.entries(guests ?? {}).find(([name, n]) => tighter(name, n, all[name]!) !== n)
  return looser === undefined ? null : `${above.domain} gives guests ${looser[0]} ${all[looser[0]]}`
}

const place = (name: string): number => (name === AUTHORITY_DOMAIN ? 0 : name === ROOT_TOPIC ? 1 : 2)
/** Names with settings in the one order that everybody goes through them: the rules, the root, and each before what is below it. */
export const inOrder = (names: Iterable<string>): string[] => [...names].sort((a, b) => place(a) - place(b) || compareBytes(utf8(a), utf8(b)))

/** Of names with settings those that begin a domain: not `game/*`. */
export function* begun(names: Iterable<string>): Generator<string> { for (const name of names) if (!isTemplate(name)) yield name }

/** Domains by name. A log can have very many, so each is looked at when it is asked for, and all of them only for who needs them all. */
export class Domains {
  readonly #names: () => Iterable<string>
  readonly #find: (domain: string) => DomainRecord | undefined
  readonly #found = new Map<string, DomainRecord>()
  #all: readonly DomainRecord[] | undefined
  #records: readonly DomainRecord[] | undefined
  #open: boolean | undefined

  constructor(names: () => Iterable<string>, find: (domain: string) => DomainRecord | undefined) {
    this.#names = names
    this.#find = find
  }

  get(domain: string): DomainRecord | undefined {
    let record = this.#found.get(domain)
    if (record === undefined && (record = this.#find(domain)) !== undefined) this.#found.set(domain, record)
    return record
  }
  /** Every one of them, that of the rules first and the root's after it. */
  get all(): readonly DomainRecord[] { return this.#all ??= inOrder(this.#names()).map(name => this.get(name)!) }
  /** Those that hold topics: neither the rules nor `game/*`. */
  get records(): readonly DomainRecord[] { return this.#records ??= this.among(inOrder(this.#names())) }
  /** Those with these names that hold topics. */
  among(names: Iterable<string>): DomainRecord[] { return [...names].flatMap(name => (holdsTopics(name) ? this.get(name) : undefined) ?? []) }
  /** Whether anybody can read one that holds topics. */
  get open(): boolean {
    if (this.#open === undefined) {
      this.#open = false
      for (const name of this.#names()) if (holdsTopics(name) && this.get(name)!.privacy.content === 'public') { this.#open = true; break }
    }
    return this.#open
  }
}
const holdsTopics = (name: string): boolean => name !== AUTHORITY_DOMAIN && !isTemplate(name)

/** What a log's settings come to, by the names that have some: `all` has names like `game/*` too. */
export class LogDomains extends Domains {
  readonly #settings: Settings

  constructor(settings: Settings) {
    super(() => settings.keys(), domain => { const own = settings.get(domain); return own && this.#comesTo(domain, own) })
    this.#settings = settings
  }

  /** The domain that a name is in: the nearest name at or above it that begins one, else the root (`domainLookup`). */
  readonly of = domainLookup({ has: name => this.#settings.has(name) && !isTemplate(name) })
  /** What the settings of a topic other than the root leave out is that of `game/*` where the log says something for it, and else of the domain that the name above it is in. */
  above(name: string): DomainRecord { return (isTemplate(name) ? undefined : this.get(templateAbove(name))) ?? this.get(this.of(name.slice(0, Math.max(0, name.lastIndexOf('/')))))! }

  #comesTo(domain: string, own: TopicSettings): DomainRecord {
    const isRoot = domain === ROOT_TOPIC, none = { privacy: DEFAULT_DOMAIN_PRIVACY, limits: {}, uses: STANDARD_USES }
    // The rules may use what the root allows, and anybody can read who is on the log (`isOpen`)
    const over: Omit<DomainRecord, 'domain' | 'finality'> & { readonly finality?: VerifierBinding } = isRoot ? none
      : domain === AUTHORITY_DOMAIN ? { ...none, limits: this.get(ROOT_TOPIC)!.limits, uses: this.get(ROOT_TOPIC)!.uses } : this.above(domain)
    const rulesMs = own.rulesMs ?? over.rulesMs
    return {
      domain, finality: own.order ?? over.finality!,
      privacy: { content: own.readers ?? over.privacy.content, authorTime: own.authorTime ?? over.privacy.authorTime },
      limits: own.limits === undefined ? over.limits : isRoot ? own.limits : limitsWithin(own.limits, over.limits),
      ...(rulesMs === undefined ? {} : { rulesMs }),
      uses: own.allows === undefined ? over.uses : isRoot ? own.allows : own.allows.filter(name => over.uses.includes(name)),
    }
  }
}
type Settings = Pick<ReadonlyMap<string, TopicSettings>, 'get' | 'has' | 'keys'>
const DOMAINS = new WeakMap<LogSettings, LogDomains>()

/** The domains of a log with these settings, made once for each. */
export function domainsOf({ settings }: { readonly settings: LogSettings }): LogDomains {
  let made = DOMAINS.get(settings)
  if (made === undefined) DOMAINS.set(settings, made = new LogDomains(new Map(Object.entries(settings))))
  return made
}

/** Why the limits of a domain can't stand together as they come to, or null. */
export const limitsTogetherProblem = ({ domain, limits }: Pick<DomainRecord, 'domain' | 'limits'>): string | null =>
  limits.guests === undefined || parseGuestLimits(limits.guests) !== null ? null : `the limits of ${domain} for guests don't fit together`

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
 * the rule set the standard one, an interpreter named, the finality of the rules in authored order, and no key that orders a
 * domain used for anything else.
 */
export function genesisRecordsProblem(genesis: {
  readonly authorityRules: unknown
  readonly interpreter: unknown
  readonly signers: unknown
  readonly settings: unknown
  readonly creator: PrincipalId
  readonly grants: readonly { readonly subject: string }[]
  readonly trustedIssuers: readonly string[]
}): string | null {
  if (genesis.authorityRules !== STANDARD_AUTHORITY_RULES_REF) return 'AUTHORITY_RULES_UNKNOWN: the genesis starts under the standard rule set'
  if (typeof genesis.interpreter !== 'string' || tryParseCasRef(genesis.interpreter) === null) return 'INTERPRETER_UNKNOWN: the genesis names the interpreter of its JavaScript reducers by its content'
  const signers = genesisSignersProblem(genesis.signers)
  if (signers !== null) return `GENESIS_SIGNERS_INVALID: ${signers}`
  const { settings } = genesis
  if (!isPlainObject(settings) || !Object.hasOwn(settings, ROOT_TOPIC) || !Object.hasOwn(settings, AUTHORITY_DOMAIN)) return `SETTINGS_INVALID: a log sets something for ${ROOT_TOPIC} and for ${AUTHORITY_DOMAIN}`
  for (const [name, own] of Object.entries(settings)) {
    const problem = topicSettingsProblem(name, own)
    if (problem !== null) return `SETTINGS_INVALID: ${name}: ${problem}`
  }
  const domains = domainsOf(genesis as { readonly settings: LogSettings }), { all } = domains, [{ finality }] = all as readonly [DomainRecord]
  for (const r of all) {
    const problem = (r.domain === ROOT_TOPIC ? null : widerProblem((settings as LogSettings)[r.domain]!, domains.above(r.domain))) ?? limitsTogetherProblem(r)
    if (problem !== null) return `SETTINGS_INVALID: ${r.domain}: ${problem}`
  }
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

const TOPIC_OPTIONS = optionKeys<TopicOptions>()(['order', 'readers', 'authorTime', 'limits', 'allows', 'rulesMs'])
const READERS_OPTIONS = optionKeys<Exclude<DomainPrivacy['content'], 'public'>>()(['group'])
const LIMITS_OPTIONS = optionKeys<TopicLimits>()(['fuel', 'guests'])

/**
 * Where the topic `name` is read: the nearest domain at or above it that has it. That is another than the one the name is in (`domainOf`) for a topic made
 * while a domain began above it. It stays where it was made, and nothing is written there any more (docs/TOPIC_TREE.md). Undefined: no domain has it.
 */
export function domainWith(name: string, has: (domain: string) => boolean): string | undefined {
  for (let at = name; at !== ''; at = at.slice(0, Math.max(0, at.lastIndexOf('/')))) if (has(at)) return at
  return has(ROOT_TOPIC) ? ROOT_TOPIC : undefined
}

/** What the topic `name` sets, from an app's options for it. Refuses an option it does not know (`OPTION_UNKNOWN:<key>`), at each level. */
export function topicSettingsOf(name: string, given: TopicOptions): TopicSettings {
  const where = `settings of ${name}`
  assertKnownOptions(given, TOPIC_OPTIONS, where)
  const { order, ...own } = given
  if (!isSequencePolicy(order)) assertSettlementOptions(order, `${where} order`)
  assertKnownOptions(own.readers, READERS_OPTIONS, `${where} readers`)
  assertKnownOptions(own.limits, LIMITS_OPTIONS, `${where} limits`)
  return { ...own, ...(order === undefined ? {} : { order: finalityBinding(order) }) }
}

/**
 * A genesis's settings from `createLog`'s: the root and the rules under `finality` where they name no order, the root with all that it allows
 * said: unless it names that itself, `STANDARD_USES` and each verifier that a domain of the log starts under.
 */
export function settingsOf(options: Readonly<Record<string, TopicOptions>>, finality: SettlementPolicy): LogSettings {
  const out: [string, TopicSettings][] = [], verifiers = new Set(STANDARD_USES)
  for (const name of new Set([AUTHORITY_DOMAIN, ROOT_TOPIC, ...Object.keys(options).sort()])) {
    const given = Object.hasOwn(options, name) ? options[name]! : {}, own = topicSettingsOf(name, name === ROOT_TOPIC || name === AUTHORITY_DOMAIN ? { ...given, order: given.order ?? finality } : given)
    if (own.order !== undefined) verifiers.add(own.order.verifier)
    out.push([name, own])
  }
  return Object.fromEntries(out.map(([name, own]) => [name, name === ROOT_TOPIC && own.allows === undefined ? { ...own, allows: [...verifiers].sort() } : own]))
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

/**
 * What a domain's fold engine is built from: its name and label, its log (and the log's
 * family root, once its genesis is known).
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
  readonly shown?: ShownCheck
  readonly privateOutboxMarks?: (receiver: string, id: string, row: OutboxRow, targetTopic: string, ownLog: Uint8Array) => readonly Uint8Array[]
} {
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
  }
}

/** Segments with `segment` appended; a later change from the same position replaces the earlier one. */
export function withSegment<S extends { readonly from: number }>(segments: readonly S[], segment: S): readonly S[] {
  return segments.at(-1)?.from === segment.from ? [...segments.slice(0, -1), segment] : [...segments, segment]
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

export const equal = (a: unknown, b: unknown): boolean => a === b || equalBytes(encodeKernelCbor(a ?? null), encodeKernelCbor(b ?? null))
/** The segment that a domain goes on with once it stands as the record says. `own`: what its topic says itself. */
export const finalityFrom = ({ finality, rulesMs }: DomainRecord, own: TopicSettings, from: number, { number, hash }: StepName): FinalitySegment =>
  ({ from, verifier: finality, step: { number, hash }, ...(rulesMs === undefined ? {} : { rulesMs }), ...(own.order === undefined ? {} : { own: true }) })
/** How old the rules can be that a domain goes by under this order. */
export const rulesAgeOf = ({ verifier: { policy }, rulesMs }: { readonly verifier: VerifierBinding; readonly rulesMs?: number }): number | undefined => rulesMs ?? (isSequencePolicy(policy) ? policy.windowMs : undefined)
export const sameFinality = (a: FinalitySegment, b: FinalitySegment): boolean => a.own === b.own && rulesAgeOf(a) === rulesAgeOf(b) && equal(a.verifier, b.verifier)
