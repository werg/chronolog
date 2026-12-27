/**
 * Domain records (docs/SOVEREIGN_DOMAINS.md §1, §5, §6).
 *
 * The genesis states each domain's initial record (its lane, finality and privacy) and the rule set
 * the log starts under; the authority domain rotates them later (a step of its signers, `domain_finality`,
 * `domain_privacy`, `authority_rules`). This module holds the shapes' checks, shared by `createLog`,
 * the genesis check and the authority fold, so that all three refuse the same records.
 */
import type { TopicIntroducer } from '@chronolog/kernel'
import { STANDARD_AUTHORITY_RULES_REF } from '@chronolog/authority'
import { DEFAULT_COST_SCHEDULE, type CostSchedule, type FactLabel, type OutboxRow, type ShownCheck } from '@chronolog/kernel'
import { assertKnownOptions, optionKeys, principalOf, type PrincipalId } from '@chronolog/canonical'
import { assertSettlementOptions, DEFAULT_SETTLEMENT, resolveSettlement, settlementPolicyProblem, type SettlementPolicy } from './log-anchors.js'
import type { AnchorBinding, DomainOptions, DomainPrivacy, DomainRecord, OrderingLane, VerifierBinding } from './log-session-types.js'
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
  author: 'shown',
  hostView: 'store-and-relay',
  disclosure: Object.freeze({ exports: 'none' }),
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

const DOMAIN_NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u
const TOPIC_NAME = /^[^\s\0]{1,256}$/u
const GROUP_LABEL = /^(?:default|[0-9a-f]{64})$/u
const MAX_TOPICS = 1024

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

/** Why `privacy` is not a domain privacy record (every field, nothing else), or null. */
export function domainPrivacyProblem(privacy: unknown): string | null {
  if (!isPlainObject(privacy) || !onlyKeys(privacy, ['content', 'authorTime', 'author', 'hostView', 'disclosure'])) return 'malformed privacy'
  const content = privacy['content']
  if (content !== 'public') {
    if (!isPlainObject(content) || !onlyKeys(content, ['group']) || typeof content['group'] !== 'string' || !GROUP_LABEL.test(content['group'])) {
      return "content is 'public' or { group } with a key-group label"
    }
  }
  if (privacy['authorTime'] !== 'shown' && privacy['authorTime'] !== 'sealed') return "authorTime is 'shown' or 'sealed'"
  if (privacy['author'] !== 'shown' && privacy['author'] !== 'pseudonym') return "author is 'shown' or 'pseudonym'"
  if (privacy['hostView'] !== 'store-and-relay' && privacy['hostView'] !== 'opaque') return "hostView is 'store-and-relay' or 'opaque'"
  const disclosure = privacy['disclosure']
  if (!isPlainObject(disclosure) || !onlyKeys(disclosure, ['exports']) || !['none', 'consented', 'public'].includes(disclosure['exports'] as string)) {
    return "disclosure is { exports: 'none' | 'consented' | 'public' }"
  }
  return null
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

/** Why `fuel` cannot be a domain's `factFuel` (`DOMAIN_FACT_FUEL_INVALID`), or null. */
export function factFuelProblem(fuel: unknown): string | null {
  if (fuel === undefined) return null
  if (typeof fuel !== 'number' || !Number.isSafeInteger(fuel) || fuel <= 0 || fuel > MAX_FACT_FUEL) {
    return `DOMAIN_FACT_FUEL_INVALID: factFuel must be an integer in 1..${MAX_FACT_FUEL}`
  }
  return null
}

/** Why `domainRefs` is not a valid sibling-domain allowlist, or null (omitted: all sibling domains allowed). */
export function domainRefsProblem(domainRefs: unknown): string | null {
  if (domainRefs === undefined) return null
  if (!Array.isArray(domainRefs) || domainRefs.length > MAX_USES || !domainRefs.every(d => typeof d === 'string' && DOMAIN_NAME.test(d))) {
    return `DOMAIN_REFS_INVALID: domainRefs is a list of at most ${MAX_USES} domain names`
  }
  for (let i = 1; i < domainRefs.length; i++) {
    if (!((domainRefs[i - 1] as string) < (domainRefs[i] as string))) return 'DOMAIN_REFS_INVALID: domainRefs is ascending and distinct'
  }
  return null
}

/** Why `record` is not a valid domain record, or null (prefixed with its refusal code). */
export function domainRecordProblem(record: unknown): string | null {
  if (!isPlainObject(record) || !onlyKeys(record, ['domain', 'topics', 'isDefaultDomain', 'finality', 'privacy', 'factFuel', 'uses', 'domainRefs'])) {
    return 'DOMAIN_RECORD_INVALID: malformed domain record'
  }
  const { domain, topics } = record
  if (typeof domain !== 'string' || !DOMAIN_NAME.test(domain)) return `DOMAIN_RECORD_INVALID: domain name ${String(domain)}`
  if (!Array.isArray(topics) || topics.length > MAX_TOPICS || !topics.every(t => typeof t === 'string' && TOPIC_NAME.test(t)) || new Set(topics).size !== topics.length) {
    return `DOMAIN_RECORD_INVALID: topics of ${domain}`
  }
  if (typeof record['isDefaultDomain'] !== 'boolean') return `DOMAIN_RECORD_INVALID: isDefaultDomain of ${domain}`
  const finality = verifierBindingProblem(record['finality'])
  if (finality !== null) return `DOMAIN_FINALITY_INVALID: ${domain}: ${finality}`
  const privacy = domainPrivacyProblem(record['privacy'])
  if (privacy !== null) return `DOMAIN_PRIVACY_INVALID: ${domain}: ${privacy}`
  const uses = usesProblem(record['uses'])
  if (uses !== null) return `DOMAIN_RECORD_INVALID: ${domain}: ${uses}`
  const refs = domainRefsProblem(record['domainRefs'])
  if (refs !== null) return refs
  return factFuelProblem(record['factFuel'])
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
 * Why a genesis's records cannot start a log, or null: each domain record valid, names distinct and
 * not the authority domain's, topics in one domain each, at most one domain marked default, the rule
 * set the standard one, the authority domain's finality a valid binding, and no key that orders a
 * domain used for anything else.
 */
export function genesisRecordsProblem(genesis: {
  readonly authorityRules: unknown
  readonly authorityFinality: unknown
  readonly signers: unknown
  readonly domains: unknown
  readonly creator: PrincipalId
  readonly grants: readonly { readonly subject: string }[]
  readonly trustedIssuers: readonly string[]
  readonly signals: unknown
}, authorityDomain: string): string | null {
  if (genesis.authorityRules !== STANDARD_AUTHORITY_RULES_REF) return 'AUTHORITY_RULES_UNKNOWN: the genesis starts under the standard rule set'
  const signers = genesisSignersProblem(genesis.signers)
  if (signers !== null) return `GENESIS_SIGNERS_INVALID: ${signers}`
  const finality = verifierBindingProblem(genesis.authorityFinality)
  if (finality !== null) return `DOMAIN_FINALITY_INVALID: ${authorityDomain}: ${finality}`
  const authorityBinding = genesisBindingProblem(genesis.authorityFinality as VerifierBinding, STANDARD_USES)
  if (authorityBinding !== null) return authorityBinding
  if (isSequencePolicy((genesis.authorityFinality as VerifierBinding).policy)) return `DOMAIN_FINALITY_INVALID: ${authorityDomain} stays in authored order`
  if (settlesTopics(genesis.authorityFinality as VerifierBinding)) return `DOMAIN_FINALITY_INVALID: ${authorityDomain} has no topics to settle`
  if (!Array.isArray(genesis.domains) || genesis.domains.length === 0) return 'DOMAIN_RECORD_INVALID: a log has at least one domain'
  const names = new Set<string>([authorityDomain])
  const topics = new Set<string>()
  let marked: string | null = null
  for (const record of genesis.domains as unknown[]) {
    const problem = domainRecordProblem(record)
    if (problem !== null) return problem
    const r = record as DomainRecord
    const binding = genesisBindingProblem(r.finality, r.uses)
    if (binding !== null) return binding
    const present = resolveSettlement(r.finality.policy)?.oneLiarIn ?? null
    if (present !== null && resolveSettlement((genesis.authorityFinality as VerifierBinding).policy)?.oneLiarIn !== present) return `DOMAIN_FINALITY_INVALID: ${r.domain}: members vote while they are there only where they do so in ${authorityDomain} too`
    if (names.has(r.domain)) return `DOMAIN_RECORD_INVALID: domain ${r.domain} is named twice or is reserved`
    names.add(r.domain)
    if (r.isDefaultDomain === true) {
      if (marked !== null) return `DOMAIN_RECORD_INVALID: domains ${marked} and ${r.domain} are both marked default`
      marked = r.domain
    }
    for (const t of r.topics) {
      if (topics.has(t)) return `DOMAIN_RECORD_INVALID: topic ${t} is in two domains`
      topics.add(t)
    }
  }
  if (marked === null) return 'DOMAIN_RECORD_INVALID: one of a log\'s domains is marked default'
  if (genesis.signals === authorityDomain || !names.has(genesis.signals as string)) return 'GENESIS_SIGNALS_INVALID: signals name one of the genesis\'s domains'
  const policies = [genesis.authorityFinality as VerifierBinding, ...(genesis.domains as DomainRecord[]).map(r => r.finality)].map(b => b.policy)
  const { devices, proofs, helpers, by, roots, list } = genesis.signers as GenesisSigners
  const signs = new Set([...devices, ...Object.keys(proofs), ...Object.keys(helpers?.weights ?? {}), ...by, ...roots.keys, ...list.keys])
  return orderingKeyProblem(policies, key => principalOf(key) === genesis.creator ? 'is the creator’s device'
    : genesis.trustedIssuers.includes(key) ? 'signs guests in'
      : signs.has(principalOf(key)) ? 'has a say in who signs'
        : genesis.grants.some(g => g.subject === `pid:${principalOf(key)}`) ? 'holds a role' : null)
}

/** Throw the refusal `genesisRecordsProblem` names, if any. */
export function assertGenesisRecords(genesis: Parameters<typeof genesisRecordsProblem>[0], authorityDomain: string): void {
  const problem = genesisRecordsProblem(genesis, authorityDomain)
  if (problem !== null) throw new Error(problem)
}

/** A domain's record from `createLog`'s options: defaults filled in, then checked (throws its refusal code). */
const DOMAIN_OPTIONS = optionKeys<DomainOptions>()(['domain', 'topics', 'isDefaultDomain', 'finality', 'privacy', 'factFuel', 'uses', 'domainRefs'])
const DOMAIN_PRIVACY_OPTIONS = optionKeys<DomainPrivacy>()(['content', 'authorTime', 'author', 'hostView', 'disclosure'])
const CONTENT_GROUP_OPTIONS = optionKeys<Exclude<DomainPrivacy['content'], 'public'>>()(['group'])
const DISCLOSURE_OPTIONS = optionKeys<DomainPrivacy['disclosure']>()(['exports'])

/** Refuse a domain's options with a key they do not know (`OPTION_UNKNOWN:<key>`), at each level. */
function assertDomainOptions(options: DomainOptions): void {
  const where = `domain ${String(options?.domain)}`
  assertKnownOptions(options, DOMAIN_OPTIONS, where)
  if (!isSequencePolicy(options.finality)) assertSettlementOptions(options.finality, `${where} finality`)
  assertKnownOptions(options.privacy, DOMAIN_PRIVACY_OPTIONS, `${where} privacy`)
  assertKnownOptions(options.privacy?.content, CONTENT_GROUP_OPTIONS, `${where} privacy.content`)
  assertKnownOptions(options.privacy?.disclosure, DISCLOSURE_OPTIONS, `${where} privacy.disclosure`)
}

export function domainRecordOf(options: DomainOptions, finality: SettlementPolicy = DEFAULT_SETTLEMENT): DomainRecord {
  assertDomainOptions(options)
  const binding = finalityBinding(options.finality ?? finality)
  const record: DomainRecord = {
    domain: options.domain,
    topics: [...options.topics],
    isDefaultDomain: options.isDefaultDomain ?? false,
    finality: binding,
    privacy: {
      ...DEFAULT_DOMAIN_PRIVACY,
      ...options.privacy,
      disclosure: { ...(options.privacy?.disclosure ?? DEFAULT_DOMAIN_PRIVACY.disclosure) },
    },
    ...(options.factFuel !== undefined ? { factFuel: options.factFuel } : {}),
    uses: [...(options.uses ?? (isSequencePolicy(binding.policy) ? [...STANDARD_USES, binding.verifier].sort() : STANDARD_USES))],
    ...(options.domainRefs !== undefined ? { domainRefs: [...new Set(options.domainRefs)].sort() } : {}),
  }
  const problem = domainRecordProblem(record)
  if (problem !== null) throw new Error(problem)
  return record
}

/** `createLog`'s options for a domain that starts as `record` does (a copy of a log keeps its domains). */
export function domainOptionsOf(record: DomainRecord): DomainOptions {
  return {
    domain: record.domain,
    topics: record.topics,
    isDefaultDomain: record.isDefaultDomain,
    finality: record.finality.policy,
    privacy: record.privacy,
    ...(record.factFuel !== undefined ? { factFuel: record.factFuel } : {}),
    uses: record.uses,
    ...(record.domainRefs !== undefined ? { domainRefs: record.domainRefs } : {}),
  }
}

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
 * What a domain's fold engine is built from: its name, label and topics, its log (and the log's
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
  readonly isDefaultDomain: boolean
  readonly topics: readonly string[]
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
    isDefaultDomain: record.isDefaultDomain,
    topics: record.topics,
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

export type { AnchorBinding, DomainOptions, DomainPrivacy, DomainRecord, OrderingLane, VerifierBinding }
