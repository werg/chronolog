/**
 * Domain records and the standard authority rule sets (docs/SOVEREIGN_DOMAINS.md §1, §5, §6).
 *
 * The genesis states each domain's initial record (its lane, finality and privacy) and the rule set
 * the log starts under; the authority domain rotates them later (`domain_lane`, `domain_finality`,
 * `domain_privacy`, `authority_rules`). This module holds the shapes' checks, shared by `createLog`,
 * the genesis check and the authority fold, so that all three refuse the same records.
 */
import { utf8 } from '@chronolog/canonical'
import { ATTESTED_ADMISSION_RULES, OPEN_ADMISSION_RULES } from '@chronolog/datalog'
import { DEFAULT_COST_SCHEDULE, type CostSchedule, type FactLabel } from '@chronolog/kernel'
import { DEFAULT_SETTLEMENT, settlementPolicyProblem, type SettlementPolicy } from './log-anchors.js'
import { programRef } from './program-bodies.js'
import type { DomainOptions, DomainPrivacy, DomainRecord, OrderingLane, VerifierBinding } from './log-session-types.js'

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

export type StandardRuleSet = 'attestedAdmission' | 'openAdmission'

/** The standard authority rule sets, by content address of their Datalog source. */
export const STANDARD_RULES: Readonly<Record<StandardRuleSet, string>> = Object.freeze({
  attestedAdmission: programRef(utf8(ATTESTED_ADMISSION_RULES)),
  openAdmission: programRef(utf8(OPEN_ADMISSION_RULES)),
})

const PRESET_BY_REF: ReadonlyMap<string, StandardRuleSet> = new Map(
  (Object.entries(STANDARD_RULES) as [StandardRuleSet, string][]).map(([preset, ref]) => [ref, preset]),
)

/**
 * The preset a standard rule set's ref names, for the preset-based authority engine. Throws
 * `AUTHORITY_RULES_UNKNOWN` on any other ref. Temporary: rule sets as data replace it.
 */
export function presetOf(rulesRef: string): StandardRuleSet {
  const preset = PRESET_BY_REF.get(rulesRef)
  if (preset === undefined) throw new Error(`AUTHORITY_RULES_UNKNOWN: ${rulesRef}`)
  return preset
}

/** The anchor-quorum binding of a settlement policy (`notaryPolicy`, `committeePolicy` and the default). */
export function anchorBinding(policy: SettlementPolicy = DEFAULT_SETTLEMENT): VerifierBinding {
  return { verifier: 'anchor-quorum', policy }
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array) && !(v instanceof Map)
const onlyKeys = (v: Record<string, unknown>, allowed: readonly string[]): boolean =>
  Object.keys(v).every(k => allowed.includes(k))

const DOMAIN_NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u
const TOPIC_NAME = /^[^\s\0]{1,256}$/u
const GROUP_LABEL = /^(?:default|[0-9a-f]{64})$/u
const MAX_TOPICS = 1024

/** Why `lane` cannot be used (`DOMAIN_LANE_INVALID`, `DOMAIN_LANE_UNSUPPORTED`), or null. */
export function laneProblem(lane: unknown): string | null {
  if (lane === 'authored-order') return null
  if (lane === 'settled-sequence') return 'DOMAIN_LANE_UNSUPPORTED: the settled-sequence lane is not supported yet'
  return `DOMAIN_LANE_INVALID: ${String(lane)}`
}

/** Why `binding` is not a verifier binding, or null: the anchor quorum with a valid, plain policy. */
export function verifierBindingProblem(binding: unknown): string | null {
  if (!isPlainObject(binding) || !onlyKeys(binding, ['verifier', 'policy'])) return 'a binding is { verifier, policy }'
  if (binding['verifier'] !== 'anchor-quorum') return `unknown verifier ${String(binding['verifier'])}`
  const policy = binding['policy']
  if (policy !== 'none') {
    if (!isPlainObject(policy) || !onlyKeys(policy, ['signers', 'quorum', 'slackMs', 'intervalMs', 'maxFutureSkewMs'])) return 'malformed policy'
    if (!isPlainObject(policy['signers']) || !onlyKeys(policy['signers'], ['roles', 'keys'])) return 'malformed policy signers'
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

/** Why `fuel` cannot be a domain's `factFuel` (`DOMAIN_FACT_FUEL_INVALID`), or null. */
export function factFuelProblem(fuel: unknown): string | null {
  if (fuel === undefined) return null
  if (typeof fuel !== 'number' || !Number.isSafeInteger(fuel) || fuel <= 0 || fuel > MAX_FACT_FUEL) {
    return `DOMAIN_FACT_FUEL_INVALID: factFuel must be an integer in 1..${MAX_FACT_FUEL}`
  }
  return null
}

/** Why `record` is not a valid domain record, or null (prefixed with its refusal code). */
export function domainRecordProblem(record: unknown): string | null {
  if (!isPlainObject(record) || !onlyKeys(record, ['domain', 'topics', 'isDefaultDomain', 'lane', 'finality', 'privacy', 'factFuel'])) {
    return 'DOMAIN_RECORD_INVALID: malformed domain record'
  }
  const { domain, topics } = record
  if (typeof domain !== 'string' || !DOMAIN_NAME.test(domain)) return `DOMAIN_RECORD_INVALID: domain name ${String(domain)}`
  if (!Array.isArray(topics) || topics.length > MAX_TOPICS || !topics.every(t => typeof t === 'string' && TOPIC_NAME.test(t)) || new Set(topics).size !== topics.length) {
    return `DOMAIN_RECORD_INVALID: topics of ${domain}`
  }
  if (typeof record['isDefaultDomain'] !== 'boolean') return `DOMAIN_RECORD_INVALID: isDefaultDomain of ${domain}`
  const lane = laneProblem(record['lane'])
  if (lane !== null) return lane
  const finality = verifierBindingProblem(record['finality'])
  if (finality !== null) return `DOMAIN_FINALITY_INVALID: ${domain}: ${finality}`
  const privacy = domainPrivacyProblem(record['privacy'])
  if (privacy !== null) return `DOMAIN_PRIVACY_INVALID: ${domain}: ${privacy}`
  return factFuelProblem(record['factFuel'])
}

/**
 * Why a genesis's records cannot start a log, or null: each domain record valid, names distinct and
 * not the authority domain's, topics in one domain each, the rule set a standard one, and the
 * authority domain's finality a valid binding.
 */
export function genesisRecordsProblem(genesis: {
  readonly authorityRules: unknown
  readonly authorityFinality: unknown
  readonly domains: unknown
}, authorityDomain: string): string | null {
  if (typeof genesis.authorityRules !== 'string' || !PRESET_BY_REF.has(genesis.authorityRules)) return 'AUTHORITY_RULES_UNKNOWN: the genesis starts under a standard rule set'
  const finality = verifierBindingProblem(genesis.authorityFinality)
  if (finality !== null) return `DOMAIN_FINALITY_INVALID: ${authorityDomain}: ${finality}`
  if (!Array.isArray(genesis.domains) || genesis.domains.length === 0) return 'DOMAIN_RECORD_INVALID: a log has at least one domain'
  const names = new Set<string>([authorityDomain])
  const topics = new Set<string>()
  for (const record of genesis.domains as unknown[]) {
    const problem = domainRecordProblem(record)
    if (problem !== null) return problem
    const r = record as DomainRecord
    if (names.has(r.domain)) return `DOMAIN_RECORD_INVALID: domain ${r.domain} is named twice or is reserved`
    names.add(r.domain)
    for (const t of r.topics) {
      if (topics.has(t)) return `DOMAIN_RECORD_INVALID: topic ${t} is in two domains`
      topics.add(t)
    }
  }
  return null
}

/** Throw the refusal `genesisRecordsProblem` names, if any. */
export function assertGenesisRecords(genesis: Parameters<typeof genesisRecordsProblem>[0], authorityDomain: string): void {
  const problem = genesisRecordsProblem(genesis, authorityDomain)
  if (problem !== null) throw new Error(problem)
}

/** A domain's record from `createLog`'s options: defaults filled in, then checked (throws its refusal code). */
export function domainRecordOf(options: DomainOptions, finality: SettlementPolicy = DEFAULT_SETTLEMENT): DomainRecord {
  const record: DomainRecord = {
    domain: options.domain,
    topics: [...options.topics],
    isDefaultDomain: options.isDefaultDomain ?? false,
    lane: options.lane ?? 'authored-order',
    finality: anchorBinding(options.finality ?? finality),
    privacy: {
      ...DEFAULT_DOMAIN_PRIVACY,
      ...options.privacy,
      disclosure: { ...(options.privacy?.disclosure ?? DEFAULT_DOMAIN_PRIVACY.disclosure) },
    },
    ...(options.factFuel !== undefined ? { factFuel: options.factFuel } : {}),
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
    lane: record.lane,
    finality: record.finality.policy,
    privacy: record.privacy,
    ...(record.factFuel !== undefined ? { factFuel: record.factFuel } : {}),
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
 * What a domain's fold engine is built from: its name, label and topics, and a cost schedule whose
 * per-fact cap admits the domain's `factFuel` (the default schedule while it fits).
 */
export function foldEngineOptionsOf(record: DomainRecord): {
  readonly domain: string
  readonly label: FactLabel
  readonly isDefaultDomain: boolean
  readonly topics: readonly string[]
  readonly costSchedule?: CostSchedule
} {
  const fuel = factFuelOf(record)
  return {
    domain: record.domain,
    label: domainLabel(record),
    isDefaultDomain: record.isDefaultDomain,
    topics: record.topics,
    ...(fuel > DEFAULT_COST_SCHEDULE.perFactMaxFuel ? {
      costSchedule: {
        ...DEFAULT_COST_SCHEDULE,
        perFactMaxFuel: fuel,
        perStatementMaxFuel: Math.max(DEFAULT_COST_SCHEDULE.perStatementMaxFuel, fuel),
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

export type { DomainOptions, DomainPrivacy, DomainRecord, OrderingLane, VerifierBinding }
