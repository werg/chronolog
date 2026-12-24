/**
 * A log's genesis as a session works with it (`DomainLogGenesis`) and as the parts its id is made of (`genesisId`,
 * docs/ENTRY_FORMAT.md, section 2). The parts are its one form in a store, a fact or a proof (`genesisBytes`).
 */
import { bytesToHex, compareBytes, hexToBytes, isPrincipalId, utf8 } from '@chronolog/canonical'
import { decodeGenesis, encodeGenesis, genesisId, GENESIS_PARTS, GenesisError, showGenesisPart, type GenesisParts, type ShownPart } from '@chronolog/kernel'
import { startHash, type GenesisSigners } from './authority-signers.js'
import type { AnchorBinding, DomainLogGenesis, DomainRecord, ForkOriginMetadata } from './log-session-types.js'

const HEX = /^(?:[0-9a-f]{2}){32,}$/u, REF = 'cas:sha256-'
type Plain = null | boolean | number | string | Uint8Array | readonly Plain[] | { readonly [name: string]: Plain }

/** A key or a hash, which a session holds as lowercase hex, stands in a part as its bytes, wherever it is. */
function toPart(value: unknown): Plain {
  if (typeof value === 'string') return HEX.test(value) ? hexToBytes(value) : value
  if (Array.isArray(value)) return value.map(toPart)
  if (value === null || typeof value !== 'object' || value instanceof Uint8Array) return value as Plain
  return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined).map(([name, v]) => [name, toPart(v)]))
}
function fromPart(value: unknown): unknown {
  if (value instanceof Uint8Array) return bytesToHex(value)
  if (Array.isArray(value)) return value.map(fromPart)
  if (value === null || typeof value !== 'object') return value
  return Object.fromEntries(Object.entries(value).map(([name, v]) => [name, fromPart(v)]))
}

/** Whoever a table is about stands in a pair with their value, by the bytes of their names. */
const pairs = (table: Readonly<Record<string, unknown>>): Plain =>
  Object.entries(table).sort(([a], [b]) => compareBytes(utf8(a), utf8(b))).map(toPart)
const table = (list: unknown): Record<string, unknown> => Object.fromEntries((list as unknown[][]).map(pair => fromPart(pair) as [string, unknown]))

const refBytes = (ref: string): Uint8Array => {
  const hash = hexToBytes(ref.slice(REF.length))
  if (!ref.startsWith(REF) || hash.length !== 32) throw new GenesisError('rules and roles are named by their content')
  return hash
}

/** `startHash` of a genesis: asked for with every id and every copy of it, which share their records. */
const starts = new WeakMap<GenesisSigners, { readonly creator: string; readonly finality: unknown; readonly domains: unknown; readonly hash: string }>()
function startOf({ creator, signers, authorityFinality: finality, domains }: Omit<DomainLogGenesis, 'logId'>): string {
  const known = starts.get(signers)
  if (known !== undefined && known.creator === creator && known.finality === finality && known.domains === domains) return known.hash
  const hash = startHash({ creator, signers, domains: [{ domain: 'authority', finality }, ...domains] })
  starts.set(signers, { creator, finality, domains, hash })
  return hash
}

function partsOf(genesis: Omit<DomainLogGenesis, 'logId'>): GenesisParts {
  if (!isPrincipalId(genesis.creator)) throw new GenesisError('the creator is named by the id of their key')
  const { proofs, helpers, ...signers } = genesis.signers
  const values: Record<typeof GENESIS_PARTS[number], unknown> = {
    creator: genesis.creator,
    account: genesis.creatorAccountId ?? null,
    created: genesis.createdAtMs,
    rules: refBytes(genesis.authorityRules),
    roles: refBytes(genesis.roles),
    grants: genesis.grants,
    signers: { ...signers, proofs: pairs(proofs), helpers: helpers === null ? null : { ...helpers, weights: pairs(helpers.weights) } },
    start: startOf(genesis),
    finality: genesis.authorityFinality,
    signals: genesis.signals,
    issuers: genesis.trustedIssuers,
    skew: genesis.maxAttestationSkewMs,
    rate: genesis.ingressRateLimit ?? null,
    origin: genesis.origin ?? null,
    domains: genesis.domains.length,
  }
  return {
    seed: hexToBytes(genesis.seed),
    parts: [
      ...GENESIS_PARTS.map(name => [name, toPart(values[name])] as const),
      ...genesis.domains.map(({ domain, ...record }) => [`domain/${domain}`, toPart(record)] as const),
    ],
  }
}

/** A log's id: over every part of its genesis, so nothing in it can be swapped under the same id. Throws `GENESIS_INVALID` where it has no such parts. */
export function genesisLogId(genesis: Omit<DomainLogGenesis, 'logId'>): string {
  return bytesToHex(genesisId(partsOf(genesis)))
}

/** Whether `genesis`, from wherever it came, is that of the log `logId`. */
export function isGenesisOf(genesis: DomainLogGenesis, logId: string): boolean {
  try {
    return genesis.logId === logId && genesisLogId(genesis) === logId
  } catch {
    return false
  }
}

/** One part of it, for somebody who gets no others. */
export const showGenesis = (genesis: Omit<DomainLogGenesis, 'logId'>, name: string): ShownPart => showGenesisPart(partsOf(genesis), name)!

/** The genesis as it is stored and sent. */
export const genesisBytes = (genesis: Omit<DomainLogGenesis, 'logId'>): Uint8Array => encodeGenesis(partsOf(genesis))

/** Reads `genesisBytes`, and nothing else. What the values may be is for `assertGenesis`. */
export function readGenesis(bytes: Uint8Array): DomainLogGenesis {
  const genesis = decodeGenesis(bytes)
  const parts = new Map(genesis.parts.map(([name, value]) => [name, value]))
  const at = <T>(name: typeof GENESIS_PARTS[number]): T => fromPart(parts.get(name)) as T
  let record: DomainLogGenesis
  try {
    const { proofs, helpers, ...signers } = parts.get('signers') as { proofs: unknown; helpers: { weights: unknown } | null }
    const account = at<string | null>('account'), rate = at<NonNullable<DomainLogGenesis['ingressRateLimit']> | null>('rate'), origin = at<ForkOriginMetadata | null>('origin')
    record = {
      logId: bytesToHex(genesisId(genesis)),
      seed: bytesToHex(genesis.seed),
      creator: at('creator'),
      ...(account !== null ? { creatorAccountId: account } : {}),
      createdAtMs: at('created'),
      authorityRules: REF + at<string>('rules'),
      roles: REF + at<string>('roles'),
      grants: at('grants'),
      signers: {
        ...fromPart(signers) as Omit<GenesisSigners, 'proofs' | 'helpers'>,
        proofs: table(proofs) as GenesisSigners['proofs'],
        helpers: helpers === null ? null : { ...fromPart(helpers) as { threshold: number }, weights: table(helpers.weights) as Record<string, number> },
      },
      authorityFinality: at<AnchorBinding>('finality'),
      domains: genesis.parts.slice(GENESIS_PARTS.length).map(([name, value]) => ({ domain: name.slice('domain/'.length), ...fromPart(value) as Omit<DomainRecord, 'domain'> })),
      signals: at('signals'),
      trustedIssuers: at('issuers'),
      maxAttestationSkewMs: at('skew'),
      ...(rate !== null ? { ingressRateLimit: rate } : {}),
      ...(origin !== null ? { origin } : {}),
    }
    // Hex text where bytes belong, or a pair out of order: another form of the same thing, with another id
    if (compareBytes(genesisBytes(record), bytes) !== 0) throw new GenesisError('there is one form for each value')
  } catch (error) {
    throw error instanceof GenesisError ? error : new GenesisError('a part holds something else than its name says')
  }
  return record
}
