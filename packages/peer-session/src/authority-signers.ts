/**
 * Who signs for a log, where its authority is folded: the first lists, from the genesis, and the two facts that ask
 * for a step and answer. The rule itself is `signers.ts` of `@chronolog/authority`.
 */
import {
  areSignerChanges,
  askSigners,
  firstSigners,
  isSignerKey,
  MAX_SIGNERS,
  NO_END,
  saySigners,
  signerList,
  signersProblem,
  USUAL_LIST,
  USUAL_WAIT_MS,
  type Helpers,
  type KeyKind,
  type ProofKind,
  type SignerChange,
  type SignerList,
  type Signers,
  type SignersOutcome,
  type SignersRefusal,
  type SignersState,
  type SignersWord,
} from '@chronolog/authority'
import { bytesToHex, principalIdOfKeyHex, hexToBytes, type StepName } from '@chronolog/canonical'
import { encodeKernelCbor, decodeKernelCbor } from '@chronolog/kernel'
import type { AuthorityRegisters, FinalitySegment } from './datalog-authority.js'
import type { VerifierBinding } from './log-session-types.js'
import { hasOrder, verifierBindingProblem, whoOrders } from './domain-records.js'
import { settlementOf } from './log-anchors.js'
import { isSequencePolicy, sequenceMembers } from './settled-sequence.js'

/** What a log says at its start of whose keys change who signs. Every field is written; `createLog` fills in the usual ones. Keys by their ids. */
export interface GenesisSigners {
  /** The devices that make "more than half" (the creator's). */
  readonly devices: readonly string[]
  /** The owner's passkeys and recovery codes (none: then nobody has these two of the three keys, until a step names some). */
  readonly proofs: Readonly<Record<string, ProofKind>>
  /** People who together stand in for the recovery code. */
  readonly helpers: Helpers | null
  /** Who counts the days (the host's key, where the log has a host). */
  readonly by: string | null
  readonly waitMs: number
  /** Home's list of its owners' keys; empty: the log has none. */
  readonly list: readonly string[]
}

export type SignersAssertion =
  | { readonly relation: 'signers_ask'; readonly changes: readonly SignerChange[]; readonly step: StepName }
  | { readonly relation: 'signers_say'; readonly ask: string; readonly word: SignersWord; readonly step: StepName }

/** A key's id, by which it stands in the lists. */
export const signerId = (keyHex: string): string => principalIdOfKeyHex(keyHex)

export const genesisSigners = (creatorKeyHex: string, hostKeyHex?: string, given: Partial<GenesisSigners> = {}): GenesisSigners => ({
  devices: [signerId(creatorKeyHex)], proofs: {}, helpers: null, by: hostKeyHex === undefined ? null : signerId(hostKeyHex), waitMs: USUAL_WAIT_MS, list: [], ...given,
})

/** Why a log can't begin with these, or null. */
export function genesisSignersProblem(v: unknown): string | null {
  const keys = (list: unknown): boolean => Array.isArray(list) && list.length <= MAX_SIGNERS && list.every((k, i) => isSignerKey(k) && list.indexOf(k) === i)
  if (v === null || typeof v !== 'object' || Object.keys(v).sort().join() !== 'by,devices,helpers,list,proofs,waitMs') return 'devices, proofs, helpers, by, waitMs and list'
  const { devices, proofs, helpers, by, waitMs, list } = v as Record<keyof GenesisSigners, unknown>
  if (!keys(devices) || !keys(list) || !areSignerChanges([{ proofs, helpers }, { by, waitMs }])) return 'keys are named by their ids, and the wait is a number of milliseconds'
  return signersProblem({ devices: Object.fromEntries((devices as string[]).map(key => [key, 0])), proofs, helpers, by, waitMs } as Omit<Signers, 'step'>, new Map())
}

const sameBytes = (a: unknown, b: unknown): boolean => bytesToHex(encodeKernelCbor(a)) === bytesToHex(encodeKernelCbor(b))

/** Keys that all count alike, at the log's start. */
function equals(rules: string, keys: readonly string[], quorum: SignerList['settings']['quorum']): SignerList {
  const list = signerList(rules, { ...USUAL_LIST, quorum }, Object.fromEntries(keys.map(key => [key, { weight: 1, until: NO_END, since: 0 }])))
  if (typeof list === 'string') throw new Error(`GENESIS_SIGNERS_INVALID: ${list}`)
  return list
}

/** Who closes the times of one finality at the log's start, or null: nobody does, or whoever orders. Its owner is the creator. */
function firstClosers(finality: VerifierBinding, creator: string): SignerList | null {
  const policy = settlementOf(finality)
  if (policy === null) return null
  const signers = Object.fromEntries([
    ...(policy.roles.includes('owner') ? [[creator, policy.roleWeight] as const] : []),
    ...policy.keys.map(key => [signerId(key), policy.weights.get(key)!] as const),
  ].map(([key, weight]) => [key, { weight, until: NO_END, since: 0 }]))
  const list = signerList(finality.verifier, { ...USUAL_LIST, quorum: policy.quorum, liars: policy.equivocators ?? 0 }, signers)
  if (typeof list === 'string') throw new Error(`GENESIS_SIGNERS_INVALID: ${list}`)
  return list
}

/**
 * The rows a log begins with. The first domain is the authority's: it stands for all that say nothing else.
 *
 * Roots are the creator's alone, whoever closes: a new device believes nothing but the genesis at first, and with a service on the
 * list the service could show it anything. Others come in by steps. Where a domain has an order, whoever orders signs its roots.
 */
export function seedSigners(regs: AuthorityRegisters, genesis: { readonly creatorPublicKeyHex: string; readonly signers: GenesisSigners; readonly domains?: readonly { readonly domain: string; readonly finality: VerifierBinding }[] }): void {
  const { devices, proofs, helpers, by, waitMs, list } = genesis.signers, creator = signerId(genesis.creatorPublicKeyHex)
  const lists: [string, SignerList][] = [['roots', equals('roots', [creator], USUAL_LIST.quorum)]]
  const [first, ...rest] = genesis.domains ?? []
  for (const { domain, finality } of first === undefined ? [] : [first, ...rest]) {
    if (domain !== first!.domain && sameBytes(finality, first!.finality)) continue
    const closers = firstClosers(finality, creator)
    if (closers !== null) lists.push([domain === first!.domain ? 'closings' : `closings:${domain}`, closers])
  }
  if (list.length > 0) lists.push(['list', equals('list', list, 'any')])
  regs.signers = firstSigners({ devices: Object.fromEntries(devices.map(key => [key, 0])), proofs, helpers, by, waitMs }, lists, { lists: regs.signerLists })
}

/** `author` (a key's id) asks or answers in the fact `id`, on the caller's own copy of the registers. */
export function applySigners(log: string, regs: AuthorityRegisters, id: string, author: string, a: SignersAssertion, at: number): SignersOutcome | SignersRefusal {
  const state: SignersState = { signers: regs.signers, lists: regs.signerLists, ended: regs.signersEnded, steps: regs.signerSteps, asks: regs.signersAsks }
  const orders = orderingIds(regs)
  const kindOf: KeyKind = key => {
    const hex = regs.devices.get(`pid:${key}`)
    return orders.has(key) ? 'orders' : hex === undefined || regs.revoked.has(hex) ? null : regs.keyringScopes.has(hex) ? 'keyring' : 'device'
  }
  const out = a.relation === 'signers_ask'
    ? askSigners(log, state, id, author, a.changes, a.step, at, kindOf)
    : saySigners(log, state, a.ask, author, a.word, a.step, at, kindOf)
  regs.signers = state.signers
  return out
}

const orderersOf = (segments: readonly FinalitySegment[]): string[] =>
  segments.flatMap(({ verifier: { policy } }) => (isSequencePolicy(policy) ? sequenceMembers(policy).map(m => m.key) : []))

/** The ids of all keys that order a domain or did. */
const orderingIds = (regs: AuthorityRegisters): ReadonlySet<string> => new Set([...regs.domainFinality.values()].flatMap(orderersOf).map(signerId))

/** Segments with `segment` appended; a later change from the same position replaces the earlier one. */
export function withSegment<S extends { readonly from: number }>(segments: readonly S[], segment: S): readonly S[] {
  return segments.at(-1)?.from === segment.from ? [...segments.slice(0, -1), segment] : [...segments, segment]
}

/** The finality that stands in a step as canonical bytes, or why it can't. */
function finalityIn(hex: string): VerifierBinding | string {
  let value: unknown
  try { value = decodeKernelCbor(hexToBytes(hex)) } catch { return 'malformed' }
  return verifierBindingProblem(value) ?? (bytesToHex(encodeKernelCbor(value)) === hex ? value as VerifierBinding : 'not in canonical bytes')
}

/**
 * The finality segments of each domain that `step` begins a new one in, or why it can't: those `orders` names, and every other that has
 * an order. Whoever orders names the log's last step in each batch, so a step that keeps them counts too.
 */
export function ordersAfter(regs: AuthorityRegisters, orders: Readonly<Record<string, string>>, step: StepName, nowMs: number): ReadonlyMap<string, readonly FinalitySegment[]> | SignersRefusal {
  const refuse = (reason: string): SignersRefusal => ({ code: 'SIGNERS_INVALID', reason })
  const out = new Map<string, readonly FinalitySegment[]>(), from = nowMs + 1
  const all = [...regs.domainFinality.values()]
  const ordering = new Set(all.flatMap(segments => orderersOf(segments.slice(-1)))), ordered = new Set(all.flatMap(orderersOf))
  for (const [domain, hex] of Object.entries(orders)) {
    const segments = regs.domainFinality.get(domain)
    if (segments === undefined) return refuse(`no domain ${domain}`)
    if (regs.isSealed('finality', domain)) return refuse(`the finality of ${domain} is sealed`)
    const verifier = finalityIn(hex)
    if (typeof verifier === 'string') return refuse(`the finality of ${domain}: ${verifier}`)
    if (whoOrders(verifier) === whoOrders(segments.at(-1)!.verifier)) return refuse(`${domain} keeps who orders it: its times and formats change by domain_finality`)
    const here = new Set(orderersOf(segments)), now = new Set(orderersOf(segments.slice(-1)))
    // Its old batches would stand beside its new ones, and it was let go for a reason
    const back = orderersOf([{ from, verifier, step }]).find(key => !now.has(key) && (here.has(key) || (ordered.has(key) && !ordering.has(key))))
    if (back !== undefined) return refuse(`${back.slice(0, 16)} ordered here before and was replaced`)
    out.set(domain, withSegment(segments, { from, verifier, step }))
  }
  for (const [domain, segments] of regs.domainFinality) {
    const last = segments.at(-1)!
    if (!out.has(domain) && hasOrder([last])) out.set(domain, withSegment(segments, { from, verifier: last.verifier, step }))
  }
  return out
}
