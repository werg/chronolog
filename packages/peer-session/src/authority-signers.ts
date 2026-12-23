/**
 * Who signs for a log, where its authority is folded: the first lists, from the genesis, and the two facts that ask
 * for a step and answer. The rule itself is `signers.ts` of `@chronolog/authority`.
 */
import {
  areSignerChanges, askSigners, firstSigners, isSignerKey, MAX_SIGNERS, NO_END, saySigners, signerList, signersProblem, USUAL_LIST, USUAL_WAIT_MS,
  type Helpers, type KeyKind, type ProofKind, type SignerChange, type SignerList, type Signers, type SignersOutcome, type SignersRefusal, type SignersState, type SignersWord, type StepName,
} from '@chronolog/authority'
import { bytesToHex, principalIdOfKeyHex } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import type { AuthorityRegisters } from './datalog-authority.js'
import type { VerifierBinding } from './log-session-types.js'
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

/** The signers of one finality at the log's start, or null: nobody signs, or whoever orders does. Its owner is the creator. */
function firstList(finality: VerifierBinding, creator: string): SignerList | null {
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

/** The rows a log begins with. The first domain is the authority's: it stands for all that say nothing else. */
export function seedSigners(regs: AuthorityRegisters, genesis: { readonly creatorPublicKeyHex: string; readonly signers: GenesisSigners; readonly domains?: readonly { readonly domain: string; readonly finality: VerifierBinding }[] }): void {
  const { devices, proofs, helpers, by, waitMs, list } = genesis.signers, creator = signerId(genesis.creatorPublicKeyHex)
  const lists: [string, SignerList][] = []
  const [first, ...rest] = genesis.domains ?? []
  for (const { domain, finality } of first === undefined ? [] : [first, ...rest]) {
    if (domain !== first!.domain && sameBytes(finality, first!.finality)) continue
    const own = firstList(finality, creator)
    if (own !== null) for (const what of ['roots', 'closings']) lists.push([domain === first!.domain ? what : `${what}:${domain}`, own])
  }
  if (list.length > 0) {
    const keys = signerList('list', { ...USUAL_LIST, quorum: 'any' }, Object.fromEntries(list.map(key => [key, { weight: 1, until: NO_END, since: 0 }])))
    if (typeof keys === 'string') throw new Error(`GENESIS_SIGNERS_INVALID: ${keys}`)
    lists.push(['list', keys])
  }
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

/** The ids of all keys that order a domain or did. */
const orderingIds = (regs: AuthorityRegisters): ReadonlySet<string> =>
  new Set([...regs.domainFinality.values()].flatMap(segments => segments.flatMap(({ verifier: { policy } }) => (isSequencePolicy(policy) ? sequenceMembers(policy).map(m => signerId(m.key)) : []))))

/** The finality of each domain whose orderer `step` changes, or why it can't. Asked after every step, also one that names none. */
export function ordersAfter(_regs: AuthorityRegisters, orders: Readonly<Record<string, string>>, _step: StepName, _nowMs: number): AuthorityRegisters['domainFinality'] | SignersRefusal {
  return Object.keys(orders).length === 0 ? new Map() : { code: 'SIGNERS_INVALID', reason: 'no step changes who orders' }
}
