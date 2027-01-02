/**
 * Who signs for a log, where its authority is folded: the first lists, from the genesis, and the two facts that ask
 * for a step and answer. The rule itself is `signers.ts` of `@chronolog/authority`.
 */
import {
  areSignerChanges,
  askSigners,
  firstListsHash,
  firstSigners,
  isSignerKey,
  listHashes,
  MAX_SIGNERS,
  NO_END,
  saySigners,
  type Vouched,
  signerList,
  signersProblem,
  USUAL_LIST,
  USUAL_WAIT_MS,
  type EndsNamed,
  type Helpers,
  type KeyKind,
  type ProofKind,
  type SignerChange,
  type SignerList,
  type Signers,
  type SignersNow,
  type SignersOutcome,
  type SignersRefusal,
  type SignersState,
  type SignersWord,
} from '@chronolog/authority'
import { AUTHORITY_DOMAIN, bytesToHex, principalOf, hexToBytes, type PrincipalId, type StepName } from '@chronolog/canonical'
import { encodeKernelCbor, decodeKernelCbor } from '@chronolog/kernel'
import type { AuthorityRegisters, FinalitySegment, SettingsOfTopic } from './authority-registers.js'
import { keepsSetting } from './authority-acts.js'
import type { LogSettings, VerifierBinding } from './log-session-types.js'
import { domainsOf, finalityFrom, hasOrder, LogDomains, sameFinality, settlesTopics, verifierBindingProblem, whoOrders, withSegment } from './domain-records.js'
import { settlementOf } from './log-anchors.js'
import { liarsAmong } from './member-draw.js'
import { isSequencePolicy, sequenceGenesisHead, sequenceMembers } from './settled-sequence.js'

/** What a log says at its start of whose keys change who signs. Every field is written; `createLog` fills in the usual ones. Keys by their ids. */
export interface GenesisSigners {
  /** The devices that make "more than half" (the creator's). */
  readonly devices: readonly string[]
  /** The owner's passkeys and recovery codes (none: then nobody has these two of the three keys, until a step names some). */
  readonly proofs: Readonly<Record<string, ProofKind>>
  /** People who together stand in for the recovery code. */
  readonly helpers: Helpers | null
  /** Who counts the days (the host's key, where the log has a host): at least half of those named have to say that they are over. */
  readonly by: readonly string[]
  readonly waitMs: number
  /** Null: one owner has the log. A number: a group has it, and as many of `devices` make a step at once (`Signers.need`). Then there are no proofs, no helpers and nobody who counts days. */
  readonly need: number | null
  /** Who signs the roots of its state, and how many of them are needed: each key counts once. Unless something else is said it is the creator alone, and in a log of a group `need` of its devices. */
  readonly roots: { readonly keys: readonly string[]; readonly quorum: SignerList['settings']['quorum'] }
  /** Who signs the views it exports, such as Home's list, and how many of them. The same, unless something else is said; no keys: it exports none. */
  readonly list: { readonly keys: readonly string[]; readonly quorum: SignerList['settings']['quorum'] }
}

export type SignersAssertion =
  | { readonly relation: 'signers_ask'; readonly changes: readonly SignerChange[]; readonly step: StepName }
  | { readonly relation: 'signers_say'; readonly ask: string; readonly word: SignersWord; readonly step: StepName }

/** Roots and views are signed by the creator, and any one signer they get later is enough. In a log of a group they take what a step takes. */
const firstLists = (creatorKeyHex: string, { devices = [principalOf(creatorKeyHex)], need = null }: Partial<GenesisSigners>): Pick<GenesisSigners, 'roots' | 'list'> => {
  const first = need === null ? { keys: [principalOf(creatorKeyHex)], quorum: 'any' as const } : { keys: devices, quorum: need }
  return { roots: first, list: first }
}

export const genesisSigners = (creatorKeyHex: string, hostKeyHex?: string, given: Partial<GenesisSigners> = {}): GenesisSigners => ({
  devices: [principalOf(creatorKeyHex)], proofs: {}, helpers: null, by: hostKeyHex === undefined || typeof given.need === 'number' ? [] : [principalOf(hostKeyHex)], waitMs: USUAL_WAIT_MS, need: null, ...firstLists(creatorKeyHex, given), ...given,
})

/** Why a log can't begin with these, or null. */
export function genesisSignersProblem(v: unknown): string | null {
  const keys = (list: unknown): boolean => Array.isArray(list) && list.length <= MAX_SIGNERS && list.every((k, i) => isSignerKey(k) && list.indexOf(k) === i)
  if (v === null || typeof v !== 'object' || Object.keys(v).sort().join() !== 'by,devices,helpers,list,need,proofs,roots,waitMs') return 'devices, proofs, helpers, by, waitMs, need, roots and list'
  const { devices, proofs, helpers, by, waitMs, need, roots, list } = v as Record<keyof GenesisSigners, unknown>
  const signs = (v: unknown): v is GenesisSigners['roots'] => {
    if (v === null || typeof v !== 'object' || Object.keys(v).sort().join() !== 'keys,quorum') return false
    const { keys: by, quorum } = v as GenesisSigners['roots']
    return keys(by) && areSignerChanges([{ list: 'roots', settings: { ...USUAL_LIST, quorum } }]) && (typeof quorum !== 'number' || by.length === 0 || quorum <= by.length)
  }
  if (!signs(roots) || !signs(list)) return 'roots and list are { keys, quorum }: keys by their ids, and all, any, the majority or as many of them'
  if (!keys(devices) || !areSignerChanges([{ proofs, helpers }, { by, waitMs }, { need }])) return 'keys are named by their ids, the wait is a number of milliseconds, and need a number or null'
  if (roots.keys.length === 0) return 'somebody signs the roots'
  return signersProblem({ devices: Object.fromEntries((devices as string[]).map(key => [key, 0])), proofs, helpers, by, waitMs, need } as Omit<Signers, 'step' | 'former'>, new Map([['roots', equals('roots', roots.keys, roots.quorum)]]))
}

const sameBytes = (a: unknown, b: unknown): boolean => bytesToHex(encodeKernelCbor(a)) === bytesToHex(encodeKernelCbor(b))

/** Keys that all count alike, at the log's start. */
function equals(rules: string, keys: readonly string[], quorum: SignerList['settings']['quorum']): SignerList {
  const list = signerList(rules, { ...USUAL_LIST, quorum }, Object.fromEntries(keys.map(key => [key, { weight: 1, until: NO_END, since: 0 }])))
  if (typeof list === 'string') throw new Error(`GENESIS_SIGNERS_INVALID: ${list}`)
  return list
}

/** Who closes the times of one finality at the log's start, or null: nobody does, or whoever orders. Nobody but the creator has the words yet by which others sign without being named. */
function firstClosers(finality: VerifierBinding, creator: string): SignerList | null {
  const policy = settlementOf(finality)
  if (policy === null) return null
  const signers = Object.fromEntries([
    ...(policy.holders.length > 0 ? [[creator, policy.weight] as const] : []),
    ...policy.keys.map(key => [key, policy.weights.get(key)!] as const),
  ].map(([key, weight]) => [key, { weight, until: NO_END, since: 0 }]))
  const list = signerList(finality.verifier, { ...USUAL_LIST, quorum: policy.quorum, liars: policy.oneLiarIn !== null ? liarsAmong(policy.oneLiarIn, policy.keys.length) : policy.equivocators ?? 0 }, signers)
  if (typeof list === 'string') throw new Error(`GENESIS_SIGNERS_INVALID: ${list}`)
  return list
}

/**
 * The rows a log begins with. The first domain is the authority's: it stands for all that say nothing else.
 *
 * Roots are the creator's alone unless the genesis names others, whoever closes: a new device believes nothing but the genesis at first,
 * and with a service on the list the service could show it anything. Others come in by steps. The list counts for every domain, also one
 * with an order: whether a batch counts is for those who order, and what the state is after it for this list.
 */
function firstOf(genesis: FirstOfLog): { readonly now: SignersNow; readonly lists: readonly (readonly [string, SignerList])[] } {
  const { devices, proofs, helpers, by, waitMs, need, roots, list } = genesis.signers, creator = genesis.creator
  const lists: [string, SignerList][] = [['roots', equals('roots', roots.keys, roots.quorum)]]
  const [first, ...rest] = genesis.settings === undefined ? [] : domainsOf({ settings: genesis.settings }).all
  for (const { domain, finality } of first === undefined ? [] : [first, ...rest]) {
    if (domain !== first!.domain && sameBytes(finality, first!.finality)) continue
    const closers = firstClosers(finality, creator)
    if (closers !== null) lists.push([domain === first!.domain ? 'closings' : `closings:${domain}`, closers])
  }
  if (list.keys.length > 0) lists.push(['list', equals('list', list.keys, list.quorum)])
  return { now: { devices: Object.fromEntries(devices.map(key => [key, 0])), proofs, helpers, by, waitMs, need, handed: {} }, lists }
}
export interface FirstOfLog { readonly creator: PrincipalId; readonly signers: GenesisSigners; readonly settings?: LogSettings }

export function seedSigners(regs: AuthorityRegisters, genesis: FirstOfLog): void {
  const { now, lists } = firstOf(genesis)
  regs.signers = firstSigners(now, lists, { lists: regs.signerLists })
}
/** What the genesis says of all that in one hash (its part `start`), so somebody elsewhere who is shown a list needs nothing else of it. */
export const startHash = (genesis: FirstOfLog): string => { const { now, lists } = firstOf(genesis); return firstListsHash(listHashes(now, lists)) }

/** `author` (a key's id) asks or answers in the fact `id`, on the caller's own copy of the registers. `vouched`, `older`: `askSigners`; `confirms`: `saySigners`. */
export function applySigners(log: string, regs: AuthorityRegisters, id: string, author: string, a: SignersAssertion, at: number, vouched: Vouched | null = null, older?: ReadonlySet<string>, confirms?: boolean): SignersOutcome | SignersRefusal {
  const state: SignersState = { signers: regs.signers, lists: regs.signerLists, steps: regs.signerSteps, asks: regs.signersAsks, before: regs.signersBefore }
  const orders = orderingIds(regs)
  // An agent's key may be named like any other. But who answers for the agent has it in reach, so beside one of theirs it is theirs again, and while the agent rests it is nobody's
  const personBehind = (id: PrincipalId): string | null | undefined => { const account = regs.accounts.get(id), agent = account === undefined ? undefined : regs.agents.get(account); return agent === undefined ? account : agent.person }
  const kindOf: KeyKind = (key, beside = []) => {
    const id = principalOf(key), person = personBehind(id)
    return orders.has(id) ? 'orders' : !regs.devices.has(id) || regs.revoked.has(id) ? null : regs.keyringScopes.has(id) ? (regs.keyringOwners.get(id)?.hostHeld === false ? 'keyring' : 'held') : regs.deputies.has(id) || person === null ? null
      : person !== undefined && beside.some(other => personBehind(principalOf(other)) === person) ? 'again' : 'device'
  }
  const out = a.relation === 'signers_ask'
    ? askSigners(log, state, id, author, a.changes, a.step, at, kindOf, vouched, older)
    : saySigners(log, state, a.ask, id, author, a.word, a.step, at, kindOf, vouched, confirms)
  regs.signers = state.signers
  return out
}

/** The ids of the keys that order in these segments. */
const orderersOf = (segments: readonly FinalitySegment[]): string[] =>
  segments.flatMap(({ verifier: { policy } }) => (isSequencePolicy(policy) ? sequenceMembers(policy).map(m => principalOf(m.key)) : []))

/** The ids of all keys that order a domain or did. */
const orderingIds = (regs: AuthorityRegisters): ReadonlySet<string> => new Set([...regs.domainFinality.values()].flatMap(orderersOf))

/** The finality that stands in a step as canonical bytes, or why it can't. */
function finalityIn(hex: string): VerifierBinding | string {
  let value: unknown
  try { value = decodeKernelCbor(hexToBytes(hex)) } catch { return 'malformed' }
  return verifierBindingProblem(value) ?? (bytesToHex(encodeKernelCbor(value)) === hex ? value as VerifierBinding : 'not in canonical bytes')
}

/** Who orders some domain now, and who ever did, before anything is changed. */
export interface Ordering { readonly now: ReadonlySet<string>; readonly ever: ReadonlySet<string> }
export function orderingNow(regs: AuthorityRegisters): Ordering {
  const all = [...regs.domainFinality.values()]
  return { now: new Set(all.flatMap(segments => orderersOf(segments.slice(-1)))), ever: new Set(all.flatMap(orderersOf)) }
}
/** Why nobody can let `domain` go on from these segments with `next`, whoever decides it, or null. That its keys are in order and its names known, the fold looks at. */
export function orderProblem(regs: AuthorityRegisters, { now, ever }: Ordering, domain: string, segments: readonly FinalitySegment[], next: FinalitySegment): string | null {
  const last = segments.at(-1)!
  // What goes back with a step may leave other times to be set again, and no sealed rule keeps a thief in for that
  if (whoOrders(last.verifier) !== whoOrders(next.verifier) && keepsSetting(regs, domain, 'settings.order')) return `who orders ${domain} is sealed`
  const here = new Set(orderersOf(segments)), stay = new Set(orderersOf([last]))
  // Its old batches would stand beside its new ones, and it was let go for a reason
  const back = orderersOf([next]).find(key => !stay.has(key) && (here.has(key) || (ever.has(key) && !now.has(key))))
  return back === undefined ? null : `${back.slice(0, 16)} ordered here before and was replaced`
}

/**
 * What each topic sets and the finality segments of each domain after `step`, or why it can't be. It begins a new one where `orders` reaches: in the
 * domains it names and those that follow them (`changed`). So it does in every other that has an order: whoever orders names the log's last step in
 * each batch, so a step that keeps them counts too.
 */
export function ordersAfter(regs: AuthorityRegisters, orders: Readonly<Record<string, string>>, step: StepName, nowMs: number): {
  readonly settings: ReadonlyMap<string, SettingsOfTopic>
  readonly finality: ReadonlyMap<string, readonly FinalitySegment[]>
  readonly changed: readonly string[]
} | SignersRefusal {
  const refuse = (reason: string): SignersRefusal => ({ code: 'SIGNERS_INVALID', reason })
  const finality = new Map<string, readonly FinalitySegment[]>(), settings = new Map<string, SettingsOfTopic>(regs.settings), changed: string[] = []
  const ordering = orderingNow(regs)
  for (const [topic, hex] of Object.entries(orders)) {
    const own = regs.settings.get(topic)
    if (own === undefined) return refuse(`no domain ${topic}`)
    const order = finalityIn(hex)
    if (typeof order === 'string') return refuse(`the finality of ${topic}: ${order}`)
    if (whoOrders(order) === whoOrders(regs.domainFinality.get(topic)!.at(-1)!.verifier)) return refuse(`${topic} keeps who orders it: its times and formats change by \`settings\``)
    settings.set(topic, { ...own, order })
  }
  for (const record of new LogDomains(settings).all) {
    const { domain } = record, segments = regs.domainFinality.get(domain)!, last = segments.at(-1)!, next = finalityFrom(record, settings.get(domain)!, nowMs + 1, { step })
    if (!sameFinality(last, next)) {
      const problem = orderProblem(regs, ordering, domain, segments, next)
      if (problem !== null) return refuse(problem)
      changed.push(domain)
    } else if (!hasOrder([last])) continue
    finality.set(domain, withSegment(segments, next))
  }
  return { settings, finality, changed }
}

/**
 * The finality segments of each domain whose earlier voters are too few by now (`EndsNamed`), or why `step` can't name where it goes on. So for the rules, where
 * somebody else orders them from now on: `made` is what `ordersAfter` gave, null while the step is only asked for. The
 * new segment is appended, so that whoever goes back over the step has the ones before it.
 */
export function endsAfter(log: string, regs: AuthorityRegisters, made: ReadonlyMap<string, readonly FinalitySegment[]> | null, { orders, goesOn }: { readonly orders: Readonly<Record<string, string>>; readonly goesOn: EndsNamed }, step: StepName, nowMs: number): ReadonlyMap<string, readonly FinalitySegment[]> | SignersRefusal {
  const refuse = (reason: string): SignersRefusal => ({ code: 'SIGNERS_INVALID', reason }), out = new Map<string, readonly FinalitySegment[]>()
  for (const [domain, [atMs, votes]] of Object.entries(goesOn)) {
    const segments = regs.domainFinality.get(domain), last = segments?.at(-1)
    if (segments === undefined || last === undefined) return refuse(`no domain ${domain}`)
    // Whoever orders the rules is replaced from the batch on that stands last in them
    if (domain === AUTHORITY_DOMAIN && hasOrder([last])) {
      if (!Object.hasOwn(orders, domain)) return refuse('the rules go on from a batch with another orderer')
      if (votes.length !== 1 || (regs.order === null ? atMs !== 0 || votes[0] !== sequenceGenesisHead(log, domain) : atMs !== regs.order.atMs || votes[0] !== regs.order.head)) return refuse('the rules go on from their last batch')
      const next = made?.get(domain)
      if (next !== undefined) out.set(domain, [...next.slice(0, -1), { ...next.at(-1)!, goesOn: { votes, atMs: nowMs } }])
      continue
    }
    if (Object.hasOwn(orders, domain) || hasOrder([last])) return refuse(`${domain} goes on from its last batch`)
    const policy = settlementOf(last.verifier)
    if (policy === null || settlesTopics(segments[0]!.verifier) || policy.oneLiarIn !== null) return refuse(`the voters of ${domain} settle themselves where it goes on`)
    if (atMs >= nowMs) return refuse(`${domain} goes on from a time before the step`)
    if (atMs < last.from - 1) return refuse(`${domain} went on after that time already`)
    const { goesOn: _, ...rule } = last
    out.set(domain, [...segments, { ...rule, from: atMs + 1, by: { step }, goesOn: { votes, atMs: nowMs } }])
  }
  return out
}
