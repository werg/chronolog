/** Random chains of steps, for two programs that have the rule (`tools/compare-rust.ts`, rust/core/signers): what is asked and said, and what somebody makes of it who only reads the steps (`vouchedInSteps`). */
import { bytesToHex } from '@chronolog/canonical'
import { NO_END } from './seats.js'
import {
  askSigners, firstSigners, saySigners, signerList, standsAlone, USUAL_LIST, vouchedInSteps,
  type KeyKind, type ListSettings, type SignerChange, type SignerList, type Signers, type SignersAsk, type SignersOutcome, type SignersRefusal, type SignersState, type SignersWord,
} from './signers.js'
import type { StepName } from '@chronolog/canonical'

const DAY = 24 * 60 * 60 * 1000
const id = (name: string): string => bytesToHex(new TextEncoder().encode(name.padEnd(32, '.')))
const named = (...names: string[]): string[] => names.map(id)

const DEVICES = named('phone', 'laptop', 'tablet', 'desk', 'old phone', 'watch'), PROOFS = named('passkey', 'code', 'new passkey', 'new code'), HELPERS = named('ann', 'ben', 'cem')
const SERVICES = named('service', 'another service'), [KEYRING, HELD, ORDERS, STRANGER] = named('keyring', 'held keyring', 'orderer', 'stranger') as [string, string, string, string]
export const CHAIN_LOG = id('log')
/** What the log knows each key as, and who has two of the devices. */
export const CHAIN_KINDS: Readonly<Record<string, 'device' | 'keyring' | 'held' | 'orders'>> =
  { ...Object.fromEntries(DEVICES.map(d => [d, 'device' as const])), [KEYRING]: 'keyring', [HELD]: 'held', [ORDERS]: 'orders' }
export const CHAIN_SAME_PERSON: readonly string[] = [DEVICES[4]!, DEVICES[5]!]
const kindOf: KeyKind = (key, beside = []) => (CHAIN_SAME_PERSON.includes(key) && beside.some(b => CHAIN_SAME_PERSON.includes(b)) ? 'again' : CHAIN_KINDS[key] ?? null)

type Now = Omit<Signers, 'step' | 'former'>
export interface ChainFact {
  readonly fact: string
  readonly by: string
  readonly at: number
  readonly under: StepName
  readonly say: { readonly changes: readonly SignerChange[] } | { readonly ask: string; readonly word: SignersWord }
  /** What came of it, and what the log then has: its last step, the steps it can go back over, and what waits, each since when. */
  readonly out: 'waits' | 'stopped' | 'confirmed' | { readonly step: string } | { readonly refused: SignersRefusal['code'] }
  readonly has: { readonly step: string; readonly former: readonly number[]; readonly before: readonly number[]; readonly asks: readonly (readonly [string, number, number | null])[] }
}
export interface Chain { readonly start: { readonly signers: Now; readonly lists: Readonly<Record<string, SignerList>> }; readonly facts: readonly ChainFact[] }

/** Numbers below 1 by a seed, the same everywhere (mulberry32). */
export function dice(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = Math.imul(a ^ (a >>> 15), a | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32
  }
}

const vouchedOf = (ask: SignersAsk | undefined) => (ask === undefined ? null : vouchedInSteps(ask.changes, ask.author))

/** Who counts the days: one, either of two, or two of three. */
const COUNTING: readonly (readonly string[])[] = [[SERVICES[0]!], [...SERVICES].sort(), [...SERVICES, STRANGER].sort()]

export function randomChain(seed: number, facts = 40, deep = false): Chain {
  const next = dice(seed), below = (n: number) => Math.floor(next() * n), pick = <T>(all: readonly T[]): T => all[below(all.length)]!, chance = (p: number) => next() < p
  const some = <T>(all: readonly T[], p: number): T[] => all.filter(() => chance(p))
  const group = chance(0.25), first = DEVICES.slice(0, group ? 3 : 1 + below(3))
  const state: SignersState = { signers: undefined as never, lists: new Map(), steps: new Map(), asks: new Map(), before: new Map() }
  const list = (keys: readonly string[], quorum: ListSettings['quorum'] = 'majority', weight = 1): SignerList =>
    signerList('rules', { ...USUAL_LIST, quorum }, Object.fromEntries(keys.map(k => [k, { weight, until: NO_END, since: 0 }]))) as SignerList
  state.signers = firstSigners(group ? { devices: Object.fromEntries(first.map(d => [d, 0])), proofs: {}, helpers: null, by: [], waitMs: 3 * DAY, need: 3, handed: {} }
    : { devices: Object.fromEntries(first.map(d => [d, 0])), proofs: chance(0.8) ? { [PROOFS[0]!]: 'passkey', [PROOFS[1]!]: 'code' } : {}, helpers: chance(0.3) ? { weights: { [HELPERS[0]!]: 1, [HELPERS[1]!]: 2 }, threshold: 2 } : null, by: pick(COUNTING), waitMs: 3 * DAY, need: null, handed: {} },
  [['roots', list(first, group ? 3 : 'any')], ['closings', list([...first, SERVICES[0]!])], ['closings:später', list(first, 'all', 0xffff_ffff)], ['list', list(first, group ? 3 : 'any')]], state)
  const start = structuredClone({ signers: (({ step: _step, former: _former, ...now }) => now)(state.signers), lists: Object.fromEntries(state.lists) })

  const settings = (): ListSettings => ({ quorum: pick(['majority', 'all', 'any', 1, 2, 3] as const), least: chance(0.7) ? null : 1 + below(3), liars: below(3), spanMs: chance(0.5) ? null : below(9) * DAY, tie: pick(['in', 'out'] as const) })
  /** One that fits what stands now, as a rule. */
  const change = (): SignerChange => {
    const { devices, need } = state.signers, stand = Object.keys(devices), off = DEVICES.filter(d => !stand.includes(d) && !(need !== null && CHAIN_SAME_PERSON.includes(d)))
    if (chance(0.8)) switch (below(6)) {
      case 0: if (stand.length > 1) return { remove: [pick(stand)] }; break
      case 1: case 2: if (off.length > 0) return { admit: pick(off), lists: { roots: 1, closings: 1, list: 1 } }; break
      case 3: if (need === null) return { proofs: { [pick([PROOFS[0]!, PROOFS[2]!])]: 'passkey', [pick([PROOFS[1]!, PROOFS[3]!])]: 'code' }, helpers: chance(0.6) ? null : { weights: { [HELPERS[0]!]: 1, [HELPERS[2]!]: 1 }, threshold: 2 } }; break
      case 4: if (need === null) return { by: pick(COUNTING), waitMs: (3 + below(2)) * DAY }; break
      default: return { list: 'closings', settings: { ...USUAL_LIST, liars: below(2), spanMs: below(5) * DAY } }
    }
    const lists = Object.fromEntries(some(['roots', 'closings', 'closings:später', 'list'], 0.6).map(p => [p, chance(0.8) ? 1 : 1 + below(5)]))
    switch (below(9)) {
      case 0: case 1: return { remove: some([...Object.keys(state.signers.devices), ...chance(0.2) ? SERVICES : [], ...Object.keys(state.signers.handed)], 0.4).concat(pick(DEVICES)).filter((k, i, all) => all.indexOf(k) === i) }
      case 2: case 3: return { admit: pick([...DEVICES, KEYRING, HELD, ...chance(0.2) ? [STRANGER, ORDERS] : []]), lists: chance(0.1) ? { ...lists, nobody: 1 } : lists, ...chance(0.2) ? { until: 30_000_000 } : {} }
      case 4: return { proofs: Object.fromEntries(some([...PROOFS, ...chance(0.1) ? [HELD, KEYRING, DEVICES[0]!] : []], 0.5).map((p, i) => [p, i % 2 === 0 ? 'passkey' : 'code'])), helpers: chance(0.5) ? null : { weights: Object.fromEntries(some(HELPERS, 0.7).map(h => [h, 1 + below(3)])), threshold: 1 + below(4) } }
      case 5: return { service: pick([...SERVICES, DEVICES[0]!]), with: chance(0.2) ? null : pick([...SERVICES, DEVICES[1]!]) }
      case 6: return { by: pick([...COUNTING, [], [DEVICES[0]!]]), waitMs: pick([0, 1, 3, 5]) * DAY }
      case 7: return chance(0.5) ? { need: pick([null, 1, 2, 3, 4]) } : chance(0.5) ? { orders: { notes: 'a1616101', später: 'f6' } } : { goesOn: { notes: [at, some(PROOFS, 0.5).sort()], später: [0, []] } }
      default: return { list: pick(['roots', 'closings', 'list', 'nobody']), settings: settings() }
    }
  }
  const out: ChainFact[] = [], hurry = chance(0.5)
  let at = 1_000 * DAY
  for (let n = 0; n < facts; n++) {
    at += hurry ? below(1000) : pick([0, 1, 1000, DAY / 2, chance(0.3) ? 3 * DAY : 5])
    const fact = id(`fact ${seed} ${n}`), { signers } = state, whose = [...Object.keys(signers.devices), ...Object.keys(signers.proofs), ...Object.keys(signers.helpers?.weights ?? {})]
    // Mostly the last step; else one it can go back to, or none there is
    const back = [...state.before.values()], under = chance(0.75) || back.length === 0 ? signers.step : chance(0.9) ? pick(back).signers.step : { number: below(5), hash: id('no step') }
    const before = under === signers.step ? null : back.find(b => b.signers.step === under)?.signers
    const theirs = before === null || before === undefined ? whose : [...Object.keys(before.devices), ...Object.keys(before.proofs), ...Object.keys(before.helpers?.weights ?? {})]
    // Once there is a step that can be gone back over, one with both proofs after the other: only so many may follow
    const pair = deep && signers.former.length > 0 && Object.keys(signers.proofs).length === 2
    const by = chance(0.93) && theirs.length > 0 ? pick(theirs) : pick([...DEVICES, ...PROOFS, ...SERVICES, STRANGER])
    const open = [...state.asks].filter(([, a]) => a.after === under.number), waiting = open.length > 0 && chance(0.7) ? pick(open) : null
    let say: ChainFact['say'], author = by
    // A new device that nothing but a sign-in stands behind, and what becomes of its step
    const claimed = signers.former.find(f => standsAlone(signers, f.number)), was = claimed && state.before.get(String(claimed.number))!.signers
    const comes = DEVICES.filter(d => !(d in signers.devices)), bare = signers.need === null && signers.helpers === null && Object.keys(signers.proofs).length === 0 && comes.length > 0
    if (was !== undefined && chance(0.3)) {
      const known = [...Object.keys(was.devices), STRANGER], name = { number: was.step.number, hash: was.step.hash }
      took(fact, pick(known), name, chance(0.5) ? { ask: state.steps.get(String(claimed!.number))!.ask, word: { yes: true } } : { changes: [{ by: was.by, waitMs: was.waitMs + (chance(0.1) ? DAY : 0) }] })
      continue
    }
    if (bare && waiting === null && chance(0.4)) {
      const device = pick(comes), out = [...Object.keys(signers.devices), DEVICES[4]!].filter(d => d !== device && chance(0.5))
      took(fact, chance(0.95) ? device : pick(whose), { number: signers.step.number, hash: signers.step.hash }, { changes: [{ admit: device, lists: { roots: 1, closings: 1, list: 1 } }, ...out.length > 0 ? [{ remove: out }] : [], ...chance(0.2) ? [{ proofs: { [PROOFS[2]!]: 'passkey' as const }, helpers: null }] : []] })
      continue
    }
    if (pair) author = Object.keys(signers.proofs).find(p => waiting === null || !waiting[1].yes.includes(p)) ?? by
    if (pair && waiting !== null) say = { ask: waiting[0], word: { yes: true } }
    else if (!pair && (waiting !== null || chance(0.03))) {
      const [ask, about] = waiting ?? [id('no ask'), null], days = about !== null && about.since !== null && signers.by.length > 0 && chance(0.4)
      if (days) author = pick(signers.by)
      if (days && chance(0.7)) at = Math.max(at, about.since + signers.waitMs)
      say = { ask, word: days ? { from: about.since + (chance(0.1) ? -1 : 0), to: at - (chance(0.1) ? 1 : 0) } : chance(0.15) ? { no: true } : { yes: true } }
    } else if (!pair && chance(0.08)) {
      // Whoever is on the lists asks for a key in its own place
      author = pick([...SERVICES, ...Object.keys(signers.devices)])
      const mine = [...state.lists].flatMap(([purpose, l]) => (author in l.signers ? [[purpose, l.signers[author]!] as const] : [])), kept = chance(0.8), more = chance(0.15) ? [change()] : []
      say = { changes: [...author in signers.devices ? [{ remove: [author] }, { admit: pick(DEVICES), lists: Object.fromEntries(mine.map(([purpose, s]) => [purpose, s.weight + (kept ? 0 : 1)])), ...mine.length > 0 && mine[0]![1].until !== NO_END ? { until: mine[0]![1].until } : {} }]
        : [{ service: author, with: pick([...SERVICES, DEVICES[3]!, PROOFS[2]!]) }], ...more] }
    } else if (pair) say = { changes: [{ by: signers.by, waitMs: signers.waitMs === 6 * DAY ? 7 * DAY : 6 * DAY }] }
    else say = { changes: chance(0.03) ? [{ admit: by, lists: { roots: 1 } }] : Array.from({ length: chance(0.8) ? 1 : 1 + below(3) }, change) }
    took(fact, author, { number: under.number, hash: under.hash }, say)
  }
  function took(fact: string, author: string, name: StepName, say: ChainFact['say']): void {
    const own: SignersState = { signers: state.signers, lists: new Map(state.lists), steps: new Map(state.steps), asks: new Map(state.asks), before: new Map(state.before) }
    const came: SignersOutcome | SignersRefusal = 'changes' in say ? askSigners(CHAIN_LOG, own, fact, author, say.changes, name, at, kindOf, vouchedInSteps(say.changes, author), new Set([author]))
      : saySigners(CHAIN_LOG, own, say.ask, fact, author, say.word, name, at, kindOf, vouchedOf(state.asks.get(say.ask)))
    // A refused fact leaves everything as it was
    if (typeof came === 'string' || !('code' in came)) {
      Object.assign(state, { signers: own.signers })
      for (const part of ['lists', 'steps', 'asks', 'before'] as const) {
        const into = state[part] as Map<string, unknown>
        into.clear()
        for (const [k, v] of own[part]) into.set(k, v)
      }
    }
    out.push({
      fact, by: author, at, under: name, say, out: typeof came === 'string' ? came : 'code' in came ? { refused: came.code } : { step: came.step.hash },
      has: {
        step: state.signers.step.hash, former: state.signers.former.map(f => f.number), before: [...state.before.keys()].map(Number).sort((a, b) => a - b),
        asks: [...state.asks].map(([k, a]) => [k, a.after, a.since] as const).sort(([a], [b]) => (a < b ? -1 : 1)),
      },
    })
  }
  return { start, facts: out }
}

/** `count` chains from the seed `first` on, with what whoever goes through them has to know of the keys. */
export const chainFile = (first: number, count: number, facts?: number): { readonly log: string; readonly kinds: typeof CHAIN_KINDS; readonly samePerson: readonly string[]; readonly chains: readonly Chain[] } =>
  ({ log: CHAIN_LOG, kinds: CHAIN_KINDS, samePerson: CHAIN_SAME_PERSON, chains: Array.from({ length: count }, (_, i) => facts === undefined && i % 50 === 49 ? randomChain(first + i, 220, true) : randomChain(first + i, facts)) })
