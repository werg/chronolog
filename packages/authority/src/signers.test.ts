import { describe, expect, it } from 'vitest'
import { NO_END } from './seats.js'
import {
  areSignerChanges, askNow, askSigners, firstSigners, goesOver, isSignersWord, MAX_FORMER, mayStop, mayWeaken, saySigners, signerChange, signerList, signerListHash, stepHash, USUAL_LIST, USUAL_WAIT_MS,
  type Helpers, type KeyKind, type OwnerKeys, type SignerChange, type SignerList, type Signers, type SignersOutcome, type SignersRefusal, type SignersState, type Vouched, type SignersWord,
} from './signers.js'
import type { StepName } from '@chronolog/canonical'

const DAY = 24 * 60 * 60 * 1000, LOG = 'log'
const keys = (which: string): OwnerKeys => ({ passkey: which.includes('p'), code: which.includes('c'), half: which.includes('h') })
const service = { by: ['s'], waitMs: USUAL_WAIT_MS, need: null }, alone = { by: [], waitMs: USUAL_WAIT_MS, need: null }
const id = (name: string): string => Buffer.from(name.padEnd(32, '.')).toString('hex')

describe("the owner's three keys", () => {
  it('any two change the list at once, one alone after the days the service counted', () => {
    const at = 100, two = { by: ['s', 't'], need: null }, three = { by: ['s', 't', 'u'], need: null }
    const when = (who: Pick<Signers, 'by' | 'need'>, over: number) => ['', 'p', 'c', 'h', 'pc', 'ph', 'ch', 'pch'].map(k => signerChange(keys(k), at, over, who))
    const early = [null, null, null, null, at, at, at, at], late = [null, at, at, at, at, at, at, at]
    expect([when(service, 0), when(service, 1)]).toEqual([early, late])
    // At least half of those named: of two either, of three two
    expect([when(two, 0), when(two, 1), when(three, 1), when(three, 2)]).toEqual([early, late, early, late])
    // Where nobody is named nobody counts, whatever somebody says
    expect(when(alone, 1)).toEqual(early)
  })

  it('any one of them stops what waits, with one of the devices', () => {
    const stops = (device: boolean) => ['', 'p', 'c', 'h', 'pc'].map(k => mayStop({ ...keys(k), count: device ? 1 : 0 }, { devices: { a: 0, b: 0 }, need: null }))
    expect(stops(true)).toEqual([false, true, true, true, true])
    expect(stops(false)).toEqual([false, false, false, false, false])
  })

  it('of two steps the one with more keys counts, for as long as the days of the list before it', () => {
    const order = ['p', 'ph', 'pc', 'pch']
    for (const [i, held] of order.entries()) for (const [j, other] of order.entries()) {
      expect(goesOver(keys(held), 7 * DAY - 1, keys(other), service)).toBe(j > i)
      expect(goesOver(keys(held), 7 * DAY, keys(other), service)).toBe(false)
    }
    expect([goesOver(keys('ph'), 0, keys('ch'), service), goesOver(keys('p'), 0, keys('h'), service)]).toEqual([false, false])
  })
})

function listed(names: readonly string[]): SignerList {
  const list = signerList('rules', USUAL_LIST, Object.fromEntries(names.map(n => [id(n), { weight: 1, until: NO_END, since: 0 }])))
  if (typeof list === 'string') throw new Error(list)
  return list
}
/** What a log begins with, where it isn't the usual. */
interface Begins { readonly lists?: Readonly<Record<string, readonly string[]>>; readonly by?: readonly string[]; readonly proofs?: boolean; readonly helpers?: Helpers | null; readonly need?: number | null }
/** What a fact did, or the code of its refusal. */
type Did = SignersOutcome | SignersRefusal['code']

/** A log of one owner: `devices` that sign roots and closings together with the service, a passkey and a code. */
class Owned {
  state: SignersState
  readonly known = new Map<string, 'device' | 'keyring' | 'orders'>()
  now = 1000
  #facts = 0
  constructor(readonly devices: readonly string[], { lists = { roots: devices, closings: devices }, by = ['service'], proofs = true, helpers = null, need = null }: Begins = {}) {
    for (const d of [...devices, 'new', 'other']) this.known.set(id(d), 'device')
    this.state = { signers: undefined as never, lists: new Map(), steps: new Map(), asks: new Map(), before: new Map() }
    this.state.signers = firstSigners({
      devices: Object.fromEntries(devices.map(d => [id(d), 0])), proofs: proofs ? { [id('passkey')]: 'passkey', [id('code')]: 'code' } : {}, helpers, by: by.map(id).sort(), waitMs: USUAL_WAIT_MS, need, handed: {},
    }, Object.entries(lists).map(([purpose, names]) => [purpose, listed(names)] as const), this.state)
  }

  get step(): StepName { return { number: this.state.signers.step.number, hash: this.state.signers.step.hash } }
  /** Where a device stands on its person's sign-in alone, and whose word goes back over that. */
  vouched: Vouched | null = null
  older: ReadonlySet<string> = new Set()
  /** Keys of one person each. */
  readonly persons: string[][] = []
  readonly kind: KeyKind = (key, beside = []) => this.persons.some(p => p.includes(key) && beside.some(b => p.includes(b))) ? 'again' : this.known.get(key) ?? null
  #do(run: (state: SignersState) => SignersOutcome | SignersRefusal): Did {
    const own: SignersState = { signers: this.state.signers, lists: new Map(this.state.lists), steps: new Map(this.state.steps), asks: new Map(this.state.asks), before: new Map(this.state.before) }
    const out = run(own)
    if (typeof out === 'object' && 'code' in out) return out.code
    this.state = own
    return out
  }
  ask(who: string, changes: readonly SignerChange[], step = this.step, name = `ask ${++this.#facts}`): readonly [string, Did] {
    return [id(name), this.#do(s => askSigners(LOG, s, id(name), id(who), changes, step, ++this.now, this.kind, this.vouched, this.older))]
  }
  say(who: string, ask: string, word: SignersWord = { yes: true }, step = this.step): Did {
    return this.#do(s => saySigners(LOG, s, ask, id(`word ${++this.#facts}`), id(who), word, step, ++this.now, this.kind, this.vouched))
  }
  /** The service says it had `ask` since its first key, once the days are over. */
  waited(ask: string, from = this.state.asks.get(ask)!.since ?? 0): Did {
    this.now = Math.max(this.now, from + USUAL_WAIT_MS)
    return this.say('service', ask, { from, to: from + USUAL_WAIT_MS })
  }
  on(purpose: string): string[] { return Object.keys(this.state.lists.get(purpose)!.signers).map(k => Buffer.from(k, 'hex').toString().replace(/\.+$/u, '')).sort() }
}

const made = (out: unknown): boolean => typeof out === 'object' && out !== null && 'step' in out
const remove = (...names: string[]): SignerChange => ({ remove: names.map(id) })
const admit = (name: string, lists: Record<string, number> = { roots: 1, closings: 1 }): SignerChange => ({ admit: id(name), lists })

describe('a step of a log', () => {
  it('comes from the fact that was still missing, and takes a lost device off every list at once', () => {
    const p = new Owned(['phone', 'laptop', 'tablet'])
    const [ask, out] = p.ask('laptop', [remove('phone')])
    expect(out).toBe('waits')
    expect(p.say('tablet', ask, { yes: true })).toBe('waits')
    expect(made(p.say('passkey', ask))).toBe(true)
    expect([p.on('roots'), p.on('closings'), Object.keys(p.state.signers.devices).length]).toEqual([['laptop', 'tablet'], ['laptop', 'tablet'], 2])
    expect(p.state.signers.step).toMatchObject({ number: 1, keys: { passkey: true, code: false, half: true } })
    expect(p.state.lists.get('roots')).toMatchObject({ need: 2, least: 1 })
    expect(p.say('code', ask)).toBe('SIGNERS_ASK_UNKNOWN')
    // With the facts it was made of, in their order
    expect(p.state.steps.get('1')).toMatchObject({ ask, words: ['word 2', 'word 3'].map(id) })
  })

  it('a key on the lists hands on its own place with one yes of any other device or proof, and nothing beside it', () => {
    const three = () => new Owned(['phone', 'laptop', 'tablet'], { lists: { roots: ['phone', 'laptop', 'tablet'], closings: ['phone', 'laptop', 'tablet', 'service'] } })
    const next: SignerChange = { service: id('service'), with: id('service 2') }
    for (const yes of ['laptop', 'passkey', 'code']) {
      const p = three(), [ask, out] = p.ask('service', [next])
      expect([out, made(p.say(yes, ask)), p.on('closings'), p.state.signers.by]).toEqual(['waits', true, ['laptop', 'phone', 'service 2', 'tablet'], [id('service 2')]])
      // One with more behind it still takes its place
      expect(p.state.signers.former).toHaveLength(1)
    }
    // Asked by somebody else, or with anything else, it takes what every change takes
    const p = three(), [asked] = p.ask('phone', [next])
    expect(p.say('laptop', asked)).toBe('waits')
    for (const changes of [[next, admit('new')], [{ service: id('service'), with: null }], [admit('new')]] as SignerChange[][]) expect(three().ask('service', changes)[1]).toBe('SIGNERS_UNAUTHORIZED')
    // The key that follows is new here
    for (const taken of ['phone', 'passkey', 'new']) expect(three().ask('service', [{ service: id('service'), with: id(taken) }])[1]).toBe('SIGNERS_INVALID')

    const swap = (lists?: Record<string, number>): SignerChange[] => [remove('phone'), admit('new', lists)], q = three(), [mine, first] = q.ask('phone', swap())
    expect([first, q.say('phone', mine), made(q.say('tablet', mine)), q.on('roots')]).toEqual(['waits', 'waits', true, ['laptop', 'new', 'tablet']])
    for (const [who, changes] of [['laptop', swap()], ['phone', swap({ roots: 1 })], ['phone', swap({ roots: 1, closings: 2 })], ['phone', [...swap(), { by: [], waitMs: 0 }]]] as const) {
      const p = three(), [ask] = p.ask(who, changes)
      expect([p.say(who === 'phone' ? 'laptop' : 'phone', ask), p.state.signers.step.number]).toEqual(['waits', 0])
    }
  })

  it('whoever removes a stolen key removes the one it handed its place on to, also when both happen at once', () => {
    const lists = { roots: ['phone', 'laptop', 'tablet'], closings: ['phone', 'laptop', 'tablet', 'service'] }, open = () => new Owned(['phone', 'laptop', 'tablet'], { lists })
    const swap = (from: string, to: string): SignerChange[] => [remove(from), admit(to)], service = (from: string, to: string | null): SignerChange[] => [{ service: id(from), with: to === null ? null : id(to) }]
    const hand = (p: Owned, changes: SignerChange[], by: string, yes = 'laptop') => { const [ask] = p.ask(by, changes); expect(made(p.say(yes, ask))).toBe(true) }
    const all = (p: Owned) => [p.on('closings'), Object.keys(p.state.signers.devices).length, p.state.signers.by]
    const without = [['laptop', 'service', 'tablet'], 2, [id('service')]]

    // A thief has the phone and hands its place on, twice
    const p = open()
    hand(p, swap('phone', 'new'), 'phone')
    hand(p, swap('new', 'other'), 'new')
    expect(p.state.signers.handed).toEqual({ [id('phone')]: id('other'), [id('new')]: id('other') })
    // Neither of them comes back
    expect([p.ask('passkey', [admit('phone')])[1], p.ask('passkey', [admit('new')])[1]]).toEqual(['SIGNERS_INVALID', 'SIGNERS_INVALID'])
    hand(p, [remove('phone')], 'passkey', 'code')
    expect([all(p), p.state.signers.handed]).toEqual([without, {}])

    // The same with a service: with another one in its place, or none
    for (const [next, on, by] of [['own', ['laptop', 'own', 'phone', 'tablet'], [id('own')]], [null, ['laptop', 'phone', 'tablet'], []]] as const) {
      const p = open()
      hand(p, service('service', 'service 2'), 'service', 'phone')
      hand(p, service('service', next), 'passkey', 'code')
      expect([p.on('closings'), p.state.signers.by, p.state.signers.handed]).toEqual([on, by, {}])
    }

    // Both after the same list: the removal has more keys behind it, whichever comes first
    for (const first of ['removal', 'thief'] as const) {
      const p = open(), before = p.step
      const removal = () => { const [ask] = p.ask('laptop', [remove('phone')], before); p.say('tablet', ask, { yes: true }, before); return p.say('passkey', ask, { yes: true }, before) }
      const thief = () => { const [ask, out] = p.ask('phone', swap('phone', 'new'), before); return out === 'waits' ? p.say('tablet', ask, { yes: true }, before) : out }
      if (first === 'thief') { expect(made(thief())).toBe(true); expect(made(removal())).toBe(true) } else { expect(made(removal())).toBe(true); expect(made(thief())).toBe(false) }
      expect([first, all(p), p.state.signers.handed]).toEqual([first, without, {}])
    }
  })

  it('in a group no member makes the place of another one theirs, and a service still hands on its own', () => {
    const p = group(['a', 'b', 'c', 'd'], 3), [ask] = p.ask('a', [remove('a'), admit('new', { roots: 1 })])
    expect([p.say('b', ask), p.state.signers.step.number, made(p.say('c', ask))]).toEqual(['waits', 0, true])
    expect(p.state.signers.handed).toEqual({})
    const q = new Owned(['a', 'b', 'c', 'd'], { lists: { roots: ['a', 'b', 'c', 'd'], closings: ['a', 'b', 'c', 'd', 'service'] }, by: [], proofs: false, need: 3 }), [on] = q.ask('service', [{ service: id('service'), with: id('service 2') }])
    expect([made(q.say('b', on)), q.on('closings')]).toEqual([true, ['a', 'b', 'c', 'd', 'service 2']])
  })

  it('says yes once with each key', () => {
    const p = new Owned(['phone', 'laptop', 'tablet']), [ask] = p.ask('phone', [remove('tablet')])
    expect([p.say('phone', ask), p.say('phone', ask), p.state.asks.get(ask)!.words]).toEqual(['waits', 'waits', []])
  })

  it('a setting by a passkey alone waits, though it changes no list', () => {
    for (const change of [{ by: [], waitMs: 0 }, { list: 'roots', settings: { ...USUAL_LIST, quorum: 'any' } }, { proofs: { [id('thief')]: 'passkey' }, helpers: null }] as const) {
      const p = new Owned(['phone', 'laptop'])
      expect([p.ask('passkey', [change])[1], p.state.signers.step.number]).toEqual(['waits', 0])
    }
  })

  it('a stolen laptop that alone signs a small list has no half, and with a passkey not two keys', () => {
    const p = new Owned(['laptop', 'phone', 'tablet'], { lists: { roots: ['laptop', 'phone', 'tablet'], closings: ['laptop', 'phone', 'tablet'], 'closings:small': ['laptop'] } })
    const [ask, out] = p.ask('laptop', [admit('new', { 'closings:small': 1 })])
    expect([out, p.say('passkey', ask)]).toEqual(['waits', 'waits'])
    // The owner stops it from one device with the code
    expect([p.say('phone', ask, { no: true }), p.say('code', ask, { no: true })]).toEqual(['waits', 'stopped'])
  })

  it('of three who count the days two have to say so: one that lies or is gone decides nothing, and saying it twice is once', () => {
    const p = new Owned(['laptop'], { by: ['one', 'two', 'three'] }), [ask] = p.ask('passkey', [admit('new')]), from = p.now
    const over = { from, to: from + USUAL_WAIT_MS }
    // Three days in, the first says that they were seven
    p.now = from + 3 * DAY
    expect(p.say('one', ask, over)).toBe('SIGNERS_UNAUTHORIZED')
    p.now = from + 8 * DAY
    expect([p.say('one', ask, over), p.say('one', ask, over), p.state.signers.step.number]).toEqual(['waits', 'waits', 0])
    expect(p.say('stranger', ask, over)).toBe('SIGNERS_UNAUTHORIZED')
    expect(made(p.say('three', ask, over))).toBe(true)
  })

  it('a device with a key still stops what one of three has called over', () => {
    const p = new Owned(['laptop', 'phone', 'desk'], { by: ['one', 'two', 'three'] }), [ask] = p.ask('passkey', [admit('new')]), over = { from: p.now, to: p.now + USUAL_WAIT_MS }
    p.now += 8 * DAY
    expect(p.say('one', ask, over)).toBe('waits')
    p.say('laptop', ask, { no: true })
    expect(p.say('code', ask, { no: true })).toBe('stopped')
    expect(p.say('two', ask, over)).toBe('SIGNERS_ASK_UNKNOWN')
  })

  it('another service takes the place of one that counts, and leaves the others', () => {
    const p = new Owned(['laptop'], { by: ['one', 'two'] })
    const [first] = p.ask('passkey', [{ service: id('one'), with: id('three') }]); p.say('code', first)
    expect(p.state.signers.by).toEqual([id('three'), id('two')].sort())
    const [second] = p.ask('passkey', [{ service: id('two'), with: null }]); p.say('code', second)
    expect(p.state.signers.by).toEqual([id('three')])
  })

  it("the service's own key is no part of the half, and only it counts the days", () => {
    const p = new Owned(['laptop'], { lists: { roots: ['service'], closings: ['laptop', 'service'] } })
    const [ask, out] = p.ask('laptop', [admit('new')])
    expect(out).toBe('waits')
    expect(p.say('service', ask)).toBe('SIGNERS_UNAUTHORIZED')
    expect(p.say('laptop', ask, { from: 0, to: 8 * DAY })).toBe('SIGNERS_UNAUTHORIZED')
    expect(p.ask('service', [admit('new')])[1]).toBe('SIGNERS_UNAUTHORIZED')
    expect(made(p.waited(ask))).toBe(true)
    expect([p.on('roots'), p.on('closings')]).toEqual([['new', 'service'], ['laptop', 'new', 'service']])
  })

  it('days that began before the first key stood behind it do not count', () => {
    const p = new Owned(['phone', 'laptop'])
    const [ask] = p.ask('laptop', [remove('phone')])
    p.now += 6 * DAY
    const { now } = p
    // Half of two is none; the passkey is the first key, and a word on days before it is no word
    expect(p.waited(ask, now - 6 * DAY)).toBe('SIGNERS_UNAUTHORIZED')
    p.now = now
    const [second, out] = p.ask('passkey', [remove('phone')])
    expect(out).toBe('waits')
    expect(p.waited(second, now - 6 * DAY)).toBe('SIGNERS_UNAUTHORIZED')
    expect(made(p.waited(second))).toBe(true)
  })

  it('one waits under each key, and only who could stop it puts another in its place', () => {
    const p = new Owned(['phone', 'laptop', 'tablet'])
    // Somebody with a copy of the passkey was first
    const [theirs] = p.ask('passkey', [remove('laptop')])
    expect(p.ask('passkey', [remove('phone')])[1]).toBe('SIGNERS_WAITS')
    // The code has a place of its own, and a device alone only proposes
    const [other] = p.ask('code', [admit('new')]), [mine] = p.ask('laptop', [remove('phone')])
    expect([...p.state.asks.keys()]).toEqual([theirs, other, mine])
    expect(p.state.asks.get(mine)!.since).toBeNull()
    // With the passkey behind it there is no moment for the other's next one
    expect(p.say('passkey', mine)).toBe('waits')
    expect([...p.state.asks.keys()]).toEqual([mine])
    expect(p.ask('passkey', [remove('laptop')])[1]).toBe('SIGNERS_WAITS')
    expect(made(p.waited(mine))).toBe(true)
  })

  it('a copy of the passkey takes back neither the yes of its owner nor their days', () => {
    const p = new Owned(['phone', 'laptop', 'tablet'])
    const [ask] = p.ask('passkey', [remove('phone')]), { since } = p.state.asks.get(ask)!
    expect([p.say('passkey', ask, { no: true }), p.state.asks.get(ask)!.since, p.say('passkey', ask), p.state.asks.get(ask)!.since]).toEqual(['waits', since, 'waits', since])
    // The no counts as soon as a device says it too, and stops no other
    const [other] = p.ask('code', [remove('laptop')])
    expect([p.say('tablet', ask, { no: true }), [...p.state.asks.keys()]]).toEqual(['stopped', [other]])
  })

  it('of one author one proposal waits, and none of another gives way to it', () => {
    const p = new Owned(['phone', 'laptop', 'tablet'])
    const [owner] = p.ask('tablet', [remove('laptop')])
    const thief = Array.from({ length: 5 }, () => p.ask('laptop', [remove('phone')])[0])
    expect([...p.state.asks.keys()]).toEqual([owner, thief[4]])
  })

  it('a step ends all that waits, and a word names the step in force', () => {
    const p = new Owned(['phone', 'laptop', 'tablet']), start = p.step
    const [waits] = p.ask('passkey', [remove('phone')])
    p.now += 6 * DAY
    const [first] = p.ask('code', [admit('new')])
    expect(p.ask('laptop', [admit('other')], { number: 9, hash: p.step.hash })[1]).toBe('SIGNERS_STEP_TAKEN')
    expect(made(p.say('passkey', first))).toBe(true)
    expect(p.state.asks.size).toBe(0)
    // A second step after the same list is none, unless more keys want it
    expect([p.say('code', waits, { yes: true }, start), p.say('code', waits)]).toEqual(['SIGNERS_STEP_TAKEN', 'SIGNERS_ASK_UNKNOWN'])
    const [again] = p.ask('passkey', [remove('phone')])
    expect(p.state.asks.get(again)!.since).toBe(p.now)
  })

  it('new proofs end the old ones', () => {
    const p = new Owned(['phone', 'laptop'])
    const [ask] = p.ask('code', [{ proofs: { [id('passkey 2')]: 'passkey', [id('code')]: 'code' }, helpers: null }])
    p.say('phone', ask)
    expect(made(p.say('laptop', ask))).toBe(true)
    expect(p.ask('passkey', [remove('laptop')])[1]).toBe('SIGNERS_UNAUTHORIZED')
  })

  it('a list gets weaker only by both proofs or after the days, and by nobody while a step can be gone back over', () => {
    expect([[keys('pc'), false, 0], [keys('ph'), false, 0], [keys('p'), true, 0], [keys('pch'), false, 1], [keys('p'), true, 1]].map(a => mayWeaken(...a as [OwnerKeys, boolean, number], service))).toEqual([true, false, true, false, false])
    const p = new Owned(['phone']), shorter = { by: [id('service')], waitMs: 0 }, thiefs = { proofs: { [id('p2')]: 'passkey', [id('c2')]: 'code' }, helpers: null } as const
    // A thief with phone and passkey: not at once, and not with proofs that they named themselves either
    const [ask] = p.ask('phone', [shorter])
    expect(p.say('passkey', ask)).toBe('SIGNERS_INVALID')
    expect(made(p.say('passkey', p.ask('phone', [thiefs])[0]))).toBe(true)
    expect(p.say('c2', p.ask('p2', [shorter])[0])).toBe('SIGNERS_INVALID')
    // A longer one at any time
    expect(made(p.say('p2', p.ask('c2', [{ by: [id('service')], waitMs: 8 * DAY }])[0]))).toBe(true)
    p.now += 7 * DAY
    expect(made(p.say('c2', p.ask('p2', [shorter])[0]))).toBe(true)
    // One key alone, after the days
    const q = new Owned(['phone'])
    expect(made(q.waited(q.ask('phone', [shorter])[0]))).toBe(true)
  })

  it('there are few steps without both proofs in one wait, and none of them pushes the first out', () => {
    const p = new Owned(['phone'])
    const weak = (n: number) => p.say('passkey', p.ask('phone', [{ list: 'roots', settings: { ...USUAL_LIST, spanMs: n } }])[0])
    for (let n = 1; n <= MAX_FORMER; n++) expect(made(weak(n))).toBe(true)
    expect([weak(9), p.state.signers.former.map(f => f.number)]).toEqual(['SIGNERS_FULL', [1, 2, 3, 4]])
    // Both proofs take no place and free none
    expect(made(p.say('code', p.ask('passkey', [admit('new')])[0]))).toBe(true)
    expect(p.state.signers.former.length).toBe(MAX_FORMER)
    p.now = p.state.signers.former[0]!.untilMs - 2
    expect(made(p.say('code', p.ask('passkey', [remove('new')])[0]))).toBe(true)
    expect(p.state.signers.former.map(f => f.number)).toEqual([2, 3, 4])
  })

  it('helpers with enough weight are the code, and with the code no second key', () => {
    const helpers = { weights: { [id('ada')]: 2, [id('ben')]: 1, [id('cem')]: 1 }, threshold: 3 }
    const p = new Owned(['phone', 'laptop'], { helpers })
    const [ask, out] = p.ask('ben', [remove('phone')])
    expect([out, p.say('cem', ask), p.state.asks.get(ask)!.since]).toEqual(['waits', 'waits', null])
    expect([p.say('ada', ask), p.state.asks.get(ask)!.since !== null]).toEqual(['waits', true])
    // Somebody with the paper finds its place taken
    expect(p.ask('code', [remove('laptop')])[1]).toBe('SIGNERS_WAITS')
    expect([p.say('code', ask), p.say('stranger', ask)]).toEqual(['waits', 'SIGNERS_UNAUTHORIZED'])
    expect(made(p.say('passkey', ask))).toBe(true)
    expect(p.state.signers.step.keys).toEqual({ passkey: true, code: true, half: false })
    // A step replaces them: who was one has no word any more
    const [next] = p.ask('passkey', [{ proofs: { [id('passkey')]: 'passkey' }, helpers: { weights: { [id('ben')]: 1 }, threshold: 1 } }])
    expect(made(p.say('code', next))).toBe(true)
    expect(p.ask('ada', [remove('laptop')])[1]).toBe('SIGNERS_UNAUTHORIZED')
    for (const bad of [{ weights: { [id('ben')]: 1 }, threshold: 2 }, { weights: { [id('laptop')]: 1 }, threshold: 1 }, { weights: { [id('service')]: 1 }, threshold: 1 }]) {
      expect(p.ask('passkey', [{ proofs: {}, helpers: bad }])[1]).toBe('SIGNERS_INVALID')
    }
  })

  it('has one hash, whoever asked and signed, and a reader follows it without the other lists', () => {
    const a = new Owned(['phone', 'laptop', 'tablet']), b = new Owned(['phone', 'laptop', 'tablet'])
    b.now += 5000
    a.say('code', a.ask('passkey', [remove('phone')])[0])
    const [ask] = b.ask('laptop', [remove('phone')], b.step, 'asked elsewhere')
    b.say('tablet', ask)
    b.say('code', ask)
    expect(a.step).toEqual(b.step)
    expect(a.state.signers.step.keys).not.toEqual(b.state.signers.step.keys)
    const row = a.state.steps.get('1')!
    expect(stepHash(LOG, 1, '0'.repeat(64), { changes: row.changes, lists: { ...row.lists, closings: signerListHash(a.state.lists.get('closings')!) } })).toBe(a.step.hash)
    expect(stepHash('other', 1, '0'.repeat(64), row)).not.toBe(a.step.hash)
  })

  it('a group without proofs has the third key only, and changes nothing where nobody counts', () => {
    const p = new Owned(['ada', 'ben', 'cem'], { by: [], proofs: false })
    const [ask] = p.ask('ada', [remove('cem')])
    expect([p.say('ben', ask), p.say('service', ask, { from: 0, to: 9 * DAY }), p.state.signers.step.number]).toEqual(['waits', 'SIGNERS_UNAUTHORIZED', 0])
    const q = new Owned(['ada', 'ben', 'cem'], { by: ['ada'], proofs: false })
    const [second] = q.ask('ben', [remove('cem')])
    q.say('ada', second)
    const from = q.state.asks.get(second)!.since!
    q.now = from + 7 * DAY
    expect(made(q.say('ada', second, { from, to: from + 7 * DAY }))).toBe(true)
  })

  it('refuses what would leave nobody, mixes the keys, or names what the log does not know', () => {
    const p = new Owned(['phone', 'laptop'])
    p.known.set(id('keyring'), 'keyring')
    p.known.set(id('orderer'), 'orders')
    const refused: readonly SignerChange[][] = [
      [remove('phone', 'laptop')], [remove('stranger')], [admit('stranger')], [admit('phone')], [admit('orderer')], [admit('keyring')], [admit('new', { nothing: 1 })],
      [{ proofs: { [id('phone')]: 'passkey' }, helpers: null }], [{ by: [id('phone')], waitMs: DAY }], [{ by: [id('code')], waitMs: DAY }],
      [{ service: id('service'), with: id('new') }], [{ service: id('nobody'), with: null }], [{ list: 'nothing', settings: USUAL_LIST }],
    ]
    for (const changes of refused) expect([changes, p.ask('passkey', changes)[1]]).toEqual([changes, 'SIGNERS_INVALID'])
    expect(p.state.signers.step.number).toBe(0)
    // One step can take both away and bring another
    expect(p.ask('passkey', [admit('new'), remove('phone', 'laptop')])[1]).toBe('waits')
  })

  it('takes only what it knows from a fact', () => {
    const good: unknown[] = [[remove('a')], [admit('a')], [{ ...admit('a'), until: 5 }], [{ proofs: {}, helpers: null }], [{ proofs: {}, helpers: { weights: { [id('ada')]: 2 }, threshold: 2 } }], [{ service: id('a'), with: null }], [{ by: [], waitMs: 0 }], [{ list: 'roots', settings: USUAL_LIST }], [{ orders: { notes: 'a0' } }], [{ need: 3 }], [{ need: null }]]
    const bad: unknown[] = [[], {}, null, [{}], [{ remove: [] }], [{ remove: ['a'] }], [{ remove: [id('a')], more: 1 }], [{ admit: id('a') }], [{ admit: id('a'), lists: { roots: 0 } }], [{ proofs: {} }], [{ proofs: { [id('a')]: 'pin' }, helpers: null }], [{ proofs: {}, helpers: { weights: { [id('ada')]: 0 }, threshold: 1 } }],
      [{ need: 0 }], [{ need: 1.5 }], [{ need: 3, by: [] }], [{ by: [], waitMs: -1 }], [{ by: [], waitMs: 400 * DAY }], [{ list: 'roots', settings: { ...USUAL_LIST, least: 0 } }], [{ orders: { notes: 'xyz' } }], [{ orders: {} }, { orders: {} }], Array.from({ length: 17 }, () => admit('a'))]
    expect(good.map(areSignerChanges)).toEqual(good.map(() => true))
    expect(bad.map(areSignerChanges)).toEqual(bad.map(() => false))
    expect([{ yes: true }, { no: true }, { from: 1, to: 1 }].map(isSignersWord)).toEqual([true, true, true])
    expect([{}, { no: false }, { from: 2, to: 1 }, { yes: { a: {} } }, { yes: true, no: true }, { yes: { [id('a')]: { notes: 'x' } } }].map(isSignersWord)).toEqual([false, false, false, false, false, false])
  })
})

/** A log of a group: `need` of `names` make a step. They sign its roots. */
const group = (names: readonly string[], need: number): Owned => new Owned(names, { lists: { roots: names }, by: [], proofs: false, need })

describe('a device that has nothing but its person\'s sign-in', () => {
  /** The owner set up neither passkey nor code. `counts`: others who may let people in. */
  const owned = (counts: readonly string[] = []) => {
    const p = new Owned(['phone'], { proofs: false })
    p.vouched = { stops: new Set(['phone', 'tablet', ...counts].map(id)), counts: new Set(counts.map(id)), own: new Set(['phone', 'tablet'].map(id)) }
    return p
  }

  it('is let in once the days are over, and any key that was there before stops it', () => {
    const p = owned(), [ask, out] = p.ask('new', [admit('new')])
    expect([out, p.state.asks.get(ask)!.since]).toEqual(['waits', p.now])
    expect(askNow(p.state, p.state.asks.get(ask)!)).toMatchObject({ dueMs: p.now + USUAL_WAIT_MS })
    expect(p.say('new', ask)).toBe('SIGNERS_UNAUTHORIZED')
    expect(p.say('service', ask, { from: p.now, to: p.now + 6 * DAY })).toBe('SIGNERS_UNAUTHORIZED')
    const copy = p.state, now = p.now
    // One that never signed for the log stops it too
    for (const who of ['phone', 'tablet']) { p.state = copy; p.now = now; expect(p.say(who, ask, { no: true })).toBe('stopped') }
    p.state = copy
    expect(p.waited(ask)).toMatchObject({ step: { number: 1 } })
    expect(p.state.signers.devices).toHaveProperty(id('new'))
    // It has more than half of nothing: the phone still counts
    expect([p.state.signers.step.keys, p.ask('new', [remove('phone')])[1]]).toEqual([{ passkey: false, code: false, half: false }, 'waits'])
  })

  it('asks for nothing but itself and proofs of its person', () => {
    const p = owned()
    for (const changes of [[admit('other')], [admit('new'), remove('service')], [remove('phone')], [admit('new'), { by: [], waitMs: 0 }]] as SignerChange[][]) expect([changes, p.ask('new', changes)[1]]).toEqual([changes, 'SIGNERS_UNAUTHORIZED'])
    const [ask] = p.ask('new', [admit('new'), { proofs: { [id('passkey')]: 'passkey', [id('code')]: 'code' }, helpers: null }])
    expect(made(p.waited(ask))).toBe(true)
    // The proofs are its own now, and none of who was there before
    p.vouched = null
    expect(made(p.say('code', p.ask('passkey', [admit('other')])[0]))).toBe(true)
    // An owner with proofs is not in this case
    expect(p.ask('new', [admit('new')])[1]).not.toBe('waits')
  })

  it('puts out lost devices of its person with the same step, also one that never signed, and one of them still takes it back', () => {
    const p = owned(), start = p.step, [ask] = p.ask('new', [admit('new'), remove('phone', 'tablet')])
    expect(made(p.waited(ask))).toBe(true)
    expect(Object.keys(p.state.signers.devices)).toEqual([id('new')])
    p.older = new Set([id('phone')])
    expect(p.ask('phone', [{ by: [id('service')], waitMs: USUAL_WAIT_MS }], start)[1]).toMatchObject({ step: { number: 1 } })
    expect(Object.keys(p.state.signers.devices)).toEqual([id('phone')])
  })

  it('refuses when a device on sign-in alone names somebody else\'s device as lost', () => {
    const p = owned(['ben'])
    expect(p.ask('new', [admit('new'), remove('ben')])[1]).toBe('SIGNERS_UNAUTHORIZED')
    expect(p.ask('new', [admit('new'), remove('phone', 'ben')])[1]).toBe('SIGNERS_UNAUTHORIZED')
    expect(p.state.asks.size).toBe(0)
  })

  it('waits for the word of somebody else who may let people in, if there is one', () => {
    const p = owned(['ben']), [ask] = p.ask('new', [admit('new')]), from = p.now
    expect(p.waited(ask)).toBe('waits')
    expect(p.say('ben', ask, { from, to: from + 6 * DAY })).toBe('SIGNERS_UNAUTHORIZED')
    expect(made(p.say('ben', ask, { from, to: from + 7 * DAY }))).toBe(true)
  })

  it('gives way to one word of a key from before, however late and whatever it did since', () => {
    const p = owned(), start = p.step
    p.waited(p.ask('new', [admit('new'), { proofs: { [id('p2')]: 'passkey', [id('c2')]: 'code' }, helpers: null }])[0])
    p.vouched = null
    const both = (changes: readonly SignerChange[]) => expect(made(p.say('c2', p.ask('p2', changes)[0]))).toBe(true)
    both([remove('phone')])
    for (let i = 0; i < 100; i++) both([i % 2 === 0 ? admit('other') : remove('other')])
    // What was before it is kept once, not once for each step since
    expect([p.state.before.size, p.state.signers.former.map(f => f.number)]).toEqual([1, [1]])
    p.now += 4000 * DAY
    const back: SignerChange = { by: [id('service')], waitMs: USUAL_WAIT_MS }
    expect(p.ask('tablet', [back], start)[1]).toBe('SIGNERS_UNAUTHORIZED')
    p.older = new Set([id('tablet')])
    expect(p.ask('tablet', [back], start)[1]).toMatchObject({ step: { number: 1 }, gone: { length: 102 } })
    expect([p.state.signers.proofs, Object.keys(p.state.signers.devices), p.on('roots'), [...p.state.steps.keys()]]).toEqual([{}, [id('phone')], ['phone'], ['1']])
  })
})

describe('going over to a stronger step', () => {
  /** Phone and laptop, and a thief with the phone, the laptop left lying open and the passkey, who takes the log over. */
  const stolen = () => {
    const p = new Owned(['phone', 'laptop']), start = p.step, [ask] = p.ask('phone', [{ remove: [id('laptop')] }, admit('new'), { proofs: { [id('p2')]: 'passkey', [id('c2')]: 'code' }, helpers: null }])
    p.say('laptop', ask)
    expect(made(p.say('passkey', ask))).toBe(true)
    return { p, start }
  }
  const rows = ({ signers, lists, steps, asks, before }: SignersState) => ({ signers, ...Object.fromEntries(Object.entries({ lists, steps, asks, before }).map(([k, m]) => [k, Object.fromEntries([...m as Map<string, unknown>].sort(([a], [b]) => (a < b ? -1 : 1)))])) })

  it('brings back all that was before the weaker one, and takes along what came after it', () => {
    const { p, start } = stolen()
    // With their own proofs the thief goes on, and has "both"
    expect(made(p.say('c2', p.ask('p2', [admit('other')])[0]))).toBe(true)
    const thiefs = [1, 2].map(n => ({ number: n, hash: p.state.steps.get(String(n))!.hash }))
    const [ask, asked] = p.ask('passkey', [remove('phone')], start)
    expect([asked, p.state.signers.step.number]).toEqual(['waits', 2])
    // The thief's own ask stands beside it, and neither ends the other
    const [mine] = p.ask('p2', [remove('new')])
    expect([...p.state.asks.values()].map(a => a.after)).toEqual([0, 2])
    expect(p.say('p2', ask, { no: true }, start)).toBe('SIGNERS_UNAUTHORIZED')
    expect(p.say('code', ask, { yes: true }, start)).toMatchObject({ step: { number: 1 }, gone: thiefs })
    expect(p.say('c2', mine)).toBe('SIGNERS_UNAUTHORIZED')
    // The same rows as if there had never been another
    const q = new Owned(['phone', 'laptop']), [first] = q.ask('passkey', [remove('phone')], q.step, 'x')
    q.say('code', first)
    const plain = (s: SignersState) => JSON.parse(JSON.stringify(rows(s)).replaceAll(ask, first).replace(/"at":\d+/gu, '"at":0').replace(/"words":\[[^\]]*\]/gu, '"words":1')) as unknown
    expect(plain(p.state)).toEqual(plain(q.state))
  })

  it('takes more keys, and the days of the list before', () => {
    const { p, start } = stolen(), copy = p.state, two = p.ask('passkey', [remove('phone')], start)[0]
    // After the days nobody has a word by the former list
    p.now += 7 * DAY
    expect(p.say('code', two, { yes: true }, start)).toBe('SIGNERS_UNAUTHORIZED')
    expect(p.ask('code', [remove('phone')], start)[1]).toBe('SIGNERS_UNAUTHORIZED')
    p.state = copy
    p.now -= 7 * DAY
    // Code and half are as many as passkey and half: the first stays, and the ask can still get its third key
    const [ask] = p.ask('code', [remove('phone')], start)
    p.say('phone', ask, { yes: true }, start)
    expect([p.say('laptop', ask, { yes: true }, start), p.state.signers.step.number]).toEqual(['SIGNERS_STEP_TAKEN', 1])
    expect(p.say('passkey', ask, { yes: true }, start)).toMatchObject({ step: { number: 1 }, gone: [{ number: 1 }] })
    // Both proofs were behind it: that is the end
    expect(p.ask('c2', [remove('laptop')])[1]).toBe('SIGNERS_UNAUTHORIZED')
    expect([p.state.signers.former, p.state.before.size]).toEqual([[], 0])
  })

  it('ends the same whichever of two came first', () => {
    for (const [weak, strong] of [['p', 'pc'], ['c', 'pc'], ['p', 'pch'], ['c', 'pch']] as const) {
      const steps = (first: string, then: string) => {
        const p = new Owned(['phone', 'laptop']), start = p.step
        for (const who of [first, then]) {
          const more = who.length > 1, change = more ? remove('phone') : remove('laptop')
          const names = [...who].flatMap(k => ({ p: ['passkey'], c: ['code'], h: ['phone', 'laptop'] })[k]!), all = more ? names : [...names, 'phone', 'laptop']
          const [ask, out] = p.ask(all[0]!, [change], start)
          let last = out
          for (const key of all.slice(1)) if (last === 'waits') last = p.say(key, ask, { yes: true }, start)
        }
        return p.state.signers.step.hash
      }
      expect([weak, strong, steps(strong, weak)]).toEqual([weak, strong, steps(weak, strong)])
    }
  })
})

describe('a log of a group', () => {
  it('takes more than two thirds of it for a step, and with one device less makes none', () => {
    for (const [n, fits] of [[1, [1]], [2, [2]], [3, [3]], [4, [3, 4]], [5, [4, 5]], [7, [5, 6, 7]]] as const) {
      const names = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].slice(0, n)
      for (let need = 1; need <= n + 1; need++) {
        const p = group(names, fits[0]), [ask, first] = p.ask('a', [{ need }])
        let out = first
        if (fits.includes(need as never)) for (const who of names.slice(1, fits[0])) { expect(out).toBe('waits'); out = p.say(who, ask) }
        else expect(out).toBe('SIGNERS_INVALID')
        expect([n, need, made(out)]).toEqual([n, need, fits.includes(need as never)])
      }
    }
  })

  it('three of four replace the one who is gone and bring who orders; two change nothing, and the one holds nobody up', () => {
    const p = group(['a', 'b', 'c', 'd'], 3), orders = { notes: 'a0' }
    const [ask] = p.ask('a', [{ remove: [id('d')] }, admit('new', { roots: 1 }), { orders }])
    expect(p.say('b', ask)).toBe('waits')
    // No days count for a group, whoever says so
    p.now += 30 * DAY
    expect(p.say('service', ask, { from: 0, to: p.now })).toBe('SIGNERS_UNAUTHORIZED')
    expect(p.say('b', ask)).toBe('waits')
    // One no is no more than silence: three can still say yes
    expect(p.say('d', ask, { no: true })).toBe('waits')
    expect(p.say('c', ask)).toMatchObject({ step: { number: 1 }, orders })
    expect(Object.keys(p.state.signers.devices)).toEqual(['a', 'b', 'c', 'new'].map(id))
    expect(p.on('roots')).toEqual(['a', 'b', 'c', 'new'])
    // Whoever left has no say, and whoever came has one
    expect(p.ask('d', [remove('new')])[1]).toBe('SIGNERS_UNAUTHORIZED')
    const [next] = p.ask('new', [{ list: 'roots', settings: USUAL_LIST }])
    expect([p.say('a', next), made(p.say('b', next))]).toEqual(['waits', true])
  })

  it('ends what waits once too few are left who could say yes', () => {
    const p = group(['a', 'b', 'c', 'd'], 3), [ask] = p.ask('a', [remove('d')])
    expect([p.say('d', ask, { no: true }), p.say('c', ask, { no: true }), p.state.asks.size]).toEqual(['waits', 'stopped', 0])
  })

  it('gives each person one device, also where an owner becomes a group', () => {
    const p = group(['a', 'b', 'c'], 3), both = [id('c'), id('new')]
    p.persons.push(both)
    expect(p.ask('a', [admit('new', { roots: 1 }), { need: 3 }])[1]).toBe('SIGNERS_INVALID')
    // In place of the former one it is no second
    expect(p.ask('a', [admit('new', { roots: 1 }), remove('c')])[1]).toBe('waits')
    const owner = new Owned(['c', 'new'])
    owner.persons.push(both)
    const grouped = [{ proofs: {}, helpers: null }, { by: [], waitMs: DAY }, admit('other', { roots: 1 }), { need: 3 }] as const
    expect(owner.ask('c', grouped)[1]).toBe('SIGNERS_INVALID')
    expect(owner.ask('c', [...grouped.slice(0, 3), remove('new'), { need: 2 }])[1]).toBe('waits')
  })

  it('comes from one owner, and goes back to one, by the rule of the list before', () => {
    const p = new Owned(['phone']), [ask] = p.ask('passkey', [{ proofs: {}, helpers: null }, { by: [], waitMs: USUAL_WAIT_MS }, admit('new'), admit('other'), { list: 'roots', settings: { ...USUAL_LIST, quorum: 'any' } }, { need: 3 }])
    const quorums = () => [...p.state.lists].map(([purpose, l]) => [purpose, l.settings.quorum])
    expect(p.say('phone', ask)).toMatchObject({ step: { number: 1 } })
    // Roots take what a step takes, and one signer again once it is one owner's
    expect(quorums()).toEqual([['roots', 3], ['closings', 'majority']])
    expect(p.state.signers).toMatchObject({ need: 3, proofs: {}, by: [], former: [{ number: 1 }] })
    // The passkey was the owner's: it has no say in the group
    expect(p.ask('passkey', [remove('new')])[1]).toBe('SIGNERS_UNAUTHORIZED')
    // What a group doesn't have can't be brought in beside it
    for (const change of [{ proofs: { [id('p')]: 'passkey' }, helpers: null }, { proofs: {}, helpers: { weights: { [id('ann')]: 1 }, threshold: 1 } }, { by: [id('service')], waitMs: 0 }] as const) expect(p.ask('phone', [change])[1]).toBe('SIGNERS_INVALID')
    const [back] = p.ask('new', [{ need: null }, { proofs: { [id('p')]: 'passkey' }, helpers: null }, { by: [id('service')], waitMs: USUAL_WAIT_MS }])
    expect([p.say('other', back), made(p.say('phone', back))]).toEqual(['waits', true])
    expect(p.state.signers).toMatchObject({ need: null, by: [id('service')] })
    expect(quorums()).toEqual([['roots', 'any'], ['closings', 'majority']])
    // Now two of three keys count again: the passkey and more than half of the devices
    const [last] = p.ask('p', [remove('other')])
    expect([p.say('new', last), made(p.say('phone', last))]).toEqual(['waits', true])
  })

  it('changes as often as it wants, and never goes back', () => {
    const p = group(['a', 'b', 'c'], 3)
    for (let i = 0; i <= MAX_FORMER; i++) { const [ask] = p.ask('a', [{ list: 'roots', settings: { ...USUAL_LIST, spanMs: i } }]); p.say('b', ask); expect(made(p.say('c', ask))).toBe(true) }
    expect(p.state.signers.former).toEqual([])
    expect(p.state.before.size).toBe(0)
  })
})

describe('any order of asks and answers', () => {
  it('gives a step exactly when two keys, or one and the days, stand behind the same change', () => {
    let seed = 7
    const next = (n: number): number => Math.floor((seed = (seed * 48271) % 2147483647) / 2147483647 * n)
    const seen = new Map<string, number>()
    for (let run = 0; run < 400; run++) {
      const devices = ['a', 'b', 'c', 'd', 'e'].slice(0, 1 + next(5)), p = new Owned(devices)
      // The model: names, in lists without an order
      interface Asked { author: string; yes: Set<string>; no: Set<string> }
      let asks = new Map<string, Asked>(), former: number[] = []
      const has = (names: Set<string>) => ({ p: names.has('passkey'), c: names.has('code'), h: 2 * devices.filter(d => names.has(d)).length > devices.length })
      const count = (names: Set<string>) => Object.values(has(names)).filter(Boolean).length
      const stops = (names: Set<string>) => count(names) > 0 && devices.some(d => names.has(d))
      for (let turn = 0; turn < 25; turn++) {
        if (next(6) === 0) p.now += next(4) * DAY
        const who = [...devices, 'passkey', 'code'][next(devices.length + 2)]!, before = p.state.signers.step.number
        const after = new Map([...asks].map(([k, a]) => [k, { author: a.author, yes: new Set(a.yes), no: new Set(a.no) }]))
        const asksNew = asks.size === 0 || next(4) === 0, yes = asksNew || next(4) !== 0
        let ask: string, out: Did
        if (asksNew) {
          [ask, out] = p.ask(who, [next(2) === 0 ? { by: [id('service')], waitMs: USUAL_WAIT_MS } : { list: 'roots', settings: { ...USUAL_LIST, tie: 'out' } }])
          for (const [k, a] of after) if (a.author === who && count(a.yes) === 0) after.delete(k)
          after.set(ask, { author: who, yes: new Set(), no: new Set() })
        } else {
          ask = [...asks.keys()][next(asks.size)]!
          out = p.say(who, ask, yes ? { yes: true } : { no: true })
        }
        const it = after.get(ask)!, again = yes && it.yes.has(who), mine = (yes ? it.yes : it.no).add(who)
        former = former.filter(until => p.now < until)
        let expected = 'waits'
        if (!yes && stops(mine)) { expected = 'stopped'; after.delete(ask) }
        else if (count(it.yes) >= 2) {
          const both = has(it.yes).p && has(it.yes).c
          if (!both && former.length >= MAX_FORMER) expected = 'SIGNERS_FULL'
          else { expected = 'step'; after.clear(); if (!both) former.push(p.now + USUAL_WAIT_MS) }
        } else if (yes && !again) for (const [k, a] of after) {
          if (k === ask || count(a.yes) === 0) continue
          if (stops(it.yes)) after.delete(k)
          else if ((has(it.yes).p && has(a.yes).p) || (has(it.yes).c && has(a.yes).c)) expected = 'SIGNERS_WAITS'
        }
        expect(typeof out === 'string' ? out : 'step').toBe(expected)
        if (!expected.startsWith('SIGNERS_')) asks = after
        expect([p.state.signers.step.number, [...p.state.asks.keys()].sort()]).toEqual([before + Number(expected === 'step'), [...asks.keys()].sort()])
        // Whatever happens, one waits under each key
        for (const key of ['passkey', 'code']) expect([...p.state.asks.values()].filter(a => a.since !== null && a.yes.includes(id(key))).length).toBeLessThanOrEqual(1)
        seen.set(expected, (seen.get(expected) ?? 0) + 1)
      }
    }
    expect([...seen].filter(([, n]) => n > 50).map(([what]) => what).sort()).toEqual(['SIGNERS_FULL', 'SIGNERS_WAITS', 'step', 'stopped', 'waits'])
  })
})
