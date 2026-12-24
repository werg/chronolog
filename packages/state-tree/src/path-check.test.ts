import { readFileSync } from 'node:fs'
import { KEY_SCHEME, principalIdSync, bytesToHex, hexToBytes, NO_STEP, type StepName } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { copyBySealing, entryId, entryRoot, keysBeside, showPart, sealEntries, voteParts, type EntryPart } from '@chronolog/kernel'
import { askSigners, firstSigners, saySigners, signerList, USUAL_LIST, USUAL_WAIT_MS, type SignerChange, type SignerList, type SignersState, type SignersWord } from '@chronolog/authority/signers'
import { NO_END } from '@chronolog/authority/seats'
import { beforeAll, describe, expect, it } from 'vitest'
import { Tree, WitnessError } from './index.js'
import { checkPath, checkRoot, walkSteps, type LogSigners, type PathEvidence, type PathQuestion, type ShownEntry, type ShownStep } from './path-check.js'

const fill = (n: number): Uint8Array => new Uint8Array(32).fill(n)
const LOG = fill(0x11), OTHER_LOG = fill(0x12), AT = 1_766_500_000_000, F = AT - 5, A = AT - 7
const person = (n: number) => {
  const seed = fill(n), key = mldsa65PublicKeyFromSeedSync(seed), by = principalIdSync(key)
  return { seed, key, by, id: bytesToHex(by) }
}
type Person = ReturnType<typeof person>
const [phone, laptop, tablet, thief, passkey, code, service] = [1, 2, 3, 4, 5, 6, 7].map(person) as [Person, Person, Person, Person, Person, Person, Person]

/** The keys that come beside what is shown, each once, those of people who signed nothing among them. */
const KEYS = [phone, laptop, tablet, thief, passkey, code, service].map(p => [KEY_SCHEME, p.key] as const), keyOf = keysBeside(KEYS)

/** An entry as somebody is shown it: only the parts with these numbers. */
function shown(by: Person, parts: readonly EntryPart[], { log = LOG, domain = 'authority', at = AT, only = parts.map((_, i) => i), sealing = undefined as Uint8Array | undefined } = {}): ShownEntry {
  const head = { log, domain, by: by.by, at }, seed = fill(0x5e), id = entryId(head, entryRoot(seed, parts))
  const [seal] = sealEntries([sealing === undefined ? id : copyBySealing(id, sealing), fill(0x77)], by.seed)
  return { head, parts: only.map(i => showPart(seed, parts, i)), seal: seal!, ...(sealing === undefined ? {} : { sealing }) }
}
const idOf = (entry: ShownEntry, parts: readonly EntryPart[]): Uint8Array => entryId(entry.head, entryRoot(fill(0x5e), parts))
const hash = (step: StepName): Uint8Array => Uint8Array.from(step.hash.match(/../gu)!, h => parseInt(h, 16))

const usual = (...on: readonly (readonly [Person, number])[]): SignerList => signerList('rules', USUAL_LIST, Object.fromEntries(on.map(([p, weight]) => [p.id, { weight, until: NO_END, since: 0 }]))) as SignerList
function logSigners(lists: readonly (readonly [string, SignerList])[], log = LOG): LogSigners {
  const into = new Map<string, SignerList>()
  const signers = firstSigners({ devices: { [phone.id]: 0, [laptop.id]: 0 }, proofs: { [passkey.id]: 'passkey', [code.id]: 'code' }, helpers: null, by: [service.id], waitMs: USUAL_WAIT_MS, need: null }, lists, { lists: into })
  return { log: bytesToHex(log), signers, lists: into, before: new Map() }
}
interface StepSaid { readonly asks?: Person; readonly says?: readonly Person[]; readonly kinds?: ShownStep['kinds']; readonly word?: SignersWord; readonly about?: Uint8Array; readonly log?: Uint8Array; readonly domain?: string }
/** A step that the passkey asks for and the code says yes to. */
function madeStep(changes: readonly SignerChange[], step: StepName, { asks = passkey, says = [code], kinds = {}, word = { yes: {} }, about, log = LOG, domain = 'authority' }: StepSaid = {}): ShownStep {
  const parts: EntryPart[] = [['say/0', 'signers_ask', { changes, step: { number: step.number, hash: hash(step) } }]], ask = shown(asks, parts, { log, domain })
  return { ask, words: says.map(p => shown(p, [['say/0', 'signers_say', { ask: about ?? idOf(ask, parts), step: { number: step.number, hash: hash(step) }, word }]], { log, domain })), kinds }
}

const STATE = { notes: { ann: 'hello', ben: 'there' }, account: { ada: 7 } }
let tree: Tree, root: Uint8Array
beforeAll(() => { tree = Tree.of(STATE); root = tree.root })

interface VoteSaid { readonly step?: StepName; readonly through?: number | null; readonly authority?: number; readonly over?: Uint8Array; readonly picture?: Uint8Array; readonly domain?: string; readonly log?: Uint8Array; readonly at?: number; readonly only?: number[]; readonly sealing?: Uint8Array }
/** The parts of a vote: after `request` come `under` and `root`. */
function vote(by: Person, { step = NO_STEP, through = F, authority = A, over = root, domain = 'votes/app', only = [1, 2], picture, ...rest }: VoteSaid = {}): ShownEntry {
  const parts: EntryPart[] = [['request', 'r'], ...voteParts({ under: step, root: { through, authority, root: over, ...(picture === undefined ? {} : { picture }) } })]
  expect(parts.map(p => p[0])).toEqual(['request', 'under', 'root'])
  return shown(by, parts, { domain, only, ...rest })
}

const from = logSigners([['roots', usual([phone, 1], [laptop, 1], [service, 1])]])
const ask = (more: Partial<PathQuestion> = {}): PathQuestion => ({ from, domain: 'app', path: ['notes', 'ann'], ...more })
const shows = (votes: readonly ShownEntry[], more: Partial<PathEvidence> = {}): PathEvidence => ({ steps: [], votes, keys: KEYS, proof: tree.prove(['notes', 'ann']), ...more })

describe('what a log says at a path', () => {
  it('comes with whom one believes, and as of when', () => {
    const got = checkPath(ask(), shows([vote(phone), vote(service)]))
    expect(got.answer).toMatchObject({ found: 'value', value: 'hello' })
    expect(got).toMatchObject({ signedBy: { keys: { [phone.id]: 1, [service.id]: 1 }, weight: 2, need: 2, all: 3 }, asOf: { throughMs: F, authorityMs: A }, step: NO_STEP })
  })

  it('a single one who signs is named like all others', () => {
    const alone = logSigners([['roots', usual([service, 1])]])
    expect(checkPath(ask({ from: alone }), shows([vote(service)])).signedBy).toEqual({ keys: { [service.id]: 1 }, weight: 1, need: 1, all: 1 })
  })

  it('that nothing stands there is an answer too, and the way to a neighbour is none', () => {
    const votes = [vote(phone), vote(laptop)], proof = (path: string[]) => tree.prove(path, { neighbours: true })
    expect(checkPath(ask({ path: ['notes', 'cleo'] }), shows(votes, { proof: proof(['notes', 'cleo']) })).answer).toEqual({ found: false })
    expect(checkPath(ask({ path: ['chat'] }), shows(votes, { proof: proof(['chat']) })).answer).toEqual({ found: false })
    expect(() => checkPath(ask({ path: ['account', 'ada'] }), shows(votes))).toThrow(WitnessError)
    expect(() => checkPath(ask(), shows(votes, { proof: proof(['account', 'ada']) }))).toThrow(WitnessError)
    expect(() => checkPath(ask(), shows([vote(phone, { over: fill(9) }), vote(laptop, { over: fill(9) })]))).toThrow(WitnessError)
  })

  it('goes by the weights on the list, and by one list for all domains', () => {
    const own = logSigners([['roots', usual([service, 3], [phone, 1], [laptop, 1])], ['roots:app', usual([phone, 1])]])
    expect(checkPath(ask({ from: own }), shows([vote(service)])).signedBy).toMatchObject({ weight: 3, need: 3, all: 5 })
    expect(() => checkPath(ask({ from: own }), shows([vote(phone), vote(laptop)]))).toThrow('PATH_TOO_FEW: signed with weight 2, and it takes 3')
  })

  it('says what enough of them made of the state, and the root stands without that too', () => {
    const picture = (...votes: ShownEntry[]) => { const got = checkRoot(from, 'app', votes, keyOf); expect(got.root).toEqual(root); return got.picture }
    const p = (n: number) => ({ picture: fill(n) })
    expect(picture(vote(phone, p(1)), vote(laptop, p(1)))).toEqual(fill(1))
    expect(picture(vote(phone, p(1)), vote(laptop, p(1)), vote(service, p(2)))).toEqual(fill(1))
    for (const other of [{}, p(2)]) expect(picture(vote(phone, p(1)), vote(laptop, other))).toBeNull()
  })

  it('in a private domain the signature covers what the entry was sealed into', () => {
    const votes = [vote(phone, { sealing: fill(8) }), vote(laptop, { sealing: fill(8) })]
    expect(checkPath(ask(), shows(votes)).signedBy.weight).toBe(2)
    expect(() => checkPath(ask(), shows([votes[0]!, { ...votes[1]!, sealing: fill(7) }]))).toThrow('PATH_ENTRY')
  })
})

describe('nothing follows from', () => {
  const refused = (votes: () => readonly ShownEntry[], why: string | RegExp, question: Partial<PathQuestion> = {}) => () => { expect(() => checkPath(ask(question), shows(votes()))).toThrow(why) }
  it('no vote', refused(() => [], 'PATH_TOO_FEW'))
  it('too few', refused(() => [vote(phone)], 'PATH_TOO_FEW: signed with weight 1, and it takes 2'))
  it('one twice', refused(() => [vote(phone), vote(phone, { at: AT + 1 })], 'by the same signer'))
  it('somebody who is not on the list', refused(() => [vote(phone), vote(thief)], 'not on the list'))
  it('a root of another domain', refused(() => [vote(phone), vote(laptop, { domain: 'votes/bank' })], 'another domain'))
  it('a root of the domain itself, where no votes are', refused(() => [vote(phone), vote(laptop, { domain: 'app' })], 'another domain'))
  it('a root of another log', refused(() => [vote(phone), vote(laptop, { log: OTHER_LOG })], 'another log'))
  it('two roots', refused(() => [vote(phone), vote(laptop, { over: fill(3) })], 'one root'))
  it('two times', refused(() => [vote(phone), vote(laptop, { through: F + 1 })], 'one root'))
  it('two cuts of the authority', refused(() => [vote(phone), vote(laptop, { authority: A + 1 })], 'one root'))
  it('an early root', refused(() => [vote(phone, { through: null }), vote(laptop, { through: null })], 'a root up to a time'))
  it('a vote that does not show its step', refused(() => [vote(phone), vote(laptop, { only: [2] })], 'the step it stands under'))
  it('a vote that does not show its root', refused(() => [vote(phone), vote(laptop, { only: [1] })], 'a root up to a time'))
  it('a vote under another step', refused(() => [vote(phone), vote(laptop, { step: { number: 1, hash: 'ab'.repeat(32) } })], 'another step'))
  it('the step of another vote', refused(() => { const [a, b] = [vote(laptop), vote(laptop, { step: { number: 1, hash: 'ab'.repeat(32) } })]; return [vote(phone), { ...b, parts: [a.parts[0]!, b.parts[1]!] }] }, 'do not belong together'))
  it('a changed signature, key or date', () => {
    const [good, own] = [vote(phone), vote(laptop)], bent = own.seal.signatures[0]!.slice()
    bent[100]! ^= 1
    for (const [bad, why] of [[{ ...own, seal: { ...own.seal, signatures: [bent] } }, 'did not sign'], [{ ...own, seal: { signatures: own.seal.signatures } }, 'did not sign'],
      [{ ...own, head: { ...own.head, at: AT + 1 } }, 'did not sign'], [{ ...own, parts: [] }, 'belong together'], [{ ...own, seal: { ...own.seal, signatures: [] } }, 'did not sign']] as const) {
      expect(() => checkPath(ask(), shows([good, bad]))).toThrow(why)
    }
    // The key of somebody else, or none, is no key of theirs
    for (const keys of [KEYS.filter(([, key]) => key !== laptop.key), [KEYS[0]!, [KEY_SCHEME, thief.key] as const], [KEYS[0]!, ['other', laptop.key] as const], []]) expect(() => checkPath(ask(), shows([good, own], { keys }))).toThrow("key is not there")
  })
  it('a signer whose right had ended', () => {
    const ends = signerList('rules', { ...USUAL_LIST, quorum: 1 }, { [phone.id]: { weight: 1, until: NO_END, since: 0 }, [laptop.id]: { weight: 1, until: Math.floor(AT / 60_000), since: 0 } }) as SignerList
    const timed = logSigners([['roots', ends]])
    expect(checkPath(ask({ from: timed }), shows([vote(laptop, { at: AT - 60_000, through: F - 60_000 })])).signedBy.weight).toBe(1)
    expect(() => checkPath(ask({ from: timed }), shows([vote(laptop)]))).toThrow('had ended')
    expect(() => checkPath(ask({ from: timed }), shows([vote(laptop, { at: AT - 60_000 })]))).toThrow('had ended')
  })
  it('a list that is not there', refused(() => [vote(phone)], 'nobody signs roots here', { from: logSigners([['closings', usual([phone, 1])]]) }))
})

interface RootVector { readonly name: string; readonly holds: boolean; readonly values: { readonly log: string; readonly domain: string; readonly by: string; readonly at: number }; readonly author: string; readonly signature: string; readonly parts: readonly { readonly json: string; readonly salt: string; readonly place: number; readonly way: readonly string[] }[] }

it('votes made elsewhere are read alike (the vectors of the entry format)', () => {
  const { signers, votes } = JSON.parse(readFileSync(new URL('../../kernel/vectors/entry-v2.json', import.meta.url), 'utf8')) as { signers: { name: string; signingSeed: string; id: string }[]; votes: { roots: RootVector[] } }
  const read = (json: string) => JSON.parse(json, (_, v: unknown) => (typeof v === 'object' && v !== null && 'hex' in v ? hexToBytes(v.hex as string) : v)) as EntryPart
  expect(votes.roots.map(r => r.holds)).toEqual([true, true, false, false])
  for (const r of votes.roots) {
    const ada = signers.find(s => s.name === r.author)!, parts = r.parts.map(p => ({ part: read(p.json), salt: hexToBytes(p.salt), place: p.place, way: p.way.map(hexToBytes) }))
    const { log, domain, by, at } = r.values, under = parts.find(p => p.part[0] === 'under')?.part
    const start = logSigners([['roots', signerList('rules', USUAL_LIST, { [ada.id]: { weight: 1, until: NO_END, since: 0 } }) as SignerList]], hexToBytes(log))
    const step = under === undefined || under[1] === null ? NO_STEP : { number: under[1] as number, hash: bytesToHex(under[2] as Uint8Array) }
    const shownVote: ShownEntry = { head: { log: hexToBytes(log), domain, by: hexToBytes(by), at }, parts, seal: { signatures: [hexToBytes(r.signature)] } }
    // Their root is of no tree: whoever comes to the proof has taken the vote
    expect(() => checkPath(ask({ from: { ...start, signers: { ...start.signers, step: { ...start.signers.step, ...step } } }, domain: domain.slice('votes/'.length) }), shows([shownVote], { keys: [[KEY_SCHEME, mldsa65PublicKeyFromSeedSync(hexToBytes(ada.signingSeed))]] })), r.name).toThrow(r.holds ? /^STATE_TREE_WITNESS/u : /^PATH_/u)
  }
})

describe('steps', () => {
  /** The laptop goes, the tablet comes. */
  const swap: readonly SignerChange[] = [{ remove: [laptop.id] }, { admit: tablet.id, lists: { roots: 1 } }], kinds = { [tablet.id]: 'device' } as const
  const again: readonly SignerChange[] = [{ remove: [phone.id] }]
  /** What the log itself makes of a step, which knows its keys. */
  function took(start: LogSigners, changes: readonly SignerChange[], kind: 'device' | 'keyring' = 'device'): LogSigners {
    const state: SignersState = { signers: start.signers, lists: new Map(start.lists), ended: new Map(), steps: new Map(), asks: new Map(), before: new Map(start.before) }
    askSigners(start.log, state, 'ask', passkey.id, changes, start.signers.step, AT, () => kind)
    expect(saySigners(start.log, state, 'ask', 'word', code.id, { yes: {} }, start.signers.step, AT, () => kind)).toMatchObject({ step: { number: start.signers.step.number + 1 } })
    return { log: start.log, signers: state.signers, lists: state.lists, before: state.before }
  }
  const one = took(from, swap), two = took(one, again), first = madeStep(swap, NO_STEP, { kinds }), second = madeStep(again, one.signers.step)
  const by = (step: StepName, ...who: Person[]) => who.map(p => vote(p, { step }))
  const refuses = (steps: readonly ShownStep[], votes: readonly ShownEntry[], why: string | RegExp, question: Partial<PathQuestion> = {}) => { expect(() => checkPath(ask(question), shows(votes, { steps }))).toThrow(why) }

  it('lead to who signs now, and the next check goes on from there', () => {
    const got = checkPath(ask(), shows(by(one.signers.step, phone, tablet), { steps: [first] }))
    expect(got.step).toEqual({ number: 1, hash: one.signers.step.hash })
    expect(got.signers).toEqual(one)
    const both = checkPath(ask(), shows(by(two.signers.step, service, tablet), { steps: [first, second] }))
    expect(both.signedBy).toMatchObject({ keys: { [service.id]: 1, [tablet.id]: 1 }, all: 2 })
    expect(checkPath(ask({ from: got.signers }), shows(by(two.signers.step, service, tablet), { steps: [second] }))).toEqual(both)
  })

  it('give the lists without a path, from wherever one already is', () => {
    expect(walkSteps(from, [], keyOf)).toBe(from)
    expect(walkSteps(from, [first, second], keyOf)).toEqual(two)
    expect(walkSteps(one, [second], keyOf)).toEqual(two)
    for (const known of [NO_STEP, one.signers.step, two.signers.step]) expect(walkSteps(from, [first, second], keyOf, known)).toEqual(two)
    expect(() => walkSteps(from, [first], keyOf, two.signers.step)).toThrow('PATH_OLDER')
    expect(() => walkSteps(from, [second], keyOf)).toThrow('PATH_STEP')
    expect(() => walkSteps(one, [first], keyOf)).toThrow('PATH_STEP')
  })

  it('goes over to the stronger of two after the same list, and takes nobody back', () => {
    // Somebody with both devices and the passkey, then the owner with passkey and code; each names the genesis' list
    const thiefs = madeStep([{ admit: tablet.id, lists: { roots: 1 } }], NO_STEP, { asks: phone, says: [laptop, passkey], kinds }), owners = madeStep([{ remove: [laptop.id] }], NO_STEP)
    const straight = walkSteps(from, [owners], keyOf), over = walkSteps(from, [thiefs, owners], keyOf)
    expect([over.signers, over.lists]).toEqual([straight.signers, straight.lists])
    expect(walkSteps(walkSteps(from, [thiefs], keyOf), [owners], keyOf)).toEqual(over)
    expect(() => walkSteps(from, [owners, thiefs], keyOf)).toThrow('PATH_STEP')
  })

  it('whoever signed under an earlier one does not count', () => {
    refuses([first], by(NO_STEP, laptop, phone), 'not on the list')
    refuses([first], by(NO_STEP, phone, service), 'under another step')
    refuses([first], by(one.signers.step, laptop, phone), 'not on the list')
    // The step kept quiet about
    refuses([], by(one.signers.step, phone, service), 'under another step')
    // One that no vote names
    refuses([first, second], by(one.signers.step, service, tablet), 'under another step')
  })

  it('a wrong word for what a key is gives another step', () => {
    const list: readonly SignerChange[] = [{ admit: tablet.id, lists: {} }], real = took(from, list)
    expect(checkPath(ask(), shows(by(real.signers.step, phone, laptop), { steps: [madeStep(list, NO_STEP, { kinds })] })).step.number).toBe(1)
    refuses([madeStep(list, NO_STEP, { kinds: { [tablet.id]: 'keyring' } })], by(real.signers.step, phone, laptop), 'under another step')
    refuses([madeStep(list, NO_STEP)], by(real.signers.step, phone, laptop), 'only a device of this log is let in')
  })

  it('one that somebody made up with keys of their own is none', () => {
    const own: readonly SignerChange[] = [{ remove: [phone.id, laptop.id] }, { admit: thief.id, lists: { roots: 9 } }], kinds = { [thief.id]: 'device' } as const
    refuses([madeStep(own, NO_STEP, { asks: thief, says: [thief], kinds })], by(took(from, own).signers.step, thief), 'SIGNERS_UNAUTHORIZED')
    // With one stolen key it waits, and only the service's word ends that
    refuses([madeStep(own, NO_STEP, { says: [], kinds })], [], 'these words do not make it')
    refuses([madeStep(own, NO_STEP, { says: [passkey], kinds })], [], 'these words do not make it')
    refuses([madeStep(own, NO_STEP, { says: [thief], kinds, word: { from: AT, to: AT + USUAL_WAIT_MS } })], [], 'SIGNERS_UNAUTHORIZED')
  })

  it('what an app let somebody sign in its own domain makes none', () => {
    refuses([madeStep(swap, NO_STEP, { kinds, domain: 'app' })], [], 'not said in the authority')
    refuses([{ ...first, words: madeStep(swap, NO_STEP, { kinds, domain: 'app' }).words }], [], 'not said in the authority')
  })

  it('one in another form makes none', () => {
    const step = { number: 0, hash: hash(NO_STEP) }
    const forms: readonly (readonly EntryPart[])[] = [[['say/0', 'signers_ask', { changes: swap, step, more: 1 }]], [['say/0', 'signers_ask', { changes: swap }]], [['say/0', 'signers_ask', { changes: swap, step }, 1]],
      [['say/0', 'signers_ask', { changes: swap, step: { ...step, hash: NO_STEP.hash } }]], [['say/0', 'signers_ask', { changes: [{ remove: 'all' }], step }]],
      [['say/0', 'grant', { changes: swap, step }]], [['say/0', 'signers_ask', null]], [['say/0', 'signers_ask', { changes: swap, step }], ['say/1', 'grant', {}]]]
    for (const parts of forms) refuses([{ ...first, ask: shown(passkey, parts) }], [], 'first somebody asks')
  })

  it('a word for another step, another ask or another log makes none', () => {
    refuses([{ ...first, words: madeStep(swap, { number: 1, hash: 'ab'.repeat(32) }).words }], [], 'about something else')
    refuses([madeStep(swap, NO_STEP, { kinds, about: fill(3) })], [], 'about something else')
    refuses([madeStep(swap, { number: 1, hash: 'ab'.repeat(32) }, { kinds })], [], 'SIGNERS_STEP_TAKEN')
    refuses([madeStep(swap, NO_STEP, { kinds, log: OTHER_LOG })], [], 'another log')
    refuses([first, first], [], 'step 2: SIGNERS_')
    refuses([second], [], 'step 1: SIGNERS_STEP_TAKEN')
    refuses([{ ...first, ask: first.words[0]! }], [], 'first somebody asks')
    refuses([{ ...first, words: [first.words[0]!, first.words[0]!] }], [], 'before the last word')
    refuses([madeStep(swap, NO_STEP, { kinds, says: [phone], word: { no: true } })], [], /these words do not make it|was stopped/u)
  })

  it('an answer that goes back before what was seen is refused', () => {
    const seen = { step: { number: 1, hash: one.signers.step.hash }, throughMs: F }
    expect(checkPath(ask({ seen }), shows(by(one.signers.step, phone, tablet), { steps: [first] })).asOf.throughMs).toBe(F)
    expect(checkPath(ask({ seen, from: one }), shows(by(one.signers.step, phone, tablet))).step.number).toBe(1)
    expect(checkPath(ask({ seen }), shows(by(two.signers.step, service, tablet), { steps: [first, second] })).step.number).toBe(2)
    refuses([], by(NO_STEP, phone, laptop), 'PATH_OLDER', { seen })
    refuses([madeStep(again, NO_STEP)], by(took(from, again).signers.step, laptop, service), 'PATH_OLDER', { seen })
    refuses([first], by(one.signers.step, phone, tablet), 'PATH_OLDER', { seen: { ...seen, throughMs: F + 1 } })
  })
})
