import { readFileSync, writeFileSync } from 'node:fs'
import { blake3Key, blake3Keyed, blake3Sync, bytesToHex, hexToBytes, type CborValue, encodeCanonicalCbor, sha256Sync } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { NO_END } from './seats.js'
import {
  areSignerChanges, askSigners, firstSigners, saySigners, signerChangesHash, signerList, signerListHash, stepHash, USUAL_LIST, USUAL_WAIT_MS,
  type SignerChange, type SignerList, type Signers, type SignersState,
} from './signers.js'
import { type Chain, chainFile, randomChain } from './signers-chains.fixture.js'

/**
 * A chain of steps with all that a step's hash covers, for readers in other languages: `bytes` is what is hashed, the canonical CBOR of
 * [use, value], and `hash` its SHA-256. A list's bytes have the root over its signers in their place. `SIGNERS_VECTORS=write` writes the file anew.
 */
const FILE = new URL('../vectors/signers-v1.json', import.meta.url)

interface Hashed<T> { readonly value: T; readonly bytes: string; readonly hash: string }
type Now = Omit<Signers, 'step' | 'former'>
interface Vectors {
  readonly log: string
  readonly start: { readonly signers: Hashed<Now>; readonly lists: Readonly<Record<string, Hashed<SignerList>>> }
  readonly steps: readonly {
    readonly changes: Hashed<readonly SignerChange[]>
    readonly signers: Hashed<Now>
    readonly lists: Readonly<Record<string, Hashed<SignerList>>>
    /** `lists` has the hash of each list by its purpose, and under '' that of `signers`. */
    readonly step: Hashed<{ readonly log: string; readonly number: number; readonly before: string; readonly changes: string; readonly lists: Readonly<Record<string, string>> }>
  }[]
  /** Longer lists, for the shape of the tree over their signers. */
  readonly lists: readonly (Hashed<SignerList> & { readonly root: string })[]
}

const plain = (v: unknown): CborValue => typeof v === 'number' ? BigInt(v) : Array.isArray(v) ? v.map(plain)
  : v !== null && typeof v === 'object' ? new Map(Object.entries(v).map(([k, x]) => [k, plain(x)])) : v as CborValue
function hashed<T>(use: string, value: T): Hashed<T> {
  const bytes = encodeCanonicalCbor([`chronolog/${use}/v1`, plain(value)])
  return { value, bytes: bytesToHex(bytes), hash: bytesToHex(sha256Sync(bytes)) }
}

/** A list, its root worked out here a second time: from below, and what is left over goes up as it is. */
function hashedList(value: SignerList): Hashed<SignerList> & { readonly root: string } {
  const keyed = (use: string, ...bytes: Uint8Array[]) => blake3Keyed(blake3Key(blake3Sync(new TextEncoder().encode(`chronolog/signer-list/v1/${use}`))), Uint8Array.from(bytes.flatMap(b => [...b])))
  const u64 = (n: number) => new Uint8Array(BigUint64Array.of(BigInt(n)).buffer)
  let row = Object.keys(value.signers).sort().map(key => { const { weight, until, since } = value.signers[key]!; return keyed('member', hexToBytes(key), u64(weight), u64(until), u64(since), u64(0)) })
  const count = row.length
  while (row.length > 1) row = Array.from({ length: Math.ceil(row.length / 2) }, (_, i) => row[2 * i + 1] === undefined ? row[2 * i]! : keyed('inner', row[2 * i]!, row[2 * i + 1]!))
  const { signers: _, ...rest } = value, root = bytesToHex(row[0] ?? new Uint8Array(32))
  return { ...hashed('signer-list', { ...rest, count, root }), value, root }
}

const id = (name: string): string => bytesToHex(new TextEncoder().encode(name.padEnd(32, '.')))
const [phone, laptop, tablet, desk, service, another, passkey, code, paper, ann, ben, orderer] = ['phone', 'laptop', 'tablet', 'desk', 'service', 'another service', 'passkey', 'code', 'new code', 'ann', 'ben', 'orderer'].map(id) as [string, string, string, string, string, string, string, string, string, string, string, string]
const LOG = id('log')

/** Each step by whoever counts then: the first asks, the others say yes. The owner's proofs, and once a group has the log enough of its devices. */
const CHAIN: readonly { readonly by: readonly string[]; readonly changes: readonly SignerChange[] }[] = [
  { by: [passkey, code], changes: [{ remove: [phone] }, { admit: tablet, lists: { roots: 1 }, until: 30_000_000 }, { admit: desk, lists: { 'closings:später': 300 } }] },
  { by: [passkey, code], changes: [{ proofs: { [passkey]: 'passkey', [paper]: 'code' }, helpers: { weights: { [ann]: 1, [ben]: 2 }, threshold: 2 } }, { by: [service], waitMs: 0 }] },
  { by: [passkey, paper], changes: [{ list: 'roots', settings: { quorum: 1, least: 1, liars: 0, spanMs: 5_000_000_000, tie: 'out' } }, { service, with: another }] },
  { by: [passkey, paper], changes: [{ orders: { notes: 'a1616101', später: 'f6' } }, { goesOn: { notes: [1_900_000_000_000, [desk, phone, tablet].sort()], später: [0, []] } }, { by: [], waitMs: USUAL_WAIT_MS }] },
  { by: [passkey, paper], changes: [{ proofs: {}, helpers: null }, { admit: phone, lists: { roots: 1, closings: 1 } }, { need: 3 }] },
  { by: [phone, desk, tablet], changes: [{ remove: [laptop] }, { need: 3 }] },
  { by: [tablet, phone, desk], changes: [{ need: null }, { proofs: { [passkey]: 'passkey' }, helpers: null }] },
]

function make(): Vectors {
  const state: SignersState = { signers: undefined as never, lists: new Map(), steps: new Map(), asks: new Map(), before: new Map() }
  const list = (...keys: string[]): SignerList => signerList('rules', USUAL_LIST, Object.fromEntries(keys.map(k => [k, { weight: 1, until: NO_END, since: 0 }]))) as SignerList
  state.signers = firstSigners({ devices: { [phone]: 0, [laptop]: 0 }, proofs: { [passkey]: 'passkey', [code]: 'code' }, helpers: null, by: [service], waitMs: USUAL_WAIT_MS, need: null, handed: {} },
    [['roots', list(phone, laptop, service)], ['closings', list(phone, laptop)], ['closings:später', list(laptop)]], state)
  const now = () => {
    const { step: _step, former: _former, ...signers } = state.signers
    return { signers: hashed('signers', signers), lists: Object.fromEntries([...state.lists].map(([purpose, l]) => [purpose, hashedList(l)])) }
  }
  const start = now()
  const steps = CHAIN.map(({ by: [first, ...others], changes }, i) => {
    const before = { number: state.signers.step.number, hash: state.signers.step.hash }, ask = id(`ask ${i}`)
    const kindOf = (key: string) => key === orderer ? 'orders' as const : [phone, laptop, tablet, desk].includes(key) ? 'device' as const : null
    let out = askSigners(LOG, state, ask, first!, changes, before, 1000 + 10 * i, kindOf)
    for (const [j, key] of others.entries()) if (out === 'waits') out = saySigners(LOG, state, ask, id(`word ${i} ${j}`), key, { yes: true }, before, 1001 + 10 * i + j, kindOf)
    if (typeof out === 'string' || 'code' in out) throw new Error(`step ${i + 1}: ${JSON.stringify(out)}`)
    const row = state.steps.get(String(i + 1))!
    const step = { changes: hashed('signer-changes', changes), ...now(), step: hashed('signers-step', { log: LOG, number: i + 1, before: before.hash, changes: row.changes, lists: row.lists }) }
    expect(step.step.hash).toBe(out.step.hash)
    return step
  })
  const long = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 256].map(n => hashedList(signerList('rules', { ...USUAL_LIST, quorum: 'all' },
    Object.fromEntries(Array.from({ length: n }, (_, i) => [bytesToHex(blake3Sync(Uint8Array.of(i))), { weight: 1 + i, until: NO_END, since: i }]))) as SignerList))
  return { log: LOG, start, steps, lists: long }
}

describe('the vectors of a chain of steps', () => {
  if (process.env['SIGNERS_VECTORS'] === 'write') writeFileSync(FILE, `${JSON.stringify(make(), null, 1)}\n`)
  const vectors = JSON.parse(readFileSync(FILE, 'utf8')) as Vectors

  it('are what the log makes of these changes', () => {
    expect(vectors).toEqual(make())
  })

  it('lead from each step to the next by the hashes of its parts', () => {
    let before = '0'.repeat(64)
    for (const [i, { changes, signers, lists, step }] of vectors.steps.entries()) {
      expect(areSignerChanges(changes.value)).toBe(true)
      expect(signerChangesHash(changes.value)).toBe(changes.hash)
      const hashes = { '': signers.hash, ...Object.fromEntries(Object.entries(lists).map(([purpose, l]) => [purpose, l.hash])) }
      for (const l of Object.values(lists)) expect(signerListHash(l.value)).toBe(l.hash)
      expect(step.value).toEqual({ log: vectors.log, number: i + 1, before, changes: changes.hash, lists: hashes })
      expect(stepHash(vectors.log, i + 1, before, { changes: changes.hash, lists: hashes })).toBe(step.hash)
      before = step.hash
    }
  })

  it('has the root of a list of any length', () => {
    for (const l of vectors.lists) expect(signerListHash(l.value)).toBe(l.hash)
    expect(vectors.lists.map(l => Object.keys(l.value.signers).length)).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 256])
  })

  it('has another hash for another log, number, step before, change or list', () => {
    const { value, hash } = vectors.steps[1]!.step
    const others = [{ ...value, log: id('other') }, { ...value, number: 3 }, { ...value, before: value.changes }, { ...value, changes: value.before }, { ...value, lists: { ...value.lists, roots: value.before } }]
    expect(new Set([hash, ...others.map(v => stepHash(v.log, v.number, v.before, v))]).size).toBe(6)
  })
})

/** Random chains with what the log refused, for the same readers. */
const CHAINS = new URL('../vectors/signer-chains-v1.json', import.meta.url)

describe('the vectors of random chains', () => {
  const said = (chain: Chain): string[] => chain.facts.map(({ out }) => typeof out === 'string' ? out : 'refused' in out ? out.refused : 'step')
  const usual = chainFile(1, 24, 40), seeds = Array.from({ length: 5000 }, (_, i) => 1000 + i), rare = ['SIGNERS_FULL', 'confirmed'].map(way => seeds.find(seed => said(randomChain(seed, 40)).includes(way))!)
  const made = { ...usual, chains: [...usual.chains, ...rare.map(seed => randomChain(seed, 40))] }
  if (process.env['SIGNERS_VECTORS'] === 'write') writeFileSync(CHAINS, `${JSON.stringify(made)}\n`)

  it('are what the log makes of them, with every way a fact can go', () => {
    expect(JSON.parse(readFileSync(CHAINS, 'utf8'))).toEqual(made)
    const ways = new Set(made.chains.flatMap(said))
    expect([...ways].sort()).toEqual(['SIGNERS_ASK_UNKNOWN', 'SIGNERS_FULL', 'SIGNERS_INVALID', 'SIGNERS_STEP_TAKEN', 'SIGNERS_UNAUTHORIZED', 'SIGNERS_WAITS', 'confirmed', 'step', 'stopped', 'waits'])
    // Some of the steps took the place of another one
    expect(made.chains.flatMap(({ facts }) => facts.filter((f, i) => typeof f.out === 'object' && 'step' in f.out && i > 0 && f.under.hash !== facts[i - 1]!.has.step)).length).toBeGreaterThan(0)
  })
})
