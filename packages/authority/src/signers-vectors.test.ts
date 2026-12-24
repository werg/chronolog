import { readFileSync, writeFileSync } from 'node:fs'
import { bytesToHex, type CborValue, encodeCanonicalCbor, sha256Sync } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { NO_END } from './seats.js'
import {
  areSignerChanges, askSigners, firstSigners, saySigners, signerChangesHash, signerList, signerListHash, stepHash, USUAL_LIST, USUAL_WAIT_MS,
  type SignerChange, type SignerList, type Signers, type SignersState,
} from './signers.js'

/**
 * A chain of steps with all that a step's hash covers, for readers in other languages: `bytes` is what is hashed, the canonical CBOR of
 * [use, value], and `hash` its SHA-256. `SIGNERS_VECTORS=write` writes the file anew.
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
}

const plain = (v: unknown): CborValue => typeof v === 'number' ? BigInt(v) : Array.isArray(v) ? v.map(plain)
  : v !== null && typeof v === 'object' ? new Map(Object.entries(v).map(([k, x]) => [k, plain(x)])) : v as CborValue
function hashed<T>(use: string, value: T): Hashed<T> {
  const bytes = encodeCanonicalCbor([`chronolog/${use}/v1`, plain(value)])
  return { value, bytes: bytesToHex(bytes), hash: bytesToHex(sha256Sync(bytes)) }
}

const id = (name: string): string => bytesToHex(new TextEncoder().encode(name.padEnd(32, '.')))
const [phone, laptop, tablet, desk, service, another, passkey, code, paper, ann, ben, orderer] = ['phone', 'laptop', 'tablet', 'desk', 'service', 'another service', 'passkey', 'code', 'new code', 'ann', 'ben', 'orderer'].map(id) as [string, string, string, string, string, string, string, string, string, string, string, string]
const LOG = id('log')

/** Each step by whoever counts then: the first asks, the others say yes. The owner's proofs, and once a group has the log enough of its devices. */
const CHAIN: readonly { readonly by: readonly string[]; readonly changes: readonly SignerChange[] }[] = [
  { by: [passkey, code], changes: [{ remove: [phone] }, { admit: tablet, lists: { roots: 1 }, until: 30_000_000 }, { admit: desk, lists: { 'closings:später': 300 } }] },
  { by: [passkey, code], changes: [{ proofs: { [passkey]: 'passkey', [paper]: 'code' }, helpers: { weights: { [ann]: 1, [ben]: 2 }, threshold: 2 } }, { by: [service], waitMs: 0 }] },
  { by: [passkey, paper], changes: [{ list: 'roots', settings: { quorum: 1, least: 1, liars: 0, spanMs: 5_000_000_000, tie: 'out' } }, { service, with: another }] },
  { by: [passkey, paper], changes: [{ orders: { notes: 'a1616101', später: 'f6' } }, { by: [], waitMs: USUAL_WAIT_MS }] },
  { by: [passkey, paper], changes: [{ proofs: {}, helpers: null }, { admit: phone, lists: { roots: 1, closings: 1 } }, { need: 3 }] },
  { by: [phone, desk, tablet], changes: [{ remove: [laptop] }, { need: 3 }] },
  { by: [tablet, phone, desk], changes: [{ need: null }, { proofs: { [passkey]: 'passkey' }, helpers: null }] },
]

function make(): Vectors {
  const state: SignersState = { signers: undefined as never, lists: new Map(), ended: new Map(), steps: new Map(), asks: new Map(), before: new Map() }
  const list = (...keys: string[]): SignerList => signerList('rules', USUAL_LIST, Object.fromEntries(keys.map(k => [k, { weight: 1, until: NO_END, since: 0 }]))) as SignerList
  state.signers = firstSigners({ devices: { [phone]: 0, [laptop]: 0 }, proofs: { [passkey]: 'passkey', [code]: 'code' }, helpers: null, by: [service], waitMs: USUAL_WAIT_MS, need: null },
    [['roots', list(phone, laptop, service)], ['closings', list(phone, laptop)], ['closings:später', list(laptop)]], state)
  const now = () => {
    const { step: _step, former: _former, ...signers } = state.signers
    return { signers: hashed('signers', signers), lists: Object.fromEntries([...state.lists].map(([purpose, l]) => [purpose, hashed('signer-list', l)])) }
  }
  const start = now()
  const steps = CHAIN.map(({ by: [first, ...others], changes }, i) => {
    const before = { number: state.signers.step.number, hash: state.signers.step.hash }, ask = id(`ask ${i}`)
    const kindOf = (key: string) => key === orderer ? 'orders' as const : [phone, laptop, tablet, desk].includes(key) ? 'device' as const : null
    let out = askSigners(LOG, state, ask, first!, changes, before, 1000 + 10 * i, kindOf)
    for (const [j, key] of others.entries()) if (out === 'waits') out = saySigners(LOG, state, ask, id(`word ${i} ${j}`), key, { yes: {} }, before, 1001 + 10 * i + j, kindOf)
    if (typeof out === 'string' || 'code' in out) throw new Error(`step ${i + 1}: ${JSON.stringify(out)}`)
    const row = state.steps.get(String(i + 1))!
    const step = { changes: hashed('signer-changes', changes), ...now(), step: hashed('signers-step', { log: LOG, number: i + 1, before: before.hash, changes: row.changes, lists: row.lists }) }
    expect(step.step.hash).toBe(out.step.hash)
    return step
  })
  return { log: LOG, start, steps }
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

  it('has another hash for another log, number, step before, change or list', () => {
    const { value, hash } = vectors.steps[1]!.step
    const others = [{ ...value, log: id('other') }, { ...value, number: 3 }, { ...value, before: value.changes }, { ...value, changes: value.before }, { ...value, lists: { ...value.lists, roots: value.before } }]
    expect(new Set([hash, ...others.map(v => stepHash(v.log, v.number, v.before, v))]).size).toBe(6)
  })
})
