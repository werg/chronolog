import { encodeKernelCbor } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { genesisBytes, genesisLogId, isGenesisOf, readGenesis } from './genesis-parts.js'
import { buildLogGenesis, createLogIdentity } from './log-session.js'

const creator = createLogIdentity()
const made = (options: Partial<Parameters<typeof buildLogGenesis>[0]> = {}) => buildLogGenesis({ creator, createdAtMs: 1000, ...options }).genesis

describe('a genesis and its parts', () => {
  it('reads back what a session made, with and without the fields a log may leave out', () => {
    const parentLogId = 'ab'.repeat(32), factId = 'cd'.repeat(32)
    for (const genesis of [
      made(), made({ creatorAccountId: 'ada', ingressRateLimit: { maxPerWindow: 5 }, grants: [{ subject: `pid:${'0a'.repeat(32)}`, role: 'reader', target: 'page' }] }),
      made({ origin: { parentLogId, parentThroughMs: 900, forkMode: 'clean-fork', base: { domain: 'public', finalThroughMs: null, tailThrough: { authorTimeMs: 900, factId }, tailCount: 1, tailDigest: factId } } }),
      // A name that looks like a key is still the same name
      made({ creatorAccountId: 'ef'.repeat(32) }),
    ]) {
      expect(readGenesis(genesisBytes(genesis))).toEqual(genesis)
      expect(isGenesisOf(genesis, genesis.logId)).toBe(true)
    }
  })

  it('is the genesis of one log, whatever its sender says, and what is none is refused without an error of its own', () => {
    const genesis = made(), other = made()
    expect(isGenesisOf(genesis, other.logId)).toBe(false)
    expect(isGenesisOf({ ...genesis, createdAtMs: 1001 }, genesis.logId)).toBe(false)
    expect(isGenesisOf({ ...genesis, logId: other.logId }, other.logId)).toBe(false)
    for (const none of [null, {}, { ...genesis, seed: 'ab' }, { ...genesis, signers: null }]) expect(isGenesisOf(none as never, genesis.logId)).toBe(false)
    expect(() => readGenesis(encodeKernelCbor(genesis))).toThrow('GENESIS_INVALID')
  })

  it('gives each log a seed of its own, so two logs that say the same have nothing in common', () => {
    const [a, b] = [made(), made()]
    expect(a.seed).toHaveLength(64)
    expect(a.seed).not.toBe(b.seed)
    expect(genesisLogId({ ...b, seed: a.seed })).toBe(a.logId)
  })

  it('has its settings by topic, in whatever order they were given, and reads them back in that of their names', () => {
    const names = Array.from({ length: 12 }, (_, i) => `d${i}`), of = (list: readonly string[]) => Object.fromEntries(list.map(name => [name, { readers: 'public' as const }]))
    const genesis = made({ settings: of(names) }), { settings } = genesis
    expect(Object.keys(readGenesis(genesisBytes(genesis)).settings)).toEqual(['/', 'authority', ...names].sort())
    expect(isGenesisOf({ ...genesis, settings: Object.fromEntries(Object.entries(settings).reverse()) }, genesis.logId)).toBe(true)
    expect(isGenesisOf({ ...genesis, settings: { ...settings, d3: { readers: { group: 'default' } } } }, genesis.logId)).toBe(false)
    const { d3: _d3, ...fewer } = settings
    expect(isGenesisOf({ ...genesis, settings: fewer }, genesis.logId)).toBe(false)
    expect(Object.keys(made({ settings: of(Array.from({ length: 1000 - 2 }, (_, i) => `t${i}`)) }).settings)).toHaveLength(1000)
    expect(() => made({ settings: of(Array.from({ length: 1001 - 2 }, (_, i) => `t${i}`)) })).toThrow('at most 1000 topics')
  })
})
