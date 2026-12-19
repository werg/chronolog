import { describe, expect, it } from 'vitest'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeFactId, signFact, type SignedFact } from './codec.js'
import {
  DomainFoldEngine,
  FoldInterruptedError,
  ProgramRejectedError,
  type AuthorityOracle,
  type DomainProgram,
} from './domain-fold.js'
import { DEFAULT_COST_SCHEDULE } from './fuel.js'

const LOG_ID = 'b'.repeat(64)
const PROG_HASH = '2'.repeat(64)
const NODE = 'c'.repeat(64)
const TREE = 'd'.repeat(64)
const seed = new Uint8Array(32).fill(21)
const author = mldsa65PublicKeyFromSeedSync(seed)
const oracle: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 10_000 }) }

/** Faults the next calls of `fault`'s kind raise; `null` folds normally. */
let fault: 'crash' | 'missing' | 'tree' | 'nodes' | 'prolly' | 'interrupt' | null = null

const program: DomainProgram = {
  hash: PROG_HASH,
  reduce(state, command, input) {
    const list = (state as number[] | null) ?? []
    const n = (input as { n: number }).n
    if (command === 'refuse') throw new ProgramRejectedError('app:refused', `n=${n}`)
    if (command === 'faulty' && fault === 'crash') throw new TypeError('host bug')
    if (command === 'faulty' && fault === 'missing') throw Object.assign(new Error(`MISSING_DEPENDENCY:cas/${NODE}`), { code: 'MISSING_DEPENDENCY', hash: NODE })
    // A node of a tree its reader reads whole (a WASI run's `MissingContentTreeError`) names the tree.
    if (command === 'faulty' && fault === 'tree') throw Object.assign(new Error(`MISSING_DEPENDENCY:cas/${NODE}`), { code: 'MISSING_DEPENDENCY', hash: NODE, treeRoot: TREE })
    // A node read alone (a WASI run's `MissingContentNodesError`) names the others fetched alone with it.
    if (command === 'faulty' && fault === 'nodes') throw Object.assign(new Error(`MISSING_DEPENDENCY:cas/${NODE}`), { code: 'MISSING_DEPENDENCY', hash: NODE, nodes: [TREE, NODE] })
    if (command === 'faulty' && fault === 'prolly') throw Object.assign(new Error(`PROLLY_NODE_MISSING: ${NODE}`), { code: 'PROLLY_NODE_MISSING', hash: NODE, kind: 'node' })
    if (command === 'faulty' && fault === 'interrupt') throw new FoldInterruptedError({ reason: 'missing-content', missing: [NODE] })
    return { state: [...list, n] }
  },
}

function engine(): DomainFoldEngine {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['a', 'b'], logId: LOG_ID })
  e.registerProgram(program)
  e.bindInitial('a', PROG_HASH, [])
  e.bindInitial('b', PROG_HASH, [])
  return e
}

const fact = (n: number, parts: readonly { topic: string; command: string }[]): SignedFact => signFact({
  v: 1, author, authorTime: 1000 + n, target: { kind: 'log', logId: LOG_ID }, label: 'public',
  parts: parts.map(p => ({ kind: 'command' as const, topic: p.topic, command: p.command, input: { n } })),
  nonce: new TextEncoder().encode(`n${n}`),
}, seed)

const batch = (facts: readonly SignedFact[], height = 1) => ({ facts, authorityPosition: 0, authority: oracle, statementTimeMs: 0, isSettled: true, height })

describe('DomainFoldEngine: only deterministic outcomes are committed', () => {
  const facts = [
    fact(1, [{ topic: 'a', command: 'add' }]),
    fact(2, [{ topic: 'a', command: 'refuse' }]),
    // A multi-part write whose second part faults: its first part must not commit either
    fact(3, [{ topic: 'b', command: 'add' }, { topic: 'a', command: 'faulty' }]),
    fact(4, [{ topic: 'b', command: 'add' }]),
  ]

  it('pins topic values across writes, branches and restore with the same commitment', async () => {
    const e = engine()
    for (let i = 0; i < 128; i++) e.bindInitial('tree/' + i, PROG_HASH, [i])
    const pinned = e.topicStates()
    const before = e.computeStateRoot()
    const sibling = e.clone()
    await e.applyBatch(batch([facts[0]!]))
    expect(pinned.get('a')).toEqual([])
    expect(e.getTopicState('a')).toEqual([1])
    expect(e.getTopicState('tree/99')).toBe(pinned.get('tree/99'))
    expect(sibling.computeStateRoot()).toBe(before)
    expect(e.computeStateRoot()).not.toBe(before)
    sibling.importState(e.exportState())
    expect(sibling.computeStateRoot()).toBe(e.computeStateRoot())
    expect(pinned.get('a')).toEqual([])
  })

  it.each([
    ['a thrown host error', 'crash', 'host-fault', [], [], []],
    ['a missing content node (sandbox code)', 'missing', 'missing-content', [NODE], [], []],
    ['a missing node of a tree read whole', 'tree', 'missing-content', [NODE], [TREE], []],
    ['a missing node read alone, with others', 'nodes', 'missing-content', [NODE], [], [NODE, TREE]],
    ['a missing prolly node (ProllyMissingNodeError)', 'prolly', 'missing-content', [NODE], [], []],
    ['an interruption the program raises', 'interrupt', 'missing-content', [NODE], [], []],
  ] as const)('%s stops the batch before the fact, commits nothing of it, and a retry ends where a fault-free fold does', async (_name, kind, reason, missing, trees, nodes) => {
    const clean = engine()
    fault = null
    const cleanRes = await clean.applyBatch(batch(facts))
    expect(cleanRes.outcomes.map(o => o.status)).toEqual(['accepted', 'rejected', 'accepted', 'accepted', 'accepted'])
    expect(cleanRes.outcomes[1]!.reason).toBe('app:refused: n=2')

    const faulty = engine()
    fault = kind
    const err = await faulty.applyBatch(batch(facts)).then(() => null, (e: unknown) => e)
    expect(err).toBeInstanceOf(FoldInterruptedError)
    const interrupted = err as FoldInterruptedError
    expect(interrupted.code).toBe('FOLD_INTERRUPTED')
    expect(interrupted.reason).toBe(reason)
    expect(interrupted.missing).toEqual(missing)
    expect(interrupted.trees).toEqual(trees)
    expect(interrupted.nodes).toEqual(nodes)
    expect(interrupted.factId).toBe(computeFactId(facts[2]!))
    expect(interrupted.folded?.facts).toBe(2)
    expect(interrupted.folded?.outcomes.map(o => o.status)).toEqual(['accepted', 'rejected'])
    expect(interrupted.message).toContain(reason === 'host-fault' ? 'host fault: host bug' : `waiting for content ${NODE}`)
    // Nothing of the interrupted fact (or after it), and the settled height did not move
    for (const p of [0, 1]) expect(faulty.getOutcome(computeFactId(facts[2]!), p)).toBeUndefined()
    expect(faulty.getTopicState('b')).toEqual([])
    expect(faulty.getTopicLastOp('b')).toBeNull()
    expect(faulty.exportState().settledHeight).toBe(-1)

    // Healed: going on from the interrupted fact reaches the fault-free state
    fault = null
    const rest = await faulty.applyBatch({ ...batch(facts.slice(interrupted.folded!.facts)), statementFuelUsed: interrupted.folded!.statementFuelUsed })
    expect([...interrupted.folded!.outcomes, ...rest.outcomes]).toEqual(cleanRes.outcomes)
    expect(rest.statementFuelUsed).toBe(cleanRes.statementFuelUsed)
    expect(faulty.computeStateRoot()).toBe(clean.computeStateRoot())
    expect(faulty.exportState()).toEqual(clean.exportState())
  })

  it('overlaps independent topics, rechecks actual reads and commits only the ordered prefix', async () => {
    const commands = (command: string) => batch([
      fact(1, [{ topic: 'a', command: 'add' }]),
      fact(2, [{ topic: 'b', command }]),
      fact(3, [{ topic: 'b', command: 'again' }]),
    ])
    const make = (parallel: boolean) => {
      const e = engine()
      const starts: string[] = []
      const p: DomainProgram = {
        hash: PROG_HASH, parallel,
        async reduce(state, command, input, ctx) {
          starts.push(command)
          await Promise.resolve()
          if (command === 'fail') throw new TypeError('worker interrupted')
          const value = command === 'read' ? ctx.readTopic('a') :
            command === 'all' ? ctx.readableTopics().a :
            command === 'head' ? ctx.foldHeads().topics.get('a') ?? null : input
          ctx.meter.charge('wasmOps', 1)
          starts.push('done')
          return { state: [...(state as unknown[]), value] }
        },
      }
      e.registerProgram(p)
      return { e, starts }
    }
    for (const command of ['independent', 'read', 'all', 'head']) {
      const actual = make(true), serial = make(false)
      const request = commands(command)
      expect(await actual.e.applyBatch(request)).toEqual(await serial.e.applyBatch(request))
      expect(actual.e.exportState()).toEqual(serial.e.exportState())
      expect(actual.starts.slice(0, 2)).toEqual(['add', command])
      expect(actual.starts.filter(x => x === 'again')).toHaveLength(1)
      if (command === 'independent') expect(actual.starts.filter(x => x === command)).toHaveLength(1)
    }
    const interrupted = make(true)
    await expect(interrupted.e.applyBatch(commands('fail'))).rejects.toMatchObject({ folded: { facts: 1 } })
    expect(interrupted.e.getTopicState('a')).toEqual([{ n: 1 }])
    expect(interrupted.e.getTopicState('b')).toEqual([])
    expect(interrupted.starts).not.toContain('again')
  })

  it('a topic bound to a program this engine lacks interrupts instead of refusing', async () => {
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['a'], logId: LOG_ID })
    e.bindInitial('a', 'f'.repeat(64), [])
    const err = await e.applyBatch(batch([fact(1, [{ topic: 'a', command: 'add' }])])).then(() => null, (x: unknown) => x)
    expect(err).toMatchObject({ code: 'FOLD_INTERRUPTED', reason: 'host-fault', missing: [] })
    expect((err as Error).message).toContain('TOPIC_PROGRAM_MISSING:a')
  })

  it('overlaps disjoint multi-part atomic facts (e.g. os+vfs alongside wm) with bit-for-bit serial parity', async () => {
    const make = (parallel: boolean) => {
      const e = new DomainFoldEngine({ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['os', 'vfs', 'wm', 'db'], logId: LOG_ID })
      for (const t of ['os', 'vfs', 'wm', 'db']) e.bindInitial(t, PROG_HASH, [])
      const starts: string[] = []
      const p: DomainProgram = {
        hash: PROG_HASH,
        parallel,
        async reduce(state, command, input, ctx) {
          starts.push(command)
          await Promise.resolve()
          const extra = command === 'read_vfs' ? ctx.readTopic('vfs') : null
          ctx.meter.charge('wasmOps', 1)
          return { state: [...(state as unknown[]), { command, input, extra }] }
        },
      }
      e.registerProgram(p)
      return { e, starts }
    }
    const req = batch([
      fact(1, [{ topic: 'os', command: 'run_os' }, { topic: 'vfs', command: 'apply_vfs' }]),
      fact(2, [{ topic: 'wm', command: 'open_win' }]),
      fact(3, [{ topic: 'db', command: 'read_vfs' }]),
    ])
    const par = make(true), ser = make(false)
    expect(await par.e.applyBatch(req)).toEqual(await ser.e.applyBatch(req))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    // Fact 1 (os+vfs), Fact 2 (wm), and Fact 3 (db) all started concurrently in the same window!
    expect(par.starts.slice(0, 3)).toEqual(['run_os', 'open_win', 'read_vfs'])
    // Fact 3 read vfs which Fact 1 mutated, so Fact 3 transparently retried after Fact 1 committed
    expect(par.starts.filter(x => x === 'read_vfs')).toHaveLength(2)
    // Fact 2 (wm) was independent and ran only once!
    expect(par.starts.filter(x => x === 'open_win')).toHaveLength(1)
  })

  it('retries a speculative multi-part fact when prior fuel would push its second part over perStatementMaxFuel', async () => {
    const costSchedule = {
      ...DEFAULT_COST_SCHEDULE,
      weights: { ...DEFAULT_COST_SCHEDULE.weights, wasmOps: 1, jsTicks: 1 },
      perFactMaxFuel: 1000,
      perStatementMaxFuel: 2600,
    }
    const make = (parallel: boolean) => {
      const e = new DomainFoldEngine({
        domain: 'app', label: 'public', isDefaultDomain: true, topics: ['a', 'b', 'c'], logId: LOG_ID, costSchedule,
      })
      for (const t of ['a', 'b', 'c']) e.bindInitial(t, PROG_HASH, 0)
      e.registerProgram({
        hash: PROG_HASH,
        parallel,
        async reduce(state, command, _input, ctx) {
          await Promise.resolve()
          ctx.meter.charge('wasmOps', Number(command.split(':')[1] ?? 0))
          return { state: (state as number) + 1 }
        },
      })
      return e
    }
    // Statement starts with 500 fuel already used. Fact 1 uses 700+5=705 -> 1205.
    // Fact 2 has two parts: Part 0 uses 600+5=605 -> 1810, so Part 1 (rawBudget 1000) exceeds 2600 -> rejected + rolled back!
    const req = {
      ...batch([
        fact(1, [{ topic: 'a', command: 'inc:700' }]),
        fact(2, [{ topic: 'b', command: 'inc:600' }, { topic: 'c', command: 'inc:100' }]),
      ]),
      statementFuelUsed: 500,
    }
    const par = make(true), ser = make(false)
    const parRes = await par.applyBatch(req)
    const serRes = await ser.applyBatch(req)
    expect(parRes).toEqual(serRes)
    expect(par.exportState()).toEqual(ser.exportState())
    expect(parRes.outcomes.map(o => [o.topic, o.status, o.reason])).toEqual([
      ['a', 'accepted', undefined],
      ['b', 'rejected', 'ATOMIC_FACT_ROLLED_BACK'],
      ['c', 'rejected', 'STATEMENT_GAS_LIMIT_EXCEEDED'],
    ])
  })

  it('names only content hashes as missing', () => {
    expect(() => new FoldInterruptedError({ reason: 'missing-content', missing: ['not-a-hash'] })).toThrow('FOLD_INTERRUPTION_INVALID_HASH')
  })
})
