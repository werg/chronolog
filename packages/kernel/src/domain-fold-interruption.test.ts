import { describe, expect, it } from 'vitest'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeFactId, signFact, type SignedFact } from './codec.js'
import {
  DomainFoldEngine, type FoldRow,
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
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a', 'b'], logId: LOG_ID })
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

const batch = (facts: readonly SignedFact[]): FoldRow[] => facts.map(fact => ({ fact, authority: oracle, authorityPosition: 0, timeMs: 0 }))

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
    await e.fold(batch([facts[0]!]))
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
    const cleanRes = await clean.fold(batch(facts))
    expect(cleanRes.map(o => o.status)).toEqual(['accepted', 'rejected', 'accepted', 'accepted', 'accepted'])
    expect(cleanRes[1]!.reason).toBe('app:refused: n=2')

    const faulty = engine()
    fault = kind
    const err = await faulty.fold(batch(facts)).then(() => null, (e: unknown) => e)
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
    // Nothing of the interrupted fact (or after it)
    for (const p of [0, 1]) expect(faulty.getOutcome(computeFactId(facts[2]!), p)).toBeUndefined()
    expect(faulty.getTopicState('b')).toEqual([])
    expect(faulty.getTopicLastOp('b')).toBeNull()

    // Healed: going on from the interrupted fact reaches the fault-free state
    fault = null
    const rest = await faulty.fold(batch(facts.slice(interrupted.folded!.facts)))
    expect([...interrupted.folded!.outcomes, ...rest]).toEqual(cleanRes)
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
      expect(await actual.e.fold(request)).toEqual(await serial.e.fold(request))
      expect(actual.e.exportState()).toEqual(serial.e.exportState())
      expect(actual.starts.slice(0, 2)).toEqual(['add', command])
      expect(actual.starts.filter(x => x === 'again')).toHaveLength(1)
      if (command === 'independent') expect(actual.starts.filter(x => x === command)).toHaveLength(1)
    }
    const interrupted = make(true)
    await expect(interrupted.e.fold(commands('fail'))).rejects.toMatchObject({ folded: { facts: 1 } })
    expect(interrupted.e.getTopicState('a')).toEqual([{ n: 1 }])
    expect(interrupted.e.getTopicState('b')).toEqual([])
    expect(interrupted.starts).not.toContain('again')
  })

  it('stops at a pending step with what does not rest on it shown, and goes on without running that again', async () => {
    const STEP = 'e'.repeat(64), OTHER = 'f'.repeat(64)
    let waiting = new Set([STEP, OTHER])
    const ran: number[] = []
    const pages: DomainProgram = {
      hash: '3'.repeat(64), parallel: true,
      reduce(state, command, input, ctx) {
        const n = (input as { n: number }).n
        ran.push(n)
        if (command === 'step' && waiting.has(STEP)) throw new FoldInterruptedError({ reason: 'derivation-pending', derivation: STEP })
        if (command === 'other' && waiting.has(OTHER)) throw new FoldInterruptedError({ reason: 'derivation-pending', derivation: OTHER })
        const seen = command === 'read' ? [(ctx.readTopic('a') as number[]).length] : []
        return { state: [...((state as number[] | null) ?? []), n, ...seen] }
      },
    }
    const make = () => {
      const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a', 'b', 'c', 'd'], logId: LOG_ID })
      e.registerProgram(pages)
      for (const t of e.topics) e.bindInitial(t, pages.hash, [])
      return e
    }
    const f = (n: number, topic: string, command: string) => fact(n, [{ topic, command }])
    const facts = [f(1, 'a', 'step'), f(2, 'b', 'add'), f(3, 'c', 'other'), f(4, 'a', 'add'), f(5, 'd', 'read')]
    const rows = (all: readonly SignedFact[], basis = 1) => batch(all).map(r => ({ ...r, basis }))
    const e = make()
    const err = await e.fold(rows(facts)).then(() => null, (error: unknown) => error as FoldInterruptedError)
    expect(err).toMatchObject({ reason: 'derivation-pending', derivation: STEP, factId: computeFactId(facts[0]!), behind: [{ factId: computeFactId(facts[2]!), derivation: OTHER }] })
    expect([e.getTopicState('b'), e.ahead.getTopicState('b'), e.ahead.getTopicState('d')]).toEqual([[], [2], []])
    expect([['a'], ['b'], ['c'], ['d']].map(t => e.unfinished(t))).toEqual([true, false, true, true])
    expect([e.waits(f(6, 'b', 'add')), e.waits(f(6, 'a', 'add'))]).toEqual([false, true])
    // Tried on a copy: folded where nothing unfinished matters, refused before or after it ran where it does
    expect(await e.trial().fold(rows([f(6, 'b', 'add')]))).toMatchObject([{ status: 'accepted' }])
    ran.length = 0
    await expect(e.trial().fold(rows([f(6, 'a', 'add')]))).rejects.toMatchObject({ reason: 'fact-unfinished' })
    expect(ran).toEqual([])
    await expect(e.trial().fold(rows([f(6, 'b', 'read')]))).rejects.toMatchObject({ reason: 'fact-unfinished' })
    expect(ran).toEqual([6])
    // It goes on: 2 stands and stays shown throughout, unless what it was judged by changed
    ran.length = 0
    waiting = new Set([OTHER])
    const more = [...facts, f(6, 'b', 'add')]
    const going = e.fold(rows(more)).catch((error: unknown) => error as FoldInterruptedError)
    expect(e.ahead.getTopicState('b')).toEqual([2])
    expect(await going).toMatchObject({ derivation: OTHER, folded: { facts: 2 }, behind: [] })
    expect(ran).not.toContain(2)
    ran.length = 0
    waiting = new Set()
    await e.fold(rows(more.slice(2), 2))
    expect(ran).toEqual(expect.arrayContaining([3, 4, 5, 6]))
    const serial = make()
    for (const row of rows(more)) await serial.fold([row])
    expect(e.computeStateRoot()).toBe(serial.computeStateRoot())
    expect(e.getTopicState('d')).toEqual([5, 2])
  })

  it('starts costly work only on what nothing before it may still change, and runs it once', async () => {
    const worked: string[] = []
    let open!: () => void
    const gate = new Promise<void>(resolve => { open = resolve })
    const costly: DomainProgram = {
      hash: '3'.repeat(64), parallel: true,
      async reduce(state, command, input, ctx) {
        if (command === 'slow') await gate
        const seen = command === 'work' ? JSON.stringify(ctx.readTopic((input as { from: string }).from)) : ''
        if (command === 'work') {
          await Promise.resolve()
          ctx.beforeWork()
          worked.push(seen)
        }
        return { state: [...((state as unknown[] | null) ?? []), command + seen] }
      },
    }
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a', 'b', 'c', 'd'], logId: LOG_ID })
    e.registerProgram(costly)
    for (const t of e.topics) e.bindInitial(t, costly.hash, [])
    const f = (n: number, topic: string, command: string, from = '') => signFact({
      v: 1, author, authorTime: 1000 + n, target: { kind: 'log', logId: LOG_ID }, label: 'public',
      parts: [{ kind: 'command', topic, command, input: { from } }], nonce: new TextEncoder().encode(`n${n}`),
    }, seed)
    const done = e.fold(batch([f(1, 'a', 'slow'), f(2, 'b', 'add'), f(3, 'c', 'work', 'a'), f(4, 'd', 'work', 'b')]))
    await new Promise(resolve => setTimeout(resolve, 5))
    // On `b`, written ahead, it goes on; on `a`, still being written, it waits
    expect(worked).toEqual(['["add"]'])
    open()
    expect((await done).map(o => o.status)).toEqual(['accepted', 'accepted', 'accepted', 'accepted'])
    expect(worked).toEqual(['["add"]', '["slow"]'])
    expect(e.getTopicState('c')).toEqual(['work["slow"]'])
  })

  it('a topic bound to a program this engine lacks interrupts instead of refusing', async () => {
    const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a'], logId: LOG_ID })
    e.bindInitial('a', 'f'.repeat(64), [])
    const err = await e.fold(batch([fact(1, [{ topic: 'a', command: 'add' }])])).then(() => null, (x: unknown) => x)
    expect(err).toMatchObject({ code: 'FOLD_INTERRUPTED', reason: 'host-fault', missing: [] })
    expect((err as Error).message).toContain('TOPIC_PROGRAM_MISSING:a')
  })

  it('overlaps disjoint multi-part atomic facts (e.g. os+vfs alongside wm) with bit-for-bit serial parity', async () => {
    const make = (parallel: boolean) => {
      const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['os', 'vfs', 'wm', 'db'], logId: LOG_ID })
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
    expect(await par.e.fold(req)).toEqual(await ser.e.fold(req))
    expect(par.e.exportState()).toEqual(ser.e.exportState())
    // Fact 1 (os+vfs), Fact 2 (wm), and Fact 3 (db) all started concurrently in the same window!
    expect(par.starts.slice(0, 3)).toEqual(['run_os', 'open_win', 'read_vfs'])
    // Fact 3 read vfs which Fact 1 mutated, so Fact 3 transparently retried after Fact 1 committed
    expect(par.starts.filter(x => x === 'read_vfs')).toHaveLength(2)
    // Fact 2 (wm) was independent and ran only once!
    expect(par.starts.filter(x => x === 'open_win')).toHaveLength(1)
  })

  it('gives every fact its own fuel: one refused for its total takes nothing from its neighbours', async () => {
    const costSchedule = {
      ...DEFAULT_COST_SCHEDULE,
      weights: { ...DEFAULT_COST_SCHEDULE.weights, wasmOps: 1, jsTicks: 1 },
      perPartMaxFuel: 1000,
      perFactMaxFuel: 2200,
    }
    const make = (parallel: boolean) => {
      const e = new DomainFoldEngine({
        domain: 'app', label: 'public', topics: ['a', 'b', 'c'], logId: LOG_ID, costSchedule,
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
    // Fact 1 has a whole fact's fuel, which leaves fact 2 its own: 605 + 605, then its third part
    // (budget 1000) would pass 2200 and the fact is refused whole
    const req = batch([
      fact(1, [{ topic: 'a', command: 'inc:900' }]),
      fact(2, [{ topic: 'b', command: 'inc:600' }, { topic: 'c', command: 'inc:600' }, { topic: 'b', command: 'inc:1' }]),
      fact(3, [{ topic: 'a', command: 'inc:900' }, { topic: 'c', command: 'inc:1' }]),
    ])
    const par = make(true), ser = make(false)
    const parRes = await par.fold(req)
    const serRes = await ser.fold(req)
    expect(parRes).toEqual(serRes)
    expect(par.exportState()).toEqual(ser.exportState())
    expect(parRes.map(o => [o.topic, o.status, o.reason])).toEqual([
      ['a', 'accepted', undefined],
      ['b', 'rejected', 'ATOMIC_FACT_ROLLED_BACK'],
      ['c', 'rejected', 'ATOMIC_FACT_ROLLED_BACK'],
      ['b', 'rejected', 'FACT_FUEL_EXCEEDED'],
      ['a', 'accepted', undefined],
      ['c', 'accepted', undefined],
    ])
  })

  it('names only content hashes as missing', () => {
    expect(() => new FoldInterruptedError({ reason: 'missing-content', missing: ['not-a-hash'] })).toThrow('FOLD_INTERRUPTION_INVALID_HASH')
  })
})
