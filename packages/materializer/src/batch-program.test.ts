import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { bytesToHex, encodeCanonicalCbor, hexToBytes, principalIdSync } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync, signMLDSA65Sync } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { beforeAll, describe, expect, it } from 'vitest'
import { ABOUT, boundMessage, judgeMessage, readAnswer, verdictMessage } from './batch-messages.js'
import {
  batchCounters, BatchFaultError, BatchInterruptedError, BatchProgramError, MAX_ADOPT_STEPS, PROGRAM_FAILED, resetBatchCounters, WORK_LIMIT, WrongNodeError,
  type BatchAdopted, type BatchContext, type BatchFact, type BatchProgram, type BatchRefused, type BatchRow, type BatchRun, type BatchState, type BatchStep,
} from './batch-program.js'
import {
  amount, asking, bad, begin, chase, config, del, empty, fact, declaring, facts, genesis, get, give, id, inCuts, judged, key, LIMITS, load, many, MODULE, NOW, onto, over, own, pay, people, privately, PUBLIC, put,
  random, read, recorded, rootsOf, run, seal, set, settle, signed, spin, Store, taken, topicOf, topsOf, unnamed, until, type Setting, type World,
} from './batch-program.test-support.js'
import { atTheEndOfTheStack } from '../../canonical/src/stack-end.test-support.js'
import { partName } from './batch-nodes.js'
import { HostFaultError, MissingContentNodesError } from './sandbox-errors.js'
import { decodeStateNode, encodeStateNode, MAX_STATE_NODE_BYTES, MAX_STATE_PART_BYTES, type StatePart } from './state-node.js'

const here = (path: string): string => fileURLToPath(new URL(path, import.meta.url))
const WASM = new Uint8Array(readFileSync(here('./fixtures/batch-program/program.wasm')))

let program: BatchProgram
beforeAll(async () => { program = await load(WASM) })

/** A bit of everything that a program may do, over so many people. */
function mixed(count: number, people: number, seed: number): Uint8Array[] {
  const next = random(seed)
  const one = (): string => `p${next(people)}`
  return Array.from({ length: count }, () => {
    switch (next(10)) {
      case 0: return set(key(`note${next(20)}`), key(one()))
      case 1: return del(key(`note${next(20)}`))
      case 2: return chase(key(`note${next(20)}`))
      case 3: return get(key(one()))
      case 4: return pay(one(), one(), 5_000)
      case 5: return new Uint8Array([next(256)])
      default: return pay(one(), one(), next(100))
    }
  })
}

/** The one topic of a program that does not split its rows. */
const one = (world: World): BatchState => world.get('t0')!
const T0 = (world: World, setting: Setting = PUBLIC) => topicOf(setting, world, 't0')

/** What a call throws. */
function thrown(call: () => unknown): unknown {
  try { call() } catch (error) { return error }
  throw new Error('nothing was thrown')
}

it('is built from its sources', () => {
  const root = here('../../../')
  const manifest = JSON.parse(readFileSync(here('./fixtures/batch-program/manifest.json'), 'utf8')) as { sources: string[]; sourceSha256: string; wasmSha256: string }
  const h = createHash('sha256').update('-C link-arg=--max-memory=1073741824')
  for (const source of manifest.sources) h.update(`${source.replace('rust/batch-fixture/', '')}\0`).update(readFileSync(root + source)).update('\0')
  expect(h.update(readFileSync(`${root}rust-toolchain.toml`)).digest('hex')).toBe(manifest.sourceSha256)
  expect(createHash('sha256').update(WASM).digest('hex')).toBe(manifest.wasmSha256)
})

describe('a program', () => {
  it('says what it is', () => {
    expect(program.about).toEqual({
      interfaces: ['fixture/read/1', 'fixture/rows/1'], guard: 2_000, approves: false,
      adopts: [{ module: '11'.repeat(32), how: 'same' }, { module: '22'.repeat(32), how: 'converts' }],
    })
  })

  it('begins, is asked, and pays', () => {
    const { store, world } = begin(program, people(100))
    const result = settle(program, world, facts([pay('p1', 'p2', 300), pay('p1', 'p3', 800), pay('p1', 'nobody', 1)]), store)
    expect(result.outcomes.map(o => o.code)).toEqual(['accepted', 'short', 'accepted'])
    // The one that was refused has paid for it
    expect(['p1', 'p2', 'p3', 'nobody'].map(name => read(program, result.world, name, store))).toEqual([698, 1_300, 1_000, 1].map(amount))
    expect(rootsOf(result.world)).not.toBe(rootsOf(world))
  })

  it('is refused a genesis, an interface and a config', () => {
    const store = new Store()
    expect(program.start(PUBLIC, encodeCanonicalCbor('no rows'), store)).toEqual({ refused: 'genesis' })
    const { store: held, world } = begin(program, people(50))
    expect(thrown(() => program.query(PUBLIC, [T0(world)], 'fixture/other/1', key('p1'), held))).toMatchObject({ code: 'BATCH_FAULT', reason: 'interface' })
    expect(thrown(() => program.query({ ...PUBLIC, config: new Uint8Array([1]) }, [T0(world)], 'fixture/read/1', key('p1'), held))).toMatchObject({ reason: 'config' })
  })

  it('lists what differs between two states, in parts', () => {
    const { store, world } = begin(program, people(500))
    const all: BatchRow[][] = []
    program.changes(PUBLIC, null, T0(world), 'fixture/rows/1', store, ({ rows }) => {
      all.push([...rows])
      // It may be asked something else between two parts
      expect(read(program, world, 'p7', store)).toEqual(amount(1_000))
    })
    expect(all.length).toBeGreaterThan(5)
    expect(all.flat()).toHaveLength(500)
    const after = settle(program, world, facts([pay('p1', 'p2', 5), set(key('x'), key('y')), del(key('p3'))]), store).world
    const rows: BatchRow[] = []
    store.reads = 0
    program.changes(PUBLIC, one(world), T0(after), 'fixture/rows/1', store, part => { expect(part.emptied).toEqual([]); rows.push(...part.rows) })
    expect(rows.filter(r => r.value === undefined).map(r => r.key)).toEqual([key('p3')])
    expect(rows).toHaveLength(6)
    expect(rows.find(r => bytesToHex(r.key) === bytesToHex(key('x')))).toEqual({ table: 'rows', key: key('x'), value: key('y'), labels: new Map([['first', [key('x')]]]) })
    // Only where they differ
    expect(store.reads).toBeLessThan(store.under(...topsOf(world)).length / 2)
    const none: BatchRow[] = []
    program.changes(PUBLIC, one(after), T0(after), 'fixture/rows/1', store, part => { none.push(...part.rows) })
    expect(none).toEqual([])
  })

  it('says that a table was emptied, and what was put in since', () => {
    const { store, world } = begin(program, people(10))
    /** What somebody has who follows the tables, one part after the other. */
    const follow = (held: Map<string, string>, from: World | null, to: World): { listed: number; emptied: number } => {
      let [listed, emptied] = [0, 0]
      program.changes(PUBLIC, from && one(from), T0(to), 'fixture/rows/1', store, part => {
        for (const table of part.emptied) {
          emptied++
          for (const name of [...held.keys()]) if (name.startsWith(`${table}/`)) held.delete(name)
        }
        for (const row of part.rows) {
          listed++
          const name = `${row.table}/${bytesToHex(row.key)}`
          if (row.value === undefined) held.delete(name)
          else held.set(name, bytesToHex(row.value))
        }
      })
      return { listed, emptied }
    }
    const step = (before: World, payloads: Uint8Array[], first: number): World => settle(program, before, facts(payloads, first), store).world
    const fill = (count: number, value: string): Uint8Array[] => Array.from({ length: count }, (_, i) => put(`n${i}`, value))
    const full = step(world, fill(1_500, 'old'), 0)
    const held = new Map<string, string>()
    expect(follow(held, null, full)).toEqual({ listed: 1_510, emptied: 0 })
    // Put in, emptied and filled again in one batch, with some names as before and more than one part
    const after = step(full, [put('gone', 'x'), empty, ...fill(200, 'new')], 2_000)
    expect(follow(held, full, after)).toEqual({ listed: 200, emptied: 1 })
    const afresh = new Map<string, string>()
    expect(follow(afresh, null, after)).toEqual({ listed: 210, emptied: 0 })
    expect(new Map([...held].sort())).toEqual(new Map([...afresh].sort()))
    // Nothing but emptied: a part without rows
    expect(follow(held, after, step(after, [empty], 3_000))).toEqual({ listed: 0, emptied: 1 })
    expect(held.size).toBe(10)
  })

  it('has its nodes in the content store as in any other', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { topics, nodes } = taken(program.start(PUBLIC, people(300), new Store()))
    const world = new Map(topics.map(t => [t.name, t.state]))
    for (const node of nodes) expect(await cas.putPrepared(node.prepared, 'public')).toBe(node.prepared.hash)
    const result = run(program, world, facts([pay('p1', 'p2', 5)]), { node: part => cas.getSyncView(part.hash) })
    expect(result.outcomes[0]!.code).toBe('accepted')
  })
})

/** The names of `count` people whose rows the program puts into `topic`. */
function peopleOf(topic: string, setting: Setting, count: number): string[] {
  const names = Array.from({ length: 200 }, (_, i) => `p${i}`)
  return names.filter((_, i) => program.bound(setting, facts([get(key(names[i]!))]))[0]!.uses[0]!.name === topic).slice(0, count)
}

describe('topics', () => {
  const setting = over(16)

  it('are named from the bytes alone, sorted, each once, with what is done to them', () => {
    const [a, b] = [peopleOf('t1', setting, 2), peopleOf('t10', setting, 1)]
    const uses = (payload: Uint8Array) => program.bound(setting, facts([payload]))[0]!.uses
    // As bytes, `t1` comes before `t10`, and that before `t2`
    expect(uses(pay(b[0]!, a[0]!, 1))).toEqual([{ name: 't1', how: 'write', turn: 1 }, { name: 't10', how: 'write', spends: true }])
    expect(uses(give(b[0]!, a[0]!, 1))).toEqual([{ name: 't1', how: 'add' }, { name: 't10', how: 'write', spends: true }])
    // Written and added to is written
    expect(uses(give(a[0]!, a[1]!, 1))).toEqual([{ name: 't1', how: 'write' }])
    expect(uses(get(key(a[0]!)))).toEqual([{ name: 't1', how: 'read' }])
    expect(uses(new Uint8Array([7]))).toEqual([])
  })

  it('that share no fact can run together, apart or mixed', () => {
    const { store, world } = begin(program, people(200), setting)
    const groups = [['t1', 't2'], ['t3'], ['t4', 't5', 't6']].map((topics, g) => {
      const names = topics.flatMap(t => peopleOf(t, setting, 4))
      const next = random(g + 1)
      const one = (): string => names[next(names.length)]!
      return Array.from({ length: 25 }, () => next(3) === 0 ? give(one(), one(), next(50)) : pay(one(), one(), next(700)))
    })
    // In the order of the log they take turns
    const all = facts(groups[0]!.flatMap((_, i) => groups.map(g => g[i]!)))
    const whole = recorded(run(program, world, all, store, setting))
    for (const parts of [[[0], [1], [2]], [[2], [0], [1]], [[0, 2], [1]]]) {
      let after = world
      const outcomes: string[] = []
      for (const part of parts) {
        const mine = all.flatMap((f, i) => part.includes(i % 3) ? [[f, i] as const] : [])
        const result = settle(program, after, mine.map(m => m[0]), store, setting)
        after = result.world
        recorded(result).outcomes.forEach((o, i) => { outcomes[mine[i]![1]] = o })
      }
      expect({ roots: rootsOf(after), outcomes }).toEqual(whole)
    }
  })

  it('are cut like one', () => {
    const { store, world } = begin(program, people(120), setting)
    const mix = mixed(200, 120, 17).map((p, i) => i % 5 === 0 ? give(`p${i % 120}`, `p${i * 7 % 120}`, i) : p)
    const all = facts([...mix.slice(0, 90), bad('judge', 'trap', 0, 'p3'), ...mix.slice(90)])
    const whole = recorded(inCuts(program, store.copy(), world, all, [], setting))
    for (const cuts of [all.map(() => 1), [3, 50, 1], [120]]) expect(recorded(inCuts(program, store.copy(), world, all, cuts, { ...setting, fresh: true }))).toEqual(whole)
  })

  it('come to be and end: one with nothing in it is as one that never was', () => {
    const [name] = peopleOf('t7', setting, 1)
    const { store, world } = begin(program, genesis([[key(peopleOf('t1', setting, 1)[0]!), amount(5)]]), setting)
    expect([...world.keys()]).toEqual(['t1'])
    const full = settle(program, world, facts([set(key(name!), key('x'))]), store, setting)
    expect([...full.world.keys()].sort()).toEqual(['t1', 't7'])
    const after = settle(program, full.world, facts([del(key(name!))]), store, setting)
    expect(after.states).toEqual([null])
    expect(rootsOf(after.world)).toBe(rootsOf(world))
    // In one batch, and once more on what was emptied
    expect(run(program, world, facts([set(key(name!), key('x')), del(key(name!))]), store, setting).states).toEqual([null])
    expect(rootsOf(settle(program, after.world, facts([set(key(name!), key('x'))]), store, setting).world)).toBe(rootsOf(full.world))
  })

  it('have to be given, with their states wherever something depends on them', () => {
    const { store, world } = begin(program, people(200), setting)
    const [from, to] = [peopleOf('t1', setting, 1)[0]!, peopleOf('t2', setting, 1)[0]!]
    const call = (payload: Uint8Array, topics: BatchRun['topics'], more: Partial<BatchRun> = {}): unknown =>
      thrown(() => program.run(setting, { topics, sinceMs: 0, facts: facts([payload]), bounds: program.bound(setting, facts([payload])), ...more }, store))
    const lacks = (name: string) => ({ code: 'BATCH_FAULT', reason: 'topics', what: name })
    const [t1, t2] = [topicOf(setting, world, 't1'), { name: 't2', state: 'unseen' as const }]
    expect(call(pay(from, to, 1), [t1])).toMatchObject(lacks('t2'))
    expect(call(pay(from, to, 1), [t1, t2])).toMatchObject(lacks('t2'))
    expect(call(give(from, to, 1), [t1, t2], { trace: 'edits' })).toMatchObject(lacks('t2'))
    expect(call(get(key(to)), [t2])).toMatchObject(lacks('t2'))
    expect(call(pay(from, to, 1), [t1, t1])).toMatchObject({ reason: 'message' })
    expect(thrown(() => program.query(setting, [t1], 'fixture/read/1', key(to), store))).toMatchObject(lacks('t2'))
  })

  it('that a row leads to and the fact did not name are refused by the program', () => {
    const { store, world } = begin(program, people(200), setting)
    const [from, near, far] = [...peopleOf('t1', setting, 2), peopleOf('t2', setting, 1)[0]!]
    const result = run(program, world, facts([set(key(from), key(near!)), chase(key(from)), set(key(from), key(far!)), chase(key(from))]), store, setting)
    expect(result.outcomes.map(o => o.code)).toEqual(['accepted', 'accepted', 'accepted', 'not_named'])
  })

  it('change only as the facts said', () => {
    const { store, world } = begin(program, people(20))
    for (const what of ['root', 'adds']) {
      const result = run(program, world, facts([bad('done', what, 0, 'p1')]), store)
      expect([result.outcomes[0]!.code, rootsOf(result.world)]).toEqual([WORK_LIMIT, rootsOf(world)])
    }
  })
})

describe('what is only added', () => {
  const setting = over(16)
  const payers = () => ['t1', 't2', 't3'].flatMap(t => peopleOf(t, setting, 3))
  const till = () => peopleOf('t9', setting, 2)
  /** Many pay two people, who pay nobody. */
  const gifts = (): BatchFact[] => facts(Array.from({ length: 60 }, (_, i) => give(payers()[i % 9]!, till()[i % 2]!, i % 7 === 6 ? 9_999 : i)))

  it('comes to one state, by `run` or by `merge`, in any order and in any parts', () => {
    const { store, world } = begin(program, people(200), setting)
    const all = gifts()
    const whole = settle(program, world, all, store, setting)
    const apart = settle(program, world, all, store, { ...setting, unseen: true })
    expect(apart.states[apart.names.indexOf('t9')]).toBe('unseen')
    expect(rootsOf(apart.world)).not.toBe(rootsOf(whole.world))
    expect(apart.outcomes).toEqual(whole.outcomes)
    expect(apart.adds).toEqual(whole.adds)
    // One that was refused added nothing
    expect(apart.adds.map(a => a.length)).toEqual(all.map((_, i) => i % 7 === 6 ? 0 : 1))
    const adds = apart.adds.flat().map(a => a.add)
    const merged = (parts: readonly (readonly Uint8Array[])[]): string => {
      let topic = topicOf(setting, apart.world, 't9')
      for (const part of parts) {
        const made = program.merge(setting, topic, part, store)
        store.keep(made.nodes, [made.state!.top.hash])
        topic = { ...topic, state: made.state }
      }
      return rootsOf(new Map([...apart.world, ['t9', topic.state!]]))
    }
    for (const parts of [[adds], [adds.toReversed()], [adds.slice(0, 5), adds.slice(5)], adds.map(a => [a])]) {
      program.forget()
      expect(merged(parts)).toBe(rootsOf(whole.world))
    }
    expect(program.merge(setting, topicOf(setting, world, 't9'), [], store)).toEqual({ state: world.get('t9'), nodes: [], waiting: [] })
  })

  it('is seen by a fact after it in the same call', () => {
    const { store, world } = begin(program, people(200), setting)
    const [from, to] = [payers()[0]!, till()[0]!]
    const all = facts([give(from, to, 400), pay(to, from, 1_300), give(from, to, 1), get(key(to))])
    const whole = run(program, world, all, store, setting)
    expect(whole.outcomes.map(o => o.code)).toEqual(all.map(() => 'accepted'))
    expect(whole.outcomes[3]!.answer).toEqual(amount(101))
    expect(recorded(inCuts(program, store.copy(), world, all, [1, 1, 1], { ...setting, fresh: true }))).toEqual(recorded(whole))
  })

  it('makes a topic that was not there', () => {
    const { store, world } = begin(program, people(200), setting)
    const gone = new Map([...world].filter(([name]) => name !== 't9'))
    const all = gifts().slice(0, 4)
    const whole = settle(program, gone, all, store, setting)
    expect(read(program, whole.world, till()[1]!, store, setting)).toEqual(amount(1 + 3))
    const apart = run(program, gone, all, store, { ...setting, unseen: true })
    expect(program.merge(setting, topicOf(setting, gone, 't9'), apart.adds.flat().map(a => a.add), store).state!.root).toEqual(whole.world.get('t9')!.root)
  })
})

describe('an entry of its own', () => {
  it('says whose it is and what is to be checked, and with a wrong seal nothing', () => {
    const [by, signer, signature] = [id(9, 1), id(9, 3), key('a signature')]
    const payload = own(by, NOW - 5)
    const [good, wrong, none] = program.bound(PUBLIC, [{ payload, seal: seal(signer, signature) }, { payload, seal: key('?') }, { payload, seal: new Uint8Array(0) }])
    expect(good!.entry).toMatchObject({ by, datedMs: NOW - 5, chain: { card: by }, signatures: [{ by: signer, message: payload, signature }] })
    expect([wrong!.entry, none!.entry]).toEqual([undefined, undefined])
    const after = program.bound(PUBLIC, [{ payload: own(by, NOW, id(9, 2)), seal: seal(signer, signature) }])[0]!
    expect(after.entry!.chain).toEqual({ card: by, after: id(9, 2) })
    // Another seal is the same entry
    expect(program.bound(PUBLIC, [{ payload, seal: seal(signer, key('another')) }])[0]!.entry!.id).toEqual(good!.entry!.id)
    const { store, world } = begin(program, people(3))
    const all = [seal(signer, signature), key('?')].map((s, i) => fact(i, payload, NOW, s))
    expect(run(program, world, all, store).outcomes.map(o => o.code)).toEqual(['accepted', 'seal'])
    // A judge sees the seal too
    all.forEach((fact, i) => {
      expect(program.judge(PUBLIC, { topics: [], fact, evidence: encodeCanonicalCbor([]) }, store)).toMatchObject({ code: ['accepted', 'seal'][i] })
    })
  })
})

const OLD = { module: '22'.repeat(32), config: key('old') }
describe('following another program', () => {
  const from = (byte: string): typeof OLD => ({ ...OLD, module: byte.repeat(32) })
  /** Every step of one topic. */
  function convert(world: World, store: Store, options: { readonly fresh?: boolean; readonly before?: typeof OLD; readonly setting?: Setting; readonly name?: string } = {}): (BatchAdopted | BatchRefused)[] {
    const { fresh, before = OLD, setting = PUBLIC, name = 't0' } = options
    const steps: (BatchAdopted | BatchRefused)[] = []
    for (let so: BatchAdopted | undefined; ;) {
      if (fresh === true) program.forget()
      const next = program.adopt(setting, before, topicOf(setting, world, name), store, so)
      steps.push(next)
      if ('refused' in next) return steps
      store.keep(next.nodes, next.state === null ? [] : [next.state.top.hash])
      if (next.next === undefined) return steps
      so = next
    }
  }
  const last = (steps: readonly (BatchAdopted | BatchRefused)[]): BatchState => taken(steps.at(-1)!).state!

  it('says how, and whether it takes the config', () => {
    expect(program.follows(PUBLIC, from('11'))).toBe('same')
    expect(program.follows(PUBLIC, OLD)).toBe('converts')
    expect(program.follows(PUBLIC, from('33'))).toEqual({ refused: 'module' })
    expect(program.follows(PUBLIC, { module: MODULE, config: key('before') })).toBe('same')
    for (const module of ['11', '22']) expect(program.follows({ ...PUBLIC, config: key('?') }, from(module))).toEqual({ refused: PROGRAM_FAILED })
  })

  it('begins with a topic for each of many accounts, as far as they fit into its memory at once', async () => {
    const roomy = await load(WASM, { memoryBytes: 128 * 1024 * 1024 })
    expect(begin(roomy, people(40_000), over(100_000)).world.size).toBeGreaterThan(30_000)
    expect(thrown(() => begin(program, people(40_000), over(100_000)))).toMatchObject({ code: 'BATCH_PROGRAM', fault: 'trap' })
  }, 60_000)

  it('goes through a topic as large as anybody can make it, a step at a time', () => {
    const { store, world } = begin(program, people(5_000))
    resetBatchCounters()
    const steps = convert(world, store)
    expect(steps.length).toBeGreaterThan(50)
    expect(batchCounters.memoryBytes).toBeLessThan(LIMITS.memoryBytes)
    const after: World = new Map([['t0', last(steps)]])
    const old = new Uint8Array([...amount(1_000), ...key('old')])
    for (const name of ['p0', 'p77', 'p4999']) expect(read(program, after, name, store)).toEqual(old)
    let rows = 0
    program.changes(PUBLIC, null, T0(after), 'fixture/rows/1', store, part => {
      for (const row of part.rows) expect(row.value).toEqual(old)
      rows += part.rows.length
    })
    expect(rows).toBe(5_000)
    // Again, on fresh instances, as on a device that was closed between any two steps
    expect(bytesToHex(last(convert(world, store.copy(), { fresh: true })).root)).toBe(bytesToHex(last(steps).root))
    // The state before is as it was
    expect(read(program, world, 'p1', store)).toEqual(amount(1_000))
  }, 60_000)

  it('is the same made in advance or at the last moment, and private', () => {
    for (const setting of [over(4), privately(over(4), [1])]) {
      const { store, world } = begin(program, people(300), setting)
      const all = facts([pay(peopleOf('t1', setting, 1)[0]!, peopleOf('t2', setting, 1)[0]!, 7)])
      const early = new Map([...world].map(([name, state]) => [bytesToHex(state.root), last(convert(world, store, { setting, name }))]))
      const now = settle(program, world, all, store, setting).world
      const names = [...now.keys()]
      expect(names.filter(name => !early.has(bytesToHex(now.get(name)!.root))).sort()).toEqual(['t1', 't2'])
      const prepared = names.map(name => early.get(bytesToHex(now.get(name)!.root)) ?? last(convert(now, store, { setting, name })))
      const atOnce = names.map(name => last(convert(now, store, { setting, name, fresh: true })))
      expect(prepared.map(s => bytesToHex(s.root))).toEqual(atOnce.map(s => bytesToHex(s.root)))
    }
  })

  it('is refused by the program, or when that fails by itself, after any number of steps', () => {
    const { store, world } = begin(program, people(400))
    expect(convert(world, store, { before: from('33') })).toEqual([{ refused: 'unknown' }])
    // It traps, does not end, answers nonsense, fills its memory, or asks for one node for ever
    for (const how of ['44', '45', '46', '47', '48']) {
      const steps = convert(world, store, { before: from(how) })
      expect([how, steps.length, steps.at(-1)]).toEqual([how, 2, { refused: PROGRAM_FAILED }])
    }
    // It says that it goes on, and comes no nearer to its end
    expect(convert(world, store, { before: from('49') }).at(-1)).toEqual({ refused: PROGRAM_FAILED })
    expect(MAX_ADOPT_STEPS).toBe(2 ** 20)
    // It is as good as new
    expect(convert(world, store).length).toBeGreaterThan(3)
  })

  it('can be shown to a judge, a step at a time', () => {
    for (const setting of [over(2), privately(over(2), [1])]) {
      const { store, world } = begin(program, people(300), setting)
      const root = world.get('t1')!.root
      const topic = topicOf(setting, world, 't1')
      let steps = 0
      for (let so: BatchAdopted | undefined; ; steps++) {
        const next = taken(program.adopt(setting, OLD, topic, store, so, 'evidence'))
        store.keep(next.nodes, [next.state!.top.hash])
        const { witness, keys, editKeys } = next.trace!
        const step = {
          topics: [{ name: 't1', root }], before: OLD, evidence: witness!, ...(so === undefined ? {} : { so: { root: so.state!.root, ...so.next! } }),
          ...(keys === undefined ? {} : { editKeys: keys, committed: editKeys! }),
        }
        const verdict = { says: 'outcome', code: 'accepted', stage: 'adopt', fuel: 0, answer: new Uint8Array(0), roots: [next.state!.root], ...(next.next === undefined ? {} : { next: next.next }) }
        expect(program.judge(setting, step, store)).toEqual(verdict)
        expect(program.judge(setting, { ...step, evidence: encodeCanonicalCbor([]) }, store)).toEqual({ says: 'short' })
        expect(program.judge(setting, { ...step, before: from('33') }, store)).toEqual({ says: 'none' })
        expect(program.judge(setting, { ...step, topics: [] }, store)).toEqual({ says: 'none' })
        if (so !== undefined) expect(program.judge(setting, { ...step, before: from('44') }, store)).toMatchObject({ says: 'outcome', code: PROGRAM_FAILED })
        if (next.next === undefined) break
        so = next
      }
      expect(steps).toBeGreaterThan(0)
    }
  })

  it('is no refusal where this device fails or lacks something', () => {
    const { store, world } = begin(program, people(400))
    const failing = new HostFaultError('storage')
    program.forget()
    expect(thrown(() => program.adopt(PUBLIC, OLD, T0(world), { node: () => { throw failing } }))).toBe(failing)
    const setting = privately(PUBLIC, [1, 2])
    const secret = begin(program, people(40), setting)
    expect(thrown(() => program.adopt(privately(PUBLIC, [1]), OLD, topicOf(privately(PUBLIC, [1]), secret.world, 't0'), secret.store))).toMatchObject({ reason: 'key' })
    // Wherever a node is missing, it is named, and the step is made again
    const right = bytesToHex(last(convert(world, store.copy())).root)
    for (const hash of store.under(...topsOf(world)).filter((_, i) => i % 5 === 0)) {
      const some = store.copy()
      some.away.add(hash)
      program.forget()
      const error = thrown(() => convert(world, some))
      expect(error).toMatchObject({ code: 'MISSING_DEPENDENCY' })
      expect((error as MissingContentNodesError).nodes).toEqual([hash])
      some.away.clear()
      expect(bytesToHex(last(convert(world, some)).root)).toBe(right)
    }
  })
})

describe('how facts are cut into batches', () => {
  it('changes nothing, on a warm instance or a fresh one', () => {
    const { store, world } = begin(program, people(200))
    const all = facts(mixed(400, 200, 7))
    const whole = recorded(inCuts(program, store.copy(), world, all, []))
    expect(new Set(whole.outcomes.map(o => o.split('@')[0]))).toEqual(new Set(['accepted', 'short', 'absent', 'malformed']))
    const next = random(11)
    for (let round = 0; round < 6; round++) {
      const cuts: number[] = []
      for (let left = all.length; left > 0; left -= cuts.at(-1)!) cuts.push(1 + next(Math.min(left, [3, 30, 200][round % 3]!)))
      expect(recorded(inCuts(program, store.copy(), world, all, cuts, { ...PUBLIC, fresh: round > 2 }))).toEqual(whole)
    }
    expect(recorded(inCuts(program, store.copy(), world, all, all.map(() => 1)))).toEqual(whole)
  })

  it('gives the same nodes, warm and fresh', () => {
    const { store, world } = begin(program, people(300))
    const all = facts(mixed(100, 300, 3))
    run(program, world, all, store)
    const warm = run(program, world, all, store)
    program.forget()
    const fresh = run(program, world, all, store)
    expect(warm.nodes.map(n => n.prepared.hash)).toEqual(fresh.nodes.map(n => n.prepared.hash))
    expect(warm.world).toEqual(fresh.world)
  })

  it('says with a trace the state of every topic that changed, also by an amount that was only added', () => {
    const context = over(5)
    const { store, world } = begin(program, people(60), context)
    const all = facts([...mixed(12, 60, 7), give('p1', 'p2', 4), give('p3', 'p2', 4)])
    const whole = run(program, world, all, store, { ...context, each: true, trace: 'edits' })
    const states = new Map(world)
    all.forEach((_, i) => {
      for (const { topic, state } of whole.each![i]!) states.set(whole.names[topic]!, state!)
      expect(rootsOf(states)).toBe(rootsOf(run(program, world, all.slice(0, i + 1), store, context).world))
    })
  })

  it('says the states after each fact, which are those of a run that ends there', () => {
    for (const context of [PUBLIC, over(5)]) {
      const { store, world } = begin(program, people(60), context)
      const all = facts([...mixed(25, 60, 5), bad('judge', 'trap'), give('p1', 'p2', 4), ...mixed(10, 60, 6)])
      const whole = run(program, world, all, store, { ...context, each: true })
      expect(whole.each).toHaveLength(all.length)
      // An amount that is only added comes with the last states and in `adds`, so nothing may hide it here
      const states = new Map(world)
      all.forEach((_, i) => {
        const part = run(program, world, all.slice(0, i + 1), store, context)
        for (const { topic, state } of whole.each![i]!) {
          const name = whole.names[topic]!
          expect(whole.bounds[i]!.uses.find(u => u.name === name)!.how).toBe('write')
          expect(state && bytesToHex(state.root)).toBe(bytesToHex(part.world.get(name)!.root))
          states.set(name, state!)
        }
      })
      expect(run(program, world, all, store, context).each).toBeUndefined()
    }
  })

  it('leaves out of the new nodes what no state needs', () => {
    // Every fact that has to run alone ends a batch, and so makes a state between
    const { store, world } = begin(program, people(300))
    const all = facts(Array.from({ length: 12 }, (_, i) => i % 3 === 1 ? bad('judge', 'trap') : pay('p1', 'p2', i + 1)))
    const result = settle(program, world, all, store)
    const needed = new Set(store.under(...topsOf(result.world)))
    expect(result.nodes.every(n => needed.has(n.prepared.hash))).toBe(true)
  })

  it('takes a large one: no more work for each fact, and the memory of one instance', () => {
    const { store, world } = begin(program, people(2_000))
    const all = facts(mixed(6_000, 2_000, 8))
    const cost = (count: number): number => {
      program.forget()
      resetBatchCounters()
      run(program, world, all.slice(0, count), store)
      expect(batchCounters.memoryBytes).toBeLessThan(LIMITS.memoryBytes)
      return batchCounters.instructions / count
    }
    expect(cost(6_000) / cost(600)).toBeLessThan(1.5)
    expect(recorded(run(program, world, all, store))).toEqual(recorded(inCuts(program, store.copy(), world, all, [700, 1, 2_500], { ...PUBLIC, fresh: true })))
  }, 60_000)

  it('stands crowded places, where rows share all but the last bits', () => {
    const context: BatchContext = { ...PUBLIC, config: config({ chosen: true }) }
    // Keys that are their own places: 40 that agree in the first 248 bits, and one beside each level
    const crowd = Array.from({ length: 40 }, (_, i) => { const k = new Uint8Array(32); k[31] = i; return k })
    const beside = Array.from({ length: 62 }, (_, i) => { const k = new Uint8Array(32); k[i >> 1] = i % 2 === 0 ? 0x10 : 0x01; return k })
    const { store, world } = begin(program, genesis([...crowd, ...beside].map(k => [k, amount(1)] as const)), context)
    expect(store.under(...topsOf(world)).length).toBeGreaterThan(62)
    const all = facts([...crowd.slice(0, 30).map(del), set(crowd[0]!, key('back')), get(crowd[0]!), ...beside.map(del)])
    const whole = recorded(inCuts(program, store.copy(), world, all, [], context))
    expect(recorded(inCuts(program, store.copy(), world, all, all.map(() => 1), { ...context, fresh: true }))).toEqual(whole)
    expect(whole.outcomes.filter(o => o.startsWith('accepted'))).toHaveLength(all.length)
  })
})

describe('the time that counts', () => {
  it('is the one a fact is given, and no cut into batches changes what runs out', () => {
    const { store, world } = begin(program, people(3))
    // Every second fact is late; the last of a cut may have been accepted, refused, or out of fuel
    const all = Array.from({ length: 12 }, (_, i) => fact(i, i === 7 ? spin(0, 1_000_000) : until(NOW + i + (i % 2 === 0 ? 0 : -1)), NOW + i))
    const whole = inCuts(program, store.copy(), world, all, [])
    expect(whole.outcomes.map(o => o.code)).toEqual(all.map((_, i) => i === 7 ? WORK_LIMIT : i % 2 === 0 ? 'accepted' : 'late'))
    for (const cuts of [all.map(() => 1), [8], [7, 1], [3, 5, 2]]) {
      expect(recorded(inCuts(program, store.copy(), world, all, cuts, { ...PUBLIC, fresh: cuts.length === 1 }))).toEqual(recorded(whole))
    }
  })

  it('never goes back: a wrong order decides nothing', () => {
    const { store, world } = begin(program, people(3))
    const pays = [fact(1, pay('p1', 'p2', 1), NOW), fact(2, pay('p1', 'p2', 1), NOW - 1)]
    for (const [sinceMs, facts] of [[0, pays], [NOW + 1, [pays[0]!]], [NOW, [pays[1]!]]] as const) {
      expect(thrown(() => run(program, world, facts, store, { ...PUBLIC, sinceMs }))).toMatchObject({ code: 'BATCH_FAULT', reason: 'time' })
    }
    expect(run(program, world, [pays[0]!], store, { ...PUBLIC, sinceMs: NOW }).outcomes[0]!.code).toBe('accepted')
  })
})

describe('missing content', () => {
  /** Load what is missing and go on, as the fold does. */
  function finish(store: Store, world: World, all: readonly BatchFact[], setting: Setting = PUBLIC): { roots: string; outcomes: string[]; rounds: number; interrupted: number } {
    const outcomes: string[] = []
    let [rounds, interrupted] = [0, 0]
    for (;;) {
      const rest = all.slice(outcomes.length)
      try {
        const last = recorded(settle(program, world, rest, store, setting))
        return { roots: last.roots, outcomes: [...outcomes, ...last.outcomes], rounds, interrupted }
      } catch (error) {
        if (!(error instanceof MissingContentNodesError)) throw error
        rounds++
        expect(error.nodes.length).toBeGreaterThan(0)
        for (const hash of error.nodes) expect(store.away.delete(hash)).toBe(true)
        if (error instanceof BatchInterruptedError) {
          interrupted++
          expect(error.done.outcomes.length).toBeGreaterThan(0)
          // The topics are those of the call that was interrupted, in the order in which `run` names them
          const names = [...new Set(program.bound(setting, rest).flatMap(b => b!.uses.map(u => u.name)))]
          const part = onto(world, names, error.done)
          store.keep(part.nodes, topsOf(part.world))
          world = part.world
          outcomes.push(...recorded(part).outcomes)
        }
      }
    }
  }

  it('is named wherever it is, and never an outcome', () => {
    for (const context of [PUBLIC, over(3)]) {
      const { store, world } = begin(program, people(400), context)
      const setup = settle(program, world, facts(Array.from({ length: 5 }, (_, i) => set(key(`note${i}`), key(`p${300 + i}`))), 1_000), store, context).world
      const all = facts([...mixed(20, 60, 9), ...Array.from({ length: 5 }, (_, i) => chase(key(`note${i}`)))])
      const whole = recorded(inCuts(program, store.copy(), setup, all, [], context))
      let named = 0
      for (const hash of store.under(...topsOf(setup))) {
        const some = store.copy()
        some.away.add(hash)
        program.forget()
        const result = finish(some, setup, all, context)
        expect({ roots: result.roots, outcomes: result.outcomes }).toEqual(whole)
        named += result.rounds
      }
      expect(named).toBeGreaterThan(20)
    }
  })

  it('is asked for level by level, and what is finished is kept', () => {
    const { store, world } = begin(program, people(3_000))
    const notes = Array.from({ length: 40 }, (_, i) => i)
    const setup = settle(program, world, facts(notes.map(i => set(key(`note${i}`), key(`p${i * 70}`))), 1_000), store).world
    const all = facts(notes.map(i => chase(key(`note${i}`))))
    const whole = recorded(inCuts(program, store.copy(), setup, all, []))
    store.under(...topsOf(setup)).forEach(hash => store.away.add(hash))
    program.forget()
    const result = finish(store, setup, all)
    expect({ roots: result.roots, outcomes: result.outcomes }).toEqual(whole)
    // The rows that are named come at once, those they lead to one after another
    expect(result.rounds).toBeLessThan(4 + 3 * notes.length)
    expect(result.interrupted).toBeGreaterThan(5)
  })

  it('stops the other calls too', () => {
    const { store, world } = begin(program, people(400))
    store.away.add(one(world).top.hash)
    program.forget()
    const missing = { code: 'MISSING_DEPENDENCY', nodes: [one(world).top.hash] }
    expect(thrown(() => read(program, world, 'p1', store))).toMatchObject(missing)
    expect(thrown(() => program.adopt(PUBLIC, OLD, T0(world), store))).toMatchObject(missing)
    expect(thrown(() => program.changes(PUBLIC, null, T0(world), 'fixture/rows/1', store, () => {}))).toMatchObject(missing)
    expect(thrown(() => program.merge(PUBLIC, T0(world), [encodeCanonicalCbor([key('p1'), 1n])], store))).toMatchObject(missing)
  })
})

describe('a node that is another', () => {
  it('stops the run and says in which state', () => {
    const { store, world } = begin(program, people(400))
    const all = facts([pay('p1', 'p2', 1)])
    const [some, other] = store.under(...topsOf(world)).slice(-2)
    program.forget()
    // Its content is right for its hash, and is not what the root covers
    const bad = store.copy()
    const swap = [...bad.nodes].find(([, n]) => n.links.includes(some!) && n.links.includes(other!))!
    const was = decodeStateNode(swap[1])!
    const turned = encodeStateNode({ ...was, links: was.links.map(l => ({ ...l, hash: l.hash === some ? other! : l.hash === other ? some! : l.hash })) })
    expect(turned.prepared.hash).not.toBe(swap[0])
    // The same node under its parent's digest, up to the top
    const top = (part: StatePart): StatePart => {
      const node = decodeStateNode(bad.nodes.get(part.hash)!)!
      const made = part.hash === swap[0] ? turned : encodeStateNode({ ...node, links: node.links.map(top) })
      const now = { ...part, hash: made.prepared.hash }
      bad.nodes.set(now.hash, made)
      bad.names.add(partName('t0', now))
      return now
    }
    for (const [is, was] of [[some, other], [other, some]] as const) {
      // Each now stands under the name of the other
      const [name] = [...bad.names].filter(n => n.startsWith(was!))
      bad.names.add(name!.replace(was!, is!))
    }
    const wrong: World = new Map([['t0', { root: one(world).root, top: top(one(world).top) }]])
    const errors = Array.from({ length: 400 }, (_, i) => i).flatMap(i => {
      program.forget()
      try { read(program, wrong, `p${i}`, bad); return [] } catch (error) { return [error] }
    })
    expect(errors.length).toBeGreaterThan(0)
    for (const error of errors) {
      expect(error).toBeInstanceOf(WrongNodeError)
      expect(error).toMatchObject({ tops: topsOf(wrong), parent: turned.prepared.hash })
      expect([some, other]).toContain((error as WrongNodeError).part.hash)
    }
    // A right copy of the same state is not touched by what the program has seen of the wrong one, or the other way round
    for (let i = 0; i < 400; i += 7) {
      thrown(() => { read(program, wrong, `p${i}`, bad); throw new Error('it is not among the wrong ones') })
      expect(read(program, world, `p${i}`, store)).toEqual(amount(1_000))
    }
    expect(run(program, world, all, store).outcomes[0]!.code).toBe('accepted')
  })

  it('is one that is no node at all', () => {
    const { world } = begin(program, people(5))
    const link = (place: number, level = 0) => [place, 0, level, 0, 0]
    const [a, b] = ['aa'.repeat(32), 'bb'.repeat(32)]
    const cases: [Uint8Array, string[]][] = [
      // Cut short; a link that is none; one that nobody names; a level too high; too many links; too long
      [new Uint8Array(3), []], [new Uint8Array([1, 0, 0, 0]), []], [new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0]), [a]], [new Uint8Array([1, 0, 0, 0, ...link(1)]), [a]],
      [new Uint8Array([0, 0, 0, 0, 1]), [a]], [new Uint8Array([1, 0, 0, 0, ...link(0, 64)]), [a]], [new Uint8Array([1, 1, 0, 0, ...new Uint8Array(5 * 257)]), [a]],
      [new Uint8Array(4 + MAX_STATE_PART_BYTES + 1), []],
      // Contents: cut short; one that is none; twice the same; not in order; too many
      [new Uint8Array([0, 0, 1, 0, 0]), [a]], [new Uint8Array([0, 0, 1, 0, 1, 0]), [a]], [new Uint8Array([0, 0, 2, 0, 0, 0, 0, 0]), [a]], [new Uint8Array([0, 0, 2, 0, 1, 0, 0, 0]), [a, b]],
      [new Uint8Array([0, 0, 1, 1, ...Array.from({ length: 257 }, (_, i) => [i & 255, i >> 8]).flat()]), Array.from({ length: 257 }, (_, i) => i.toString(16).padStart(64, '0'))],
    ]
    for (const [bytes, links] of cases) {
      expect(decodeStateNode({ bytes, links })).toBeNull()
      expect(thrown(() => read(program, world, 'p1', { node: () => ({ bytes, links }) }))).toMatchObject({ code: 'BATCH_NODE_WRONG', digest: bytesToHex(one(world).root), parent: null })
    }
    const links = ['cc', 'aa', 'cc', 'bb'].map((b, i) => ({ hash: b.repeat(32), level: i, near: 0x1234 + i }))
    // A value may name the hash of a part, so one hash can be both
    const content = ['aa', 'ab'].map(b => b.repeat(32))
    const node = encodeStateNode({ bytes: key('bytes'), links, content })
    expect([...node.bytes.slice(0, 14)]).toEqual([4, 0, 2, 0, 3, 0, 0, 0x34, 0x12, 0, 0, 1, 0x35, 0x12])
    expect([...node.bytes.slice(24, 28)]).toEqual([0, 0, 1, 0])
    expect(node.links).toEqual(['aa', 'ab', 'bb', 'cc'].map(b => b.repeat(32)))
    expect(decodeStateNode(node)).toEqual({ bytes: key('bytes'), links, content })
    // As many as there can be: places go past one byte
    const all = Array.from({ length: 512 }, (_, i) => bytesToHex(id(7, i)))
    const full = { bytes: new Uint8Array(MAX_STATE_NODE_BYTES), links: all.slice(0, 256).map((hash, i) => ({ hash, level: 63, near: i })), content: all.slice(256) }
    expect(decodeStateNode(encodeStateNode(full))).toEqual(full)
  })
})

describe('a content that a row names', () => {
  const content = (n: number): string => bytesToHex(id(6, n))
  const naming = (hash: string): Uint8Array => new Uint8Array([0xc0, ...hexToBytes(hash)])
  /** The contents of every node of a state. */
  const all = (store: Store, world: World): string[] => store.under(...topsOf(world)).flatMap(h => store.nodes.has(h) ? decodeStateNode(store.nodes.get(h)!)?.content ?? [] : [])

  it('is linked by the node that has the row, as long as it has it', () => {
    const { store, world } = begin(program, people(200))
    for (let i = 0; i < 40; i++) store.nodes.set(content(i), { bytes: new Uint8Array([i]), links: [] })
    // Two rows with one content, then neither of them
    const first = settle(program, world, facts(Array.from({ length: 41 }, (_, i) => set(key(`c${i}`), naming(content(i % 40))))), store)
    expect(new Set(all(store, first.world))).toEqual(new Set(Array.from({ length: 40 }, (_, i) => content(i))))
    program.forget()
    expect(read(program, first.world, 'c7', store)).toEqual(naming(content(7)))
    const second = settle(program, first.world, facts(Array.from({ length: 40 }, (_, i) => del(key(`c${i}`))), 100), store)
    expect(all(store, second.world)).toEqual([content(0)])
    expect(all(store, settle(program, second.world, facts([del(key('c40'))], 200), store).world)).toEqual([])
  })

  it('may have the hash of a part, which stays a link of its own', () => {
    const { store, world } = begin(program, people(200))
    const { bytes, links } = decodeStateNode(store.nodes.get(one(world).top.hash)!)!
    expect(bytes.length).toBeGreaterThan(0)
    const after = settle(program, world, facts(links.map((l, i) => set(key(`c${i}`), naming(l.hash)))), store)
    program.forget()
    for (const [i, l] of links.entries()) expect(read(program, after.world, `c${i}`, store)).toEqual(naming(l.hash))
    for (let i = 0; i < 200; i++) expect(read(program, after.world, `p${i}`, store)).toEqual(amount(1_000))
  })

  it('has to be linked exactly: with one too many, too few or another the node is a wrong one', () => {
    const { store, world } = begin(program, people(5))
    for (let i = 0; i < 3; i++) store.nodes.set(content(i), { bytes: new Uint8Array([i]), links: [] })
    const { world: after } = settle(program, world, facts([set(key('a'), naming(content(0))), set(key('b'), naming(content(1)))]), store)
    const is = decodeStateNode(store.nodes.get(one(after).top.hash)!)!
    expect(is.content).toHaveLength(2)
    for (const content_ of [[...is.content, content(2)].sort(), is.content.slice(1), [], [is.content[0]!, content(2)].sort()]) {
      program.forget()
      const served = encodeStateNode({ ...is, content: content_ })
      expect(thrown(() => read(program, after, 'p1', { node: () => served }))).toMatchObject({ code: 'BATCH_NODE_WRONG', parent: null })
    }
    // Also where no row names any: whoever serves a state cannot hang content on it
    const bare = decodeStateNode(store.nodes.get(one(world).top.hash)!)!
    expect(thrown(() => read(program, world, 'p1', { node: () => encodeStateNode({ ...bare, content: [content(2)] }) }))).toMatchObject({ code: 'BATCH_NODE_WRONG' })
    expect(read(program, world, 'p1', store)).toEqual(amount(1_000))
  })
})

describe('an instance', () => {
  it('forgets a result that nobody kept', () => {
    const { store, world } = begin(program, people(500))
    const [first, second] = [facts([pay('p1', 'p2', 3)]), facts([pay('p3', 'p4', 4)], 10)]
    // Views that are thrown away, over and over the same nodes; `keep` fails if a new node links one of theirs
    for (let round = 0; round < 3; round++) {
      run(program, world, [...first, ...second], store)
      const settled = settle(program, world, first, store.copy())
      const view = run(program, world, second, store)
      expect(rootsOf(view.world)).not.toBe(rootsOf(settled.world))
    }
    const settled = settle(program, world, first, store)
    run(program, settled.world, second, store)
    settle(program, settled.world, second, store)
  })

  it('is one for each place and set of keys', () => {
    const contexts: Setting[] = [PUBLIC, privately(PUBLIC, [1]), privately(PUBLIC, [1, 2])]
    const begun = contexts.map(context => begin(program, people(40), context))
    expect(new Set(begun.map(b => rootsOf(b.world))).size).toBe(3)
    resetBatchCounters()
    for (let round = 0; round < 2; round++) {
      begun.forEach(({ store, world }, i) => { expect(read(program, world, 'p1', store, contexts[i])).toEqual(amount(1_000)) })
    }
    expect(batchCounters.instances).toBe(6)
    resetBatchCounters()
    for (let i = 0; i < 5; i++) read(program, begun[0]!.world, 'p1', begun[0]!.store)
    expect(batchCounters.instances).toBe(1)
  })
})

describe('a private state', () => {
  const under = (...numbers: number[]): Setting => privately(PUBLIC, numbers)

  it('keeps places under the key they were written with, and says which key is missing', () => {
    const { store, world } = begin(program, people(300), under(1))
    const next = settle(program, world, facts([pay('p1', 'p2', 5)]), store, under(1, 2)).world
    expect(read(program, next, 'p2', store, under(1, 2))).toEqual(amount(1_005))
    expect(read(program, next, 'p9', store, under(1, 2))).toEqual(amount(1_000))
    const error = thrown(() => read(program, next, 'p2', store, under(1)))
    expect(error).toBeInstanceOf(BatchFaultError)
    expect(error).toMatchObject({ reason: 'key', what: bytesToHex(one(next).root) })
    // Without any of its keys it is another state
    expect(thrown(() => read(program, world, 'p2', store))).toMatchObject({ reason: 'key' })
  })

  it('has keys of its own for each topic', () => {
    const setting = privately(over(4), [1])
    const { store, world } = begin(program, people(80), setting)
    const all = facts([...mixed(30, 80, 14), give('p1', 'p2', 3)])
    const whole = recorded(inCuts(program, store.copy(), world, all, [], setting))
    expect(recorded(inCuts(program, store.copy(), world, all, all.map(() => 1), { ...setting, fresh: true }))).toEqual(whole)
    // The keys of another topic open nothing
    const wrong = { ...topicOf(setting, world, 't1'), keys: topicOf(setting, world, 't2').keys! }
    const name = Array.from({ length: 80 }, (_, i) => `p${i}`).find(n => program.bound(setting, facts([get(key(n))]))[0]!.uses[0]!.name === 't1')!
    program.forget()
    expect(thrown(() => program.query(setting, [wrong], 'fixture/read/1', key(name), store))).toBeInstanceOf(WrongNodeError)
  })
})

describe('the guard', () => {
  // 2,000 instructions a unit; `spin` takes about 1,000 for each unit of work
  const within = spin(1_000, 1_000)
  const alone = spin(1_000, 3_300)
  const beyond = spin(1_000, 20_000)

  it('refuses one entry in the middle of a batch, and the others go on unharmed', () => {
    const { store, world } = begin(program, people(200))
    const others = mixed(60, 200, 21)
    const mix = (some: Uint8Array): BatchFact[] => facts([...others.slice(0, 30), some, ...others.slice(30)])
    const clean = recorded(run(program, world, mix(within), store))
    const result = run(program, world, mix(beyond), store)
    expect(recorded(result).roots).toBe(clean.roots)
    expect(result.outcomes[30]).toEqual({ code: WORK_LIMIT, stage: 'program', fuel: 1_100 + beyond.length, answer: new Uint8Array(0) })
    expect(recorded(result).outcomes.toSpliced(30, 1)).toEqual(clean.outcomes.toSpliced(30, 1))
  })

  it('gives twice as much to a fact alone, so any cut agrees on those between', () => {
    const { store, world } = begin(program, people(50))
    const all = facts([within, alone, beyond, pay('p1', 'p2', 3), alone, alone, beyond, beyond, pay('p2', 'p1', 9), within])
    resetBatchCounters()
    const whole = run(program, world, all, store)
    expect(batchCounters).toMatchObject({ alone: 6, workLimits: 3 })
    expect(whole.outcomes.map(o => o.code === WORK_LIMIT)).toEqual([false, false, true, false, false, false, true, true, false, false])
    for (const cuts of [all.map(() => 1), [3, 4], [5]]) {
      expect(recorded(inCuts(program, store.copy(), world, all, cuts, { ...PUBLIC, fresh: true }))).toEqual(recorded(whole))
    }
  })

  it('counts the work of a fact and not what the batch left over', () => {
    const { store, world } = begin(program, people(20))
    const all = facts([...Array.from({ length: 50 }, () => spin(100_000, 1)), beyond])
    expect(run(program, world, all, store).outcomes.at(-1)!.code).toBe(WORK_LIMIT)
  })

  it('has a greatest value of the host', async () => {
    const small = await load(WASM, { maxGuard: 5_000_000 })
    const { store, world } = begin(small, people(20))
    expect(run(small, world, facts([spin(1_000_000, 3_000), spin(1_000_000, 20_000)]), store).outcomes.map(o => o.code)).toEqual(['accepted', WORK_LIMIT])
  })

  it('makes many bad facts dear by themselves, and not the batch again and again', () => {
    const { store, world } = begin(program, people(50))
    const count = (n: number): number => {
      const all = facts(Array.from({ length: n }, (_, i) => i % 2 === 0 ? spin(1, 100_000) : pay('p1', 'p2', 1)))
      resetBatchCounters()
      run(program, world, all, store)
      return batchCounters.instructions
    }
    count(50)
    expect(count(400) / count(100)).toBeLessThan(5)
  })
})

describe('a program that misbehaves', () => {
  /** The same facts with one more in the middle: what comes of it, and that nothing else changes. */
  function among(some: Uint8Array, cold = false): string {
    const using = program
    const { store, world } = begin(using, people(60))
    const others = facts(mixed(8, 60, 31))
    const all = [...others.slice(0, 4), fact(99, some), ...others.slice(4)]
    const clean = recorded(run(using, world, others, store))
    const get = (cuts: number[]): string => {
      try {
        const result = recorded(inCuts(using, store.copy(), world, all, cuts, { ...PUBLIC, fresh: cuts.length > 0 }))
        expect(result.roots).toBe(clean.roots)
        expect(result.outcomes.toSpliced(4, 1)).toEqual(clean.outcomes)
        return result.outcomes[4]!.split('@')[0]!
      } catch (error) {
        if (!(error instanceof BatchProgramError)) throw error
        return `stops: ${error.fault}`
      }
    }
    // A module that is only asked for more where a node is not there yet has to miss some
    if (cold) using.forget()
    const whole = get([])
    // In company or alone, it comes to the same
    expect(get(all.map(() => 1))).toBe(whole)
    // And the program is as good as new
    expect(recorded(run(using, world, others, store))).toEqual(clean)
    return whole
  }

  const ENDLESS = ['trap', 'spin', 'deep']
  const NO_ANSWER = ['garbage', 'unknown', 'outside', 'nothing', 'stray', 'link', 'nowhere']

  it('while it judges: the fact is refused', () => {
    for (const what of [...ENDLESS, ...NO_ANSWER, 'huge']) expect([what, among(bad('judge', what, 0, 'p1'))]).toEqual([what, WORK_LIMIT])
    for (const what of ['memory', 'room']) expect([what, among(bad('judge', what, 100))]).toEqual([what, WORK_LIMIT])
  })

  it('while it reads: the fact is refused', () => {
    for (const row of [undefined, 'p1']) {
      for (const what of [...ENDLESS, 'garbage']) expect([what, among(bad('read', what, 0, row))]).toEqual([what, WORK_LIMIT])
      expect(among(bad('read', 'memory', 100, row))).toBe(WORK_LIMIT)
    }
  })

  it('while it says how much a fact can count: the fact is refused, and whoever orders leaves it out', () => {
    for (const what of [...ENDLESS, 'garbage']) {
      expect(program.bound(PUBLIC, facts([pay('p1', 'p2', 1), bad('bound', what), get(key('x'))])).map(b => b === null)).toEqual([false, true, false])
      expect(among(bad('bound', what))).toBe(WORK_LIMIT)
    }
    expect(program.bound(PUBLIC, facts([bad('bound', 'memory', 100)]))).toEqual([null])
  })

  it('once it has nodes: the fact is refused, whatever it does', () => {
    for (const what of ['trap', 'deep', ...NO_ANSWER]) expect([what, among(bad('more', what, 0, 'p1'), true)]).toEqual([what, WORK_LIMIT])
    for (const what of ['trap', 'deep', 'garbage']) expect([what, among(bad('done', what, 0, 'p1'), true)]).toEqual([what, WORK_LIMIT])
  })

  it('once it has nodes and does not end: that costs four times what a batch may take, whatever else is in it', () => {
    const { store, world } = begin(program, people(400))
    const others = mixed(300, 400, 35)
    const clean = recorded(run(program, world, facts(others), store))
    const all = [...facts(others.slice(0, 150)), fact(999, bad('done', 'spin', 0, 'p399')), ...facts(others).slice(150)]
    resetBatchCounters()
    const result = run(program, world, all, store)
    expect(result.outcomes[150]!.code).toBe(WORK_LIMIT)
    expect(recorded(result).roots).toBe(clean.roots)
    expect(batchCounters.instructions).toBeLessThan(4.5 * 2 ** 32)
  }, 120_000)

  it('fails only where it is handed nodes: devices may differ, and all come to the same once each fact is alone', () => {
    const { store, world } = begin(program, people(400))
    const others = mixed(12, 400, 36)
    for (const what of ['trap', 'garbage']) {
      const all = [...facts(others.slice(0, 6)), fact(999, bad('more', what, 0, 'p399')), fact(998, pay('p399', 'p1', 7)), ...facts(others).slice(6)]
      // One device has seen all the rows and one has not
      program.forget()
      run(program, world, all.toSpliced(6, 1), store)
      const warm = run(program, world, all, store)
      const cold = inCuts(program, store.copy(), world, all, all.map(() => 1), { ...PUBLIC, fresh: true })
      expect([warm.outcomes[6]!.code, cold.outcomes[6]!.code]).toEqual(['accepted', WORK_LIMIT])
      const alone = recorded(run(program, world, all, store, { ...PUBLIC, alone: true }))
      expect(alone.outcomes[6]).toMatch(WORK_LIMIT)
      program.forget()
      expect(recorded(run(program, world, all, store, { ...PUBLIC, alone: true }))).toEqual(alone)
      expect(recorded(inCuts(program, store.copy(), world, all, [3, 5], { ...PUBLIC, alone: true, fresh: true }))).toEqual(alone)
    }
    // With facts that the program is good for it changes nothing
    const good = facts(others)
    expect(recorded(run(program, world, good, store, { ...PUBLIC, alone: true }))).toEqual(recorded(run(program, world, good, store)))
  })

  it('counts more than it said it could: the fact is refused', () => {
    expect(among(encodeCanonicalCbor(['over']))).toBe(WORK_LIMIT)
  })

  it('comes to the same for whoever asks for more, or has less', () => {
    const setting = over(8)
    const { store, world } = begin(program, people(200), setting)
    const all = facts(mixed(40, 200, 33).flatMap((p, i) => i % 10 === 0 ? [p, bad('done', 'trap', 0, `p${i}`), give(`p${i}`, 'p7', 1), bad('judge', 'garbage', 0, 'p3')] : [p]))
    const plain = run(program, world, all, store, setting)
    expect(plain.outcomes.filter(o => o.code === WORK_LIMIT).length).toBe(8)
    const each = run(program, world, all, store, { ...setting, each: true })
    expect(recorded(each)).toEqual(recorded(plain))
    // The states after each fact end in those of the whole
    const last = new Map(world)
    for (const { topic, state } of each.each!.flat()) {
      if (state === null) last.delete(each.names[topic]!)
      else last.set(each.names[topic]!, state)
    }
    const own = new Set(all.flatMap((f, i) => program.bound(setting, [f])[0]!.uses.filter(u => u.how === 'write' && plain.outcomes[i]!.code !== WORK_LIMIT).map(u => u.name)))
    for (const name of own) if (!each.adds.flat().some(a => each.names[a.topic] === name)) expect(last.get(name)?.root).toEqual(plain.world.get(name)?.root)
    const apart = run(program, world, all, store, { ...setting, unseen: true })
    expect(apart.outcomes).toEqual(plain.outcomes)
    expect(apart.adds.map(list => list.map(a => [apart.names[a.topic], a.add]))).toEqual(plain.adds.map(list => list.map(a => [plain.names[a.topic], a.add])))
  })

  it('fails when it puts in what a fact added: the fact counts, the topic stays as it was, and what was added waits', () => {
    const setting = over(8)
    const { store, world } = begin(program, people(200), setting)
    const all = facts([give('p1', 'p7', 1), give('p2', 'poison', 5), pay('p3', 'p4', 1), give('p5', 'poison', 6), give('p6', 'p7', 2)])
    const whole = run(program, world, all, store, setting)
    expect(whole.outcomes.map(o => o.code)).toEqual(all.map(() => 'accepted'))
    expect(whole.waiting.map(w => [w.fact, whole.names[w.topic]])).toEqual([1, 3].map(fact => [fact, program.bound(setting, facts([get(key('poison'))]))[0]!.uses[0]!.name]))
    expect(whole.waiting.map(w => w.add)).toEqual([1, 3].map(i => whole.adds[i]![0]!.add))
    // Cut in any way, with the states after each, and by a device that does not have the topic and puts it in later
    for (const cuts of [[1, 1, 1, 1], [2], [3, 1]]) expect(recorded(inCuts(program, store.copy(), world, all, cuts, { ...setting, fresh: true }))).toEqual(recorded(whole))
    expect(recorded(run(program, world, all, store, { ...setting, each: true }))).toEqual(recorded(whole))
    const later = store.copy()
    const apart = settle(program, world, all, later, { ...setting, unseen: true })
    expect(apart.outcomes).toEqual(whole.outcomes)
    expect(apart.waiting).toEqual([])
    const after = new Map(apart.world)
    for (const [at, state] of apart.states.entries()) {
      if (state !== 'unseen') continue
      const name = apart.names[at]!, added = apart.adds.flat().filter(a => a.topic === at).map(a => a.add)
      const into = program.merge(setting, topicOf(setting, after, name), added, later)
      expect(into.waiting.map(i => added[i])).toEqual(whole.waiting.filter(w => whole.names[w.topic] === name).map(w => w.add))
      if (into.state !== null) after.set(name, into.state)
    }
    expect(rootsOf(after)).toBe(rootsOf(whole.world))
  })

  it('fills its memory: an instance starts afresh, and each fact has room', () => {
    const { store, world } = begin(program, people(50))
    // 32 MiB in company, and each keeps 5
    const all = facts(Array.from({ length: 40 }, (_, i) => i % 4 === 0 ? bad('judge', 'memory', 5) : pay('p1', 'p2', 1)))
    const whole = run(program, world, all, store)
    expect(whole.outcomes.every(o => o.code === 'accepted')).toBe(true)
    expect(recorded(inCuts(program, store.copy(), world, all, all.map(() => 1), { ...PUBLIC, fresh: true }))).toEqual(recorded(whole))
  })

  it('a fact that could need more than its share is refused, and the largest that is let in finds its room', () => {
    // 32 MiB in company: 2 for any fact, and 16 KiB for each row
    const { store, world } = begin(program, people(5_000)), most = 1_900
    const [fits, large] = [many('p', most), many('p', 2_000)]
    expect(program.bound(PUBLIC, facts([fits, large])).map(b => b === null)).toEqual([false, true])
    resetBatchCounters()
    program.forget()
    const all = facts([pay('p1', 'p2', 1), fits, large, pay('p1', 'p2', 1)])
    const whole = run(program, world, all, store)
    expect(whole.outcomes.map(o => o.code)).toEqual(['accepted', 'accepted', WORK_LIMIT, 'accepted'])
    expect(batchCounters.memoryBytes).toBeLessThan(LIMITS.memoryBytes)
    expect(recorded(inCuts(program, store.copy(), world, all, all.map(() => 1), { ...PUBLIC, fresh: true }))).toEqual(recorded(whole))
  })

  it('a short fact that changes thousands of rows has the work it needs, as long as its bound says so', async () => {
    const roomy = await load(WASM, { memoryBytes: 128 * 1024 * 1024 })
    const { store, world } = begin(roomy, people(10_000))
    const all = facts([pay('p1', 'p2', 1), many('p', 8_000), pay('p3', 'p4', 1)])
    const whole = run(roomy, world, all, store)
    expect(whole.outcomes.map(o => o.code)).toEqual(['accepted', 'accepted', 'accepted'])
    expect(recorded(inCuts(roomy, store.copy(), world, all, [1, 1, 1], { ...PUBLIC, fresh: true }))).toEqual(recorded(whole))
  }, 60_000)

  it('is refused if it is no such module', async () => {
    await expect(load(new Uint8Array([1, 2, 3]), {}, '01'.repeat(32))).rejects.toMatchObject({ code: 'BATCH_PROGRAM', fault: 'module' })
    await expect(load(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]), {}, '02'.repeat(32))).rejects.toMatchObject({ code: 'BATCH_PROGRAM', fault: 'module' })
  })
})

describe('a device that fails', () => {
  it('has no more memory below the maximum: no outcome', async () => {
    const { setFlagsFromString } = await import('node:v8')
    const roomy = await load(WASM, { memoryBytes: 256 * 1024 * 1024 })
    const { store, world } = begin(roomy, people(20))
    const all = facts([pay('p1', 'p2', 1), bad('judge', 'memory', 100), bad('judge', 'room', 100), bad('read', 'memory', 100)])
    expect(run(roomy, world, all, store).outcomes.map(o => o.code)).toEqual(all.map(() => 'accepted'))
    // The engine now gives no memory more than 64 MiB, whatever the module may have
    setFlagsFromString('--wasm-max-mem-pages=1024')
    try {
      for (const one of all.slice(1)) {
        roomy.forget()
        const error = thrown(() => run(roomy, world, [all[0]!, one], store))
        expect(error).toBeInstanceOf(HostFaultError)
      }
    } finally {
      setFlagsFromString('--wasm-max-mem-pages=65536')
    }
    roomy.forget()
    expect(run(roomy, world, all, store).outcomes.map(o => o.code)).toEqual(all.map(() => 'accepted'))
  })

  it('has no more stack: no outcome', () => {
    const { store, world } = begin(program, people(20))
    const attempt = (): string => {
      const { outcomes } = run(program, world, facts([pay('p1', 'p2', 1), bad('judge', 'deep', 900)]), store)
      return outcomes.map(o => o.code).join()
    }
    const right = attempt()
    const seen = new Set<string>()
    atTheEndOfTheStack(attempt, outcome => { seen.add(outcome) }, error => { seen.add(error instanceof HostFaultError ? 'fault' : error instanceof RangeError ? 'the host itself' : String(error)) })
    seen.delete('the host itself')
    expect([...seen].sort()).toEqual([right, 'fault'].sort())
  })

  it('cannot read its store: no outcome', () => {
    const { world } = begin(program, people(20))
    program.forget()
    const broken = new HostFaultError('storage')
    expect(thrown(() => run(program, world, facts([pay('p1', 'p2', 1)]), { node: () => { throw broken } }))).toBe(broken)
  })
})

describe('signatures', () => {
  const seed = id(9, 1), publicKey = mldsa65PublicKeyFromSeedSync(seed), signature = signMLDSA65Sync(seed, key('yes'))

  it('are checked by the host, with the key behind the id', () => {
    const { store, world } = begin(program, people(20)), by = store.meets(publicKey)
    const all = facts([signed(by, key('yes'), signature), signed(by, key('no'), signature)]), whole = run(program, world, all, store)
    expect(whole.bounds.map(b => b!.signers)).toEqual([[by], [by]])
    expect(whole.outcomes.map(o => o.code)).toEqual(['accepted', 'signature'])
    // The author's too, whom `bound` need not name
    expect(run(program, world, [{ ...fact(1, unnamed(by, key('yes'), signature)), author: by }], store).outcomes[0]!.code).toBe('accepted')
  })

  it('of somebody whose key is not here, or is another one, are no outcome', () => {
    const { store, world } = begin(program, people(20)), by = principalIdSync(publicKey), one = facts([signed(by, key('yes'), signature)])
    expect(thrown(() => run(program, world, one, store))).toBeInstanceOf(HostFaultError)
    store.keys.set(bytesToHex(by), mldsa65PublicKeyFromSeedSync(id(9, 2)))
    expect(thrown(() => run(program, world, one, store))).toBeInstanceOf(HostFaultError)
    store.meets(publicKey)
    expect(run(program, world, one, store).outcomes[0]!.code).toBe('accepted')
  })

  it('of somebody whom `bound` did not name are none, whether the key is here or not', async () => {
    const other = await load(WASM)
    const { store, world } = begin(other, people(20)), one = facts([unnamed(principalIdSync(publicKey), key('yes'), signature)])
    expect(run(other, world, one, store).outcomes[0]!.code).toBe('signature')
    store.meets(publicKey)
    other.forget()
    expect(run(other, world, one, store).outcomes[0]!.code).toBe('signature')
    expect(other.judge(PUBLIC, { topics: [], fact: one[0]!, evidence: encodeCanonicalCbor([]) }, store)).toMatchObject({ code: 'signature' })
  })
})

describe('a judge', () => {
  const contexts: [string, Setting][] = [
    ['public', PUBLIC], ['private', privately(PUBLIC, [1])], ['public, over four topics', over(4)], ['private, over four topics', privately(over(4), [1])],
  ]
  const none = encodeCanonicalCbor([])
  for (const [name, context] of contexts) {
    it(`comes to the outcome and the roots of each step, from its evidence alone (${name})`, () => {
      const { store, world: start } = begin(program, people(150), context)
      const all = facts([...mixed(30, 150, 41), bad('judge', 'trap'), give('p1', 'p2', 3), give('p3', 'p4', 5_000), spin(10, 10_000), ...mixed(5, 150, 42)])
      const { config, place } = context
      let world = start
      const whole = run(program, world, all, store, { ...context, trace: 'evidence' })
      all.forEach((fact, i) => {
        const trace = whole.traces![i]!
        const uses = whole.bounds[i]!.uses.map(u => u.name)
        const step: BatchStep = {
          fact, topics: uses.map(name => ({ name, ...(world.has(name) ? { root: world.get(name)!.root } : {}) })), evidence: trace.witness ?? none,
          ...(trace.keys === undefined ? {} : { editKeys: trace.keys }), ...(trace.editKeys === undefined ? {} : { committed: trace.editKeys }),
        }
        const after = settle(program, world, [fact], store, context).world
        expect(program.judge({ config, place }, step, store)).toEqual({ says: 'outcome', ...whole.outcomes[i]!, roots: uses.map(name => after.get(name)?.root ?? null) })
        world = after
      })
      expect(rootsOf(world)).toBe(rootsOf(whole.world))
    })
  }

  it('finds a wrong answer that was signed with the right code and roots', () => {
    const { store, world } = begin(program, people(150))
    for (const asked of [get(key('p1')), get(key('nobody'))]) {
      const one = fact(1, asked)
      const { outcomes: [told], traces, bounds } = run(program, world, [one], store, { ...PUBLIC, trace: 'evidence' })
      const topics = bounds[0]!.uses.map(({ name }) => ({ name, root: world.get(name)!.root }))
      const verdict = program.judge(PUBLIC, { topics, fact: one, evidence: traces![0]!.witness! }, store)
      const signed = { says: 'outcome', ...told!, roots: topics.map(t => t.root) }
      expect(verdict).toEqual(signed)
      expect(verdict).not.toEqual({ ...signed, answer: key('something else') })
      // Another program is told it too
      expect(readAnswer(verdictMessage(verdict))).toEqual({ kind: 'verdict', verdict: signed })
    }
  })

  it('says when evidence is none, shows too little, has other keys or is about other topics', () => {
    const context = privately(over(4), [1])
    const { store, world } = begin(program, people(150), context)
    const fact1 = fact(1, pay(peopleOf('t1', context, 1)[0]!, peopleOf('t2', context, 1)[0]!, 3))
    const { traces, bounds } = run(program, world, [fact1], store, { ...context, trace: 'evidence' })
    const [trace, topics] = [traces![0]!, bounds[0]!.uses.map(({ name }) => ({ name, root: world.get(name)!.root }))]
    const step = { topics, fact: fact1, evidence: trace.witness!, editKeys: trace.keys!, committed: trace.editKeys! }
    expect(program.judge(context, step, store).says).toBe('outcome')
    expect(program.judge(context, { ...step, evidence: key('?') }, store)).toEqual({ says: 'none' })
    expect(program.judge(context, { ...step, evidence: none }, store)).toEqual({ says: 'short' })
    expect(program.judge(context, { ...step, committed: id(8, 8) }, store)).toEqual({ says: 'none' })
    expect(program.judge(context, { ...step, topics: topics.slice(1) }, store)).toEqual({ says: 'none' })
    expect(program.judge(context, { ...step, topics: topics.toReversed() }, store)).toEqual({ says: 'none' })
  })

  describe('a program that comes with the question', () => {
    // The program of these tests knows the same way to be called, and misbehaves as it is told. What it says is nothing but bytes here
    const say = (...payloads: Uint8Array[]): Uint8Array => boundMessage(MODULE, PUBLIC, payloads.map(payload => ({ payload, seal: new Uint8Array(0) })))
    const MUCH = 50_000_000
    const codeOf = (home: BatchProgram, payload: Uint8Array): string => {
      const { world, store } = begin(home, people(5))
      return run(home, world, facts([payload]), store).outcomes[0]!.code
    }

    it('answers from the message alone, in an instance of its own each time', async () => {
      const { world, store } = begin(program, people(5)), before = batchCounters.instances
      const payloads = [asking(WASM, ABOUT, MUCH), asking(WASM, say(pay('p1', 'p2', 3)), MUCH), asking(WASM, ABOUT, MUCH)]
      const { outcomes } = run(program, world, facts(payloads), store)
      expect(outcomes.map(o => o.code)).toEqual(['accepted', 'accepted', 'accepted'])
      expect(readAnswer(outcomes[0]!.answer)).toEqual({ kind: 'about', about: program.about })
      expect(readAnswer(outcomes[1]!.answer)).toEqual({ kind: 'bounds', facts: program.bound(PUBLIC, [{ payload: pay('p1', 'p2', 3), seal: new Uint8Array(0) }]) })
      expect(outcomes[2]!.answer).toEqual(outcomes[0]!.answer)
      expect(batchCounters.instances - before).toBeGreaterThanOrEqual(3)
    })

    it('is taken in once for a call, however many ask it', () => {
      const { world, store } = begin(program, people(5)), before = { ...batchCounters }
      // Taking it in for each would be more than a batch may do
      const { outcomes } = run(program, world, facts(Array.from({ length: 60 }, () => asking(WASM, ABOUT, MUCH))), store)
      expect(new Set(outcomes.map(o => o.code))).toEqual(new Set(['accepted']))
      expect(batchCounters.alone - before.alone).toBe(0)
      expect(batchCounters.instances - before.instances).toBeLessThanOrEqual(61)
    })

    it('has no answer if it runs out, traps, says too much or nowhere, or is no program', async () => {
      const none = (message: Uint8Array, instructions = MUCH, bytes = WASM): void => { expect(codeOf(program, asking(bytes, message, instructions))).toBe('no_answer') }
      none(ABOUT, 10)
      for (const what of ['trap', 'spin', 'deep', 'outside', 'huge']) none(say(bad('bound', what)))
      none(ABOUT, MUCH, key('no program'))
      none(ABOUT, MUCH, WASM.slice(0, -1))
      // Its own rules, and not what a batch program may take: 16 MiB
      none(say(bad('bound', 'memory', 20)))
    })

    it('comes with its bytes and within what the fact may take, or the fact is refused', async () => {
      expect(codeOf(program, asking(WASM, ABOUT, MUCH, false))).toBe(WORK_LIMIT)
      expect(codeOf(program, asking(WASM, ABOUT, MUCH, true, 'c3'.repeat(32)))).toBe(WORK_LIMIT)
      const small = await load(WASM, { maxGuard: MUCH })
      // Alone it is twice as much
      expect(codeOf(small, asking(WASM, ABOUT, 2 * MUCH))).toBe('accepted')
      expect(codeOf(small, asking(WASM, ABOUT, 2 * MUCH + 1))).toBe(WORK_LIMIT)
    })

    it('says the same however the facts are cut, and to whoever judges the step, here or for another program', async () => {
      const { world, store } = begin(program, people(5)), OTHER = 'b2'.repeat(32), evidence = encodeCanonicalCbor([])
      const all = facts([asking(WASM, ABOUT, MUCH), pay('p1', 'p2', 1), asking(WASM, say(bad('bound', 'trap')), MUCH), asking(WASM, ABOUT, 10), asking(WASM, ABOUT, MUCH, true, 'c3'.repeat(32)), asking(WASM, ABOUT, MUCH)])
      const whole = run(program, world, all, store)
      expect(whole.outcomes.map(o => o.code)).toEqual(['accepted', 'accepted', 'no_answer', 'no_answer', WORK_LIMIT, 'accepted'])
      for (const cuts of [[1, 1, 1, 1, 1, 1], [2, 4], [5, 1]]) for (const fresh of [true, false]) {
        expect(recorded(inCuts(program, store.copy(), world, all, cuts, { ...PUBLIC, fresh }))).toEqual(recorded(whole))
      }
      const away = await load(WASM, {}, OTHER)
      store.programs.set(OTHER, away)
      for (const i of [0, 2, 3]) {
        const step = { topics: [], fact: all[i]!, evidence }
        expect(program.judge(PUBLIC, step, store)).toMatchObject(whole.outcomes[i]!)
        const [told] = run(program, world, declaring(facts([judged(hexToBytes(OTHER), judgeMessage(OTHER, PUBLIC, step))]), OTHER), store).outcomes
        expect(readAnswer(told!.answer)).toMatchObject({ kind: 'verdict', verdict: whole.outcomes[i]! })
      }
    })
  })

  describe('for another program', () => {
    const OTHER = 'b2'.repeat(32)
    async function between(limits: Parameters<typeof load>[1] = {}): Promise<(payload: Uint8Array, change?: (message: Uint8Array) => Uint8Array) => string> {
      const [home, away] = [await load(WASM, limits), await load(WASM, {}, OTHER)]
      const there = begin(away, people(50))
      const here = begin(home, people(5))
      here.store.programs.set(OTHER, away)
      return (payload, change = m => m) => {
        const asked = fact(1, payload)
        const trace = run(away, there.world, [asked], there.store, { ...PUBLIC, trace: 'evidence' }).traces![0]!
        const topics = away.bound(PUBLIC, [asked])[0]!.uses.map(({ name }) => ({ name, root: there.world.get(name)!.root }))
        const message = judgeMessage(OTHER, PUBLIC, { topics, fact: asked, evidence: trace.witness ?? encodeCanonicalCbor([]) })
        const [outcome] = run(home, here.world, declaring(facts([judged(hexToBytes(OTHER), change(message))]), OTHER), here.store).outcomes
        if (outcome!.code !== 'accepted') return outcome!.code
        const answer = readAnswer(outcome!.answer)
        if (answer.kind !== 'verdict') throw new Error(answer.kind)
        return answer.verdict.says === 'outcome' ? answer.verdict.code : answer.verdict.says
      }
    }

    it('gives its verdict, and that a step does not end by its own guard is one', async () => {
      const ask = await between()
      expect(ask(pay('p1', 'p2', 3))).toBe('accepted')
      expect(ask(pay('p1', 'p2', 3_000))).toBe('short')
      expect(ask(bad('judge', 'trap'))).toBe(WORK_LIMIT)
      expect(ask(spin(1_000, 20_000))).toBe(WORK_LIMIT)
    })

    it('gives none beyond the guard at home, for nonsense, or for a step of another module', async () => {
      const ask = await between({ judgeFuel: 1_000 })
      expect(ask(spin(1_000, 100))).toBe('accepted')
      expect(ask(spin(1_000_000, 100_000))).toBe('no_verdict')
      expect(ask(pay('p1', 'p2', 3), () => key('nonsense'))).toBe('no_verdict')
      expect(ask(pay('p1', 'p2', 3), m => judgeMessage(MODULE, PUBLIC, { topics: [], fact: fact(1, m), evidence: m }))).toBe('no_verdict')
      const garbage = judgeMessage(OTHER, PUBLIC, { topics: [], fact: fact(1, bad('judge', 'garbage')), evidence: encodeCanonicalCbor([]) })
      expect(ask(pay('p1', 'p2', 3), () => garbage)).toBe(WORK_LIMIT)
    })

    it('gives none on a step that needed a verdict itself', async () => {
      const [home, away] = [await load(WASM), await load(WASM, {}, OTHER)]
      const there = begin(away, people(5))
      const here = begin(home, people(5))
      there.store.programs.set(MODULE, home)
      here.store.programs.set(OTHER, away)
      const inner = judgeMessage(MODULE, PUBLIC, { topics: [], fact: fact(1, key('x')), evidence: encodeCanonicalCbor([]) })
      const [asked] = declaring([fact(2, judged(hexToBytes(MODULE), inner))], MODULE) as [BatchFact]
      const step = { topics: [], fact: asked, evidence: encodeCanonicalCbor([]) }
      expect(run(away, there.world, [asked], there.store).outcomes[0]!.code).toBe('accepted')
      expect(away.judge(PUBLIC, step, there.store)).toMatchObject({ says: 'outcome', code: 'accepted' })
      const [outcome] = run(home, here.world, declaring(facts([judged(hexToBytes(OTHER), judgeMessage(OTHER, PUBLIC, step))]), OTHER), here.store).outcomes
      expect(outcome!.code === 'accepted' ? readAnswer(outcome!.answer) : outcome!.code).toBe('no_verdict')
    })

    it('is asked for so many verdicts at most, also for those that this device has already', async () => {
      const [home, away] = [await load(WASM), await load(WASM, {}, OTHER)]
      const { store, world } = begin(home, people(5))
      store.programs.set(OTHER, away)
      const ask = (n: number): Uint8Array => judged(hexToBytes(OTHER), judgeMessage(OTHER, PUBLIC, { topics: [], fact: fact(1, key(`x${n}`)), evidence: encodeCanonicalCbor([]) }))
      // Each of these asks for one. Together they are more than a batch may ask for
      const all = declaring(facts(Array.from({ length: 30 }, (_, i) => ask(i % 20))), OTHER)
      const whole = run(home, world, all, store)
      expect(whole.outcomes.map(o => o.code)).toEqual(all.map(() => 'accepted'))
      expect(recorded(inCuts(home, store.copy(), world, all, all.map(() => 1), { ...PUBLIC, fresh: true }))).toEqual(recorded(whole))
    })

    it('is asked only by a fact that declares it, however the facts are cut', async () => {
      const [home, away] = [await load(WASM), await load(WASM, {}, OTHER)]
      const { store, world } = begin(home, people(5))
      store.programs.set(OTHER, away)
      const ask = (module: string): Uint8Array => judged(hexToBytes(module), judgeMessage(module, PUBLIC, { topics: [], fact: fact(1, key('x')), evidence: encodeCanonicalCbor([]) }))
      // The same payload with and without. Nobody has the module `NOBODY`, and nobody is asked for it
      const NOBODY = 'c3'.repeat(32), all = facts([ask(OTHER), ask(OTHER), ask(NOBODY), ask(OTHER), ask(OTHER)]).map((f, i) => i === 1 || i === 4 ? declaring([f], NOBODY, OTHER)[0]! : f)
      const codes = ['no_verdict', 'accepted', 'no_verdict', 'no_verdict', 'accepted'], whole = run(home, world, all, store)
      expect(whole.outcomes.map(o => o.code)).toEqual(codes)
      for (const cuts of [[1, 1, 1, 1, 1], [2, 3], [1, 4], [4, 1], [3, 2]]) for (const fresh of [true, false]) {
        expect(recorded(inCuts(home, store.copy(), world, all, cuts, { ...PUBLIC, fresh }))).toEqual(recorded(whole))
      }
      // The log's own judge finds the same
      const evidence = encodeCanonicalCbor([])
      expect(all.map(f => (home.judge(PUBLIC, { topics: [], fact: f, evidence }, store) as { code?: string }).code)).toEqual(codes)
    })

    it('is heard only by a fact that names all whose signatures the step holds', async () => {
      const [home, away] = [await load(WASM), await load(WASM, {}, OTHER)], seed = id(9, 1), signature = signMLDSA65Sync(seed, key('yes'))
      const { store, world } = begin(home, people(5)), by = store.meets(mldsa65PublicKeyFromSeedSync(seed)), evidence = encodeCanonicalCbor([])
      store.programs.set(OTHER, away)
      const step = judgeMessage(OTHER, PUBLIC, { topics: [], fact: fact(1, signed(by, key('yes'), signature)), evidence })
      // Never that the signature is wrong: its own log knew better, and would be convicted
      const all = declaring(facts([judged(hexToBytes(OTHER), step, 'p1'), judged(hexToBytes(OTHER), step, 'p1', by), judged(hexToBytes(OTHER), step, 'p1'), judged(hexToBytes(OTHER), step, 'p1', id(9, 7))]), OTHER)
      const codes = ['no_verdict', 'accepted', 'no_verdict', 'no_verdict'], whole = run(home, world, all, store)
      expect(whole.outcomes.map(o => o.code)).toEqual(codes)
      expect(readAnswer(whole.outcomes[1]!.answer)).toMatchObject({ verdict: { code: 'accepted' } })
      for (const cuts of [[1, 1, 1, 1], [2, 2], [1, 3]]) for (const fresh of [true, false]) expect(recorded(inCuts(home, store.copy(), world, all, cuts, { ...PUBLIC, fresh }))).toEqual(recorded(whole))
    })

    it('is none if its content is no program', async () => {
      const home = await load(WASM), { store, world } = begin(home, people(5))
      const all = declaring(facts([judged(hexToBytes(OTHER), judgeMessage(OTHER, PUBLIC, { topics: [], fact: fact(1, key('x')), evidence: key('x') }))]), OTHER)
      expect(run(home, world, all, { node: (part, topic) => store.node(part, topic), program: () => null }).outcomes.map(o => o.code)).toEqual(['no_verdict'])
    })

    it('is waited for while it is not loaded', async () => {
      const home = await load(WASM)
      const { store, world } = begin(home, people(5))
      const all = declaring(facts([judged(hexToBytes(OTHER), judgeMessage(OTHER, PUBLIC, { topics: [], fact: fact(1, key('x')), evidence: key('x') }))]), OTHER)
      expect(thrown(() => run(home, world, all, store))).toMatchObject({ code: 'MISSING_DEPENDENCY', nodes: [OTHER] })
      expect(thrown(() => run(home, world, all, { node: (part, topic) => store.node(part, topic) }))).toBeInstanceOf(HostFaultError)
    })
  })
})

