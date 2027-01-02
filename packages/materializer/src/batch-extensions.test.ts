import { readFileSync } from 'node:fs'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, type CborMapKey, type CborValue } from '@chronolog/canonical'
import type { Given } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { withAsks } from './batch-below.js'
import { WORK_LIMIT } from './batch-types.js'
import { factMessages, judgeMessage } from './batch-messages.js'
import { loadBatchProgram, type BatchFact, type BatchProgram, type BatchStep, type BatchTrace } from './batch-program.js'
import { aboveOf, all, cbor, declares, declaring, fact, judged, key, load, MODULE, NOW, PUBLIC, run, set, settle, Store, type World } from './batch-program.test-support.js'

const WASM = new Uint8Array(readFileSync(new URL('./fixtures/batch-program/program.wasm', import.meta.url)))

/** Minimal deterministic Wasm `call(ptr, len) -> (ptr << 32 | len)` checker returning a 1-byte verdict `[byte]`, after so many rounds of a loop (a signed LEB128). */
function tinyCheckerWasm(verdictByte: number, rounds: readonly number[] = [1]): Uint8Array {
  const sec = (id: number, body: number[]): number[] => [id, body.length, ...body]
  const str = (s: string): number[] => [s.length, ...[...s].map(c => c.charCodeAt(0))]
  const allocBody = [0x00, 0x41, 0x10, 0x0b]
  const loop = [0x03, 0x40, 0x20, 0x02, 0x41, 0x01, 0x6a, 0x22, 0x02, 0x41, ...rounds, 0x48, 0x0d, 0x00, 0x0b]
  const callBody = [0x01, 0x01, 0x7f, ...loop, 0x41, 0x00, 0x41, verdictByte & 0x7f, 0x3a, 0x00, 0x00, 0x42, 0x01, 0x0b]
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7e]),
    ...sec(3, [2, 0, 1]),
    ...sec(5, [1, 1, 1, 1]),
    ...sec(7, [3, ...str('memory'), 2, 0, ...str('alloc'), 0, 0, ...str('call'), 0, 1]),
    ...sec(10, [2, allocBody.length, ...allocBody, callBody.length, ...callBody]),
  ])
}

/** A least batch program below another one: it answers `about`, `bound` and `run`, and with `over` says each time that its topic is over. */
function tinyChildWasm(over: boolean): Uint8Array {
  const cborAnswer = (map: ReadonlyMap<string, CborValue>): Uint8Array => encodeCanonicalCbor(map)
  const about = cborAnswer(new Map<string, CborValue>([['kind', 'about'], ['interfaces', []], ['adopts', []], ['functions', ['run']]]))
  const bound = cborAnswer(new Map<string, CborValue>([['kind', 'bound'], ['fuel', 50n], ['uses', [['', 'write']]], ['signers', []]]))
  const judged = cborAnswer(new Map<string, CborValue>([['kind', 'judged'], ['code', 'accepted'], ['stage', 'done'], ['answer', new Uint8Array()], ...over ? [['over', true] as [string, CborValue]] : []]))
  // Build a tiny Wasm batch module dispatching on message `kind` length (about=5, bound=5 -> check char 0 'a'/'b'/'r')
  const memInit = new Uint8Array(512)
  const putBlob = (at: number, bytes: Uint8Array): [number, number] => { memInit.set(bytes, at); return [at, bytes.length] }
  const [aPtr, aLen] = putBlob(0, about), [bPtr, bLen] = putBlob(128, bound), [jPtr, jLen] = putBlob(256, judged)
  const encodeUleb = (n: number): number[] => { const out: number[] = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; out.push(b) } while (n); return out }
  const encodeSleb = (n: number): number[] => { const out: number[] = []; let more = true; while (more) { let b = n & 0x7f; n >>= 7; if ((n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0)) more = false; else b |= 0x80; out.push(b) } return out }
  const sec = (id: number, body: number[]): number[] => [id, ...encodeUleb(body.length), ...body]
  const str = (s: string): number[] => [s.length, ...[...s].map(c => c.charCodeAt(0))]
  // In `call(ptr, len)`: scan for `"kind"` followed by 1-byte CBOR text header + first char ('a'=97, 'b'=98, else 'r')
  // Since canonical CBOR sorts keys by length first:
  // - `about` has 1 field: 0xa1 0x64 "kind" 0x65 "about" -> byte 7 is 'a' (97)
  // - `bound` has 5 fields (kind, place, config, payload, seal): "kind" is shortest (len 4) -> byte 7 is 'b' (98)
  // - `run` has 4+ fields: "kind" is shortest (len 4) -> byte 7 is 'r' (114)
  const retI64 = (p: number, l: number): number[] => {
    let v = (BigInt(p) << 32n) | BigInt(l)
    const out: number[] = [0x42]
    for (;;) {
      const b = Number(v & 0x7fn)
      v >>= 7n
      if (v === 0n && (b & 0x40) === 0) { out.push(b); break }
      out.push(b | 0x80)
    }
    return out
  }
  const callBody = [
    0x00, // 0 locals
    // Check key 0: `about` is 0xa1 0x64 "kind" 0x65 "about" (byte 1 = 0x64, byte 2 = 'k'=107, byte 7 = 'a'=97)
    // `bound` is 0xa5 0x64 "kind" 0x65 "bound" (byte 1 = 0x64, byte 2 = 'k'=107, byte 7 = 'b'=98)
    // `run` starts with "fact" (byte 2 = 'f'=102) -> falls through to judged (over: true)
    0x20, 0x00, 0x2d, 0x00, 0x02, 0x41, ...encodeSleb(107), 0x46, 0x04, 0x40,
      0x20, 0x00, 0x2d, 0x00, 0x07, 0x41, ...encodeSleb(97), 0x46, 0x04, 0x40, ...retI64(aPtr, aLen), 0x0f, 0x0b,
      ...retI64(bPtr, bLen), 0x0f,
    0x0b,
    ...retI64(jPtr, jLen), 0x0b,
  ]
  const allocBody = [0x00, 0x41, ...encodeSleb(1024), 0x0b]
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7e]),
    ...sec(3, [2, 0, 1]),
    ...sec(5, [1, 1, 1, 1]),
    ...sec(7, [3, ...str('memory'), 2, 0, ...str('alloc'), 0, 0, ...str('call'), 0, 1]),
    ...sec(10, [2, ...encodeUleb(allocBody.length), ...allocBody, ...encodeUleb(callBody.length), ...callBody]),
    ...sec(11, [1, 0, 0x41, 0, 0x0b, ...encodeUleb(memInit.length), ...memInit]),
  ])
}

/** A step as its evidence shows it. */
const stepOf = (names: readonly string[], before: World, one: BatchFact, trace: BatchTrace, whole = (name: string): string => name): BatchStep => ({
  topics: names.map(name => { const root = before.get(whole(name))?.root; return { name, ...(root === undefined ? {} : { root }) } }), fact: one, evidence: trace.witness!,
})
/** The part of `one` that the program at `at` did. */
function layerOf(above: BatchProgram, before: World, one: BatchFact, at: string, store: Store): BatchStep {
  const { traces, bounds } = run(above, before, [one], store, { ...PUBLIC, trace: 'evidence', traceAt: at, neighbours: true, each: true }), trace = traces![0]!
  const { input } = bounds[0]!.asks!.find(ask => ask.topic === at)!
  return { ...stepOf(trace.topics!, before, { ...one, payload: input, seal: new Uint8Array() }, trace, name => name === '' ? at : `${at}/${name}`), given: trace.given! }
}

describe('whether the entry declares some content (`declared`)', () => {
  const HASH = 'd7'.repeat(32), OTHER = 'd8'.repeat(32), asks = declares(hexToBytes(HASH))
  const NO_EVIDENCE = encodeCanonicalCbor([])

  it('is answered from the list of the fact, and nobody looks for the content', async () => {
    const program = await load(WASM), payloads = [fact(1, asks), ...declaring([fact(2, asks)], OTHER), ...declaring([fact(3, asks)], OTHER, HASH)]
    // This store can't say of any content whether it is there
    const { outcomes } = run(program, new Map(), payloads, new Store())
    expect(outcomes.map(o => o.code)).toEqual(['undeclared', 'undeclared', 'accepted'])
    expect(payloads.map(one => program.judge(PUBLIC, { topics: [], fact: one, evidence: NO_EVIDENCE }, new Store()))).toMatchObject(outcomes)
  })

  it('is the same for a program below, which hears of the whole entry', async () => {
    const ABOVE = 'b1'.repeat(32), [above, child] = await Promise.all([load(aboveOf(WASM), {}, ABOVE), load(WASM)]), store = new Store()
    store.programs.set(ABOVE, above)
    store.programs.set(MODULE, child)
    const outcome = (...content: string[]) => run(above, new Map(), declaring([fact(1, all('top', {}, cbor({
      topic: 'deal/1', program: hexToBytes(MODULE), fuel: 20_000, input: asks, uses: [['t0', 'write']], begins: { config: PUBLIC.config, notice: 0 },
    })))], ABOVE, MODULE, ...content), store).outcomes[0]!
    expect(outcome(HASH).code).toBe('accepted')
    expect(outcome()).toMatchObject({ code: 'undeclared', at: 'deal/1' })
  })

  it('goes by the list of the step in a verdict for another log, whatever the asking fact declares', async () => {
    const AWAY = 'b2'.repeat(32), [home, away] = await Promise.all([load(WASM), load(WASM, {}, AWAY)]), store = new Store()
    store.programs.set(AWAY, away)
    const hears = (one: BatchFact, ...declared: string[]): unknown => {
      const message = judgeMessage(AWAY, PUBLIC, { topics: [], fact: one, evidence: NO_EVIDENCE })
      const { code, answer } = run(home, new Map(), declaring([fact(9, judged(hexToBytes(AWAY), message))], AWAY, ...declared), store).outcomes[0]!
      return code === 'accepted' ? (decodeCanonicalCbor(answer, DEFAULT_DECODE_LIMITS) as ReadonlyMap<CborMapKey, CborValue>).get('code') : code
    }
    const [listed, unlisted] = [declaring([fact(1, asks)], HASH)[0]!, declaring([fact(1, asks)], OTHER)[0]!]
    expect([hears(listed), hears(listed, HASH)]).toEqual(['accepted', 'accepted'])
    expect([hears(unlisted), hears(unlisted, HASH)]).toEqual(['undeclared', 'undeclared'])
    // A message that leaves the list out says nothing, and a no could convict somebody
    expect([hears(fact(1, asks)), hears(fact(1, asks), HASH)]).toEqual(['no_verdict', 'no_verdict'])
  })
})

describe('batch program extensions (C10 spends, C11 over, C5 laws & tested, GivenZk)', () => {
  it('C10: marks a beginning child topic use as spends: true', () => {
    const bound = withAsks({
      fuel: 100,
      uses: [{ name: 'top', how: 'write' }],
      signers: [],
      asks: [{
        topic: 'deal/1',
        program: MODULE,
        fuel: 50,
        input: new Uint8Array(),
        uses: [{ name: '', how: 'write', spends: true }],
        signers: [],
        begins: { config: new Uint8Array(), notice: 0 },
      }],
    }, ['deal/*'], undefined)
    expect(bound.uses.find(u => u.name === 'deal/1')).toEqual({ name: 'deal/1', how: 'write', spends: true, turn: 1 })
  })

  it('GivenZk: preserves verified zk-shown summary in batch-messages shownOf CBOR', () => {
    const msgs = factMessages(MODULE, PUBLIC)
    const given: Given = {
      of: ['self', 'balances'],
      root: new Uint8Array(32).fill(1),
      by: null,
      rows: [],
      zk: {
        verifier: 'zk-shown',
        shape: 'balance',
        anchorPath: ['export', 'balances'],
        depth: 8,
        listRoot: new Uint8Array(32).fill(2),
        mark: new Uint8Array(32).fill(3),
        scope: new Uint8Array(32).fill(4),
        cohortsMask: 7n,
        forbiddenCohortsMask: 8n,
        validAtMinute: 42,
        secretBeforeMinute: 40,
        memberSinceMaxMinute: 0xffff_ffff,
        least: 500n,
        msgKind: 0,
        to: 0,
        purpose: new Uint8Array(32).fill(5),
        taken: ['topic', 'once'],
      },
    }
    const encoded = msgs.run({ id: new Uint8Array(32), atMs: NOW, payload: new Uint8Array(), seal: new Uint8Array(), shown: [given] })
    const decoded = decodeCanonicalCbor(encoded, DEFAULT_DECODE_LIMITS) as ReadonlyMap<CborMapKey, CborValue>
    const factMap = decoded.get('fact') as ReadonlyMap<CborMapKey, CborValue>
    const shownArr = factMap.get('shown') as readonly (ReadonlyMap<CborMapKey, CborValue>)[]
    expect(shownArr).toHaveLength(1)
    expect(shownArr[0]!.get('of')).toEqual(['self', 'balances'])
    const zk = shownArr[0]!.get('zk') as ReadonlyMap<CborMapKey, CborValue>
    expect(zk.get('verifier')).toBe('zk-shown')
    expect(zk.get('shape')).toBe('balance')
    expect(zk.get('least')).toBe(500n)
    expect(zk.get('cohortsMask')).toBe(7n)
    expect(zk.get('forbiddenCohortsMask')).toBe(8n)
    expect(zk.get('depth')).toBe(8n)
    expect([zk.get('validAtMinute'), zk.get('secretBeforeMinute'), zk.get('memberSinceMaxMinute')]).toEqual([42n, 40n, 0xffff_ffffn])
    expect(bytesToHex(zk.get('mark') as Uint8Array)).toBe('03'.repeat(32))
  })

  it('C5 parts 2 & 3: enforces proved laws (and conviction) on child topics and runs tested laws only when unproved', async () => {
    const ABOVE = 'b1'.repeat(32), CHILD = MODULE
    const LAW_A = 'aa'.repeat(32), PASS_MOD = 'cc'.repeat(32), FAIL_MOD = 'dd'.repeat(32)
    const [above, child] = await Promise.all([load(aboveOf(WASM), {}, ABOVE), load(WASM, {}, CHILD)])
    const passBytes = tinyCheckerWasm(1), failBytes = tinyCheckerWasm(0)
    const shown = new Set<string>()
    const store = Object.assign(new Store(), {
      lawShown: (p: string, l: string) => shown.has(`${p}:${l}`),
      blob: (h: string) => (h === PASS_MOD ? passBytes : h === FAIL_MOD ? failBytes : null),
    })
    store.programs.set(ABOVE, above)
    store.programs.set(CHILD, child)
    const host = store

    const hello = set(key('hello'), key('world'))
    const askChild = (topic: string, begins?: Record<string, unknown>): CborValue => cbor({
      topic,
      program: hexToBytes(CHILD),
      fuel: 20_000,
      input: hello,
      uses: [['t0', 'write']],
      ...(begins === undefined ? {} : { begins: { config: PUBLIC.config, notice: 0, ...begins } }),
    })

    // 1. Proved law (`laws: [LAW_A]`) refused when unshown
    const beginProved = all('top', {}, askChild('deal/1', { laws: [hexToBytes(LAW_A)] }))
    const f1 = declaring([fact(1, beginProved, NOW)], ABOVE, CHILD)[0]!
    expect(run(above, new Map(), [f1], host).outcomes[0]).toMatchObject({ code: 'program:unshown', at: 'deal/1' })

    // Admit (CHILD, LAW_A): now begins and runs!
    shown.add(`${CHILD}:${LAW_A}`)
    const s1 = settle(above, new Map(), [f1], host)
    expect(s1.outcomes[0]!.code).toBe('accepted')

    // Convict (CHILD, LAW_A): subsequent call immediately refused with program:unshown
    shown.delete(`${CHILD}:${LAW_A}`)
    const callAgain = declaring([fact(2, all('top', {}, askChild('deal/1')), NOW + 1)], ABOVE, CHILD)[0]!
    expect(run(above, s1.world, [callAgain], host).outcomes[0]).toMatchObject({ code: 'program:unshown', at: 'deal/1' })

    // 2. Tested law (`tested: [{ law: LAW_A, module: FAIL_MOD }]`):
    //    - When unproved, runs FAIL_MOD and refuses with `program:law_failed`
    const beginFailTested = declaring([fact(3, all('top', {}, askChild('deal/2', { tested: [{ law: hexToBytes(LAW_A), module: hexToBytes(FAIL_MOD) }] })), NOW + 2)], ABOVE, CHILD, FAIL_MOD)[0]!
    expect(run(above, new Map(), [beginFailTested], host).outcomes[0]).toMatchObject({ code: 'program:law_failed', at: 'deal/2' })

    //    - When unproved with PASS_MOD, passes runtime check!
    const beginPassTested = declaring([fact(4, all('top', {}, askChild('deal/3', { tested: [{ law: hexToBytes(LAW_A), module: hexToBytes(PASS_MOD) }] })), NOW + 3)], ABOVE, CHILD, PASS_MOD)[0]!
    expect(run(above, new Map(), [beginPassTested], host).outcomes[0]!.code).toBe('accepted')

    //    - When proved (`shown.add(CHILD:LAW_A)`), SKIPS runtime test completely (even with FAIL_MOD not declared!)
    shown.add(`${CHILD}:${LAW_A}`)
    const beginSkipped = declaring([fact(5, all('top', {}, askChild('deal/4', { tested: [{ law: hexToBytes(LAW_A), module: hexToBytes(FAIL_MOD) }] })), NOW + 4)], ABOVE, CHILD)[0]!
    expect(run(above, new Map(), [beginSkipped], host).outcomes[0]!.code).toBe('accepted')
  })

  it('C11: reclaims a child topic row completely when the child returns over: true on an empty topic', async () => {
    const ABOVE = 'b1'.repeat(32), OVER_CHILD = 'ee'.repeat(32)
    const [above, overChild] = await Promise.all([load(aboveOf(WASM), {}, ABOVE), loadBatchProgram(OVER_CHILD, tinyChildWasm(true), { maxGuard: 2 ** 30, memoryBytes: 16 * 1024 * 1024, judgeFuel: 200_000 })])
    const store = new Store()
    store.programs.set(ABOVE, above)
    store.programs.set(OVER_CHILD, overChild)
    const beginPayload = all('top', {}, cbor({
      topic: 'deal/over', program: hexToBytes(OVER_CHILD), fuel: 5_000, input: new Uint8Array(), uses: [['', 'write']],
      begins: { config: PUBLIC.config, notice: 0 },
    }))
    const f = declaring([fact(1, beginPayload, NOW)], ABOVE, OVER_CHILD)[0]!
    const res = settle(above, new Map(), [f], store)
    expect(res.outcomes[0]!.code).toBe('accepted')
    // Because the child returned `over: true` on an empty topic, the runner reclaimed the entire topic row!
    expect(res.world.get('deal/over')).toBeUndefined()

    // Judged by itself, in a topic that had begun before, the child comes to the same: its row is gone
    const quiet = await loadBatchProgram(OVER_CHILD, tinyChildWasm(false), { maxGuard: 2 ** 30, memoryBytes: 8 * 1024 * 1024, judgeFuel: 200_000 })
    store.programs.set(OVER_CHILD, quiet)
    const begun = settle(above, new Map(), [f], store)
    expect(begun.world.get('deal/over')).toBeDefined()
    store.programs.set(OVER_CHILD, overChild)
    const call = declaring([fact(2, all('top', {}, cbor({ topic: 'deal/over', program: hexToBytes(OVER_CHILD), fuel: 5_000, input: new Uint8Array(), uses: [['', 'write']] })), NOW + 1)], ABOVE, OVER_CHILD)[0]!
    const ended = run(above, begun.world, [call], store)
    expect(ended.outcomes[0]!.code).toBe('accepted')
    expect(ended.world.get('deal/over')).toBeUndefined()
    expect(overChild.judge(PUBLIC, layerOf(above, begun.world, call, 'deal/over', store), store)).toMatchObject({ says: 'outcome', code: 'accepted', roots: [null] })
  })

  it('judges a step by the laws of its own log, and gives no verdict of another log that depends on them', async () => {
    const ABOVE = 'b1'.repeat(32), CHILD = MODULE, LAW = 'aa'.repeat(32), FAILS = 'dd'.repeat(32)
    const [above, child] = await Promise.all([load(aboveOf(WASM), {}, ABOVE), load(WASM, {}, CHILD)])
    const shown = new Set([`${CHILD}:${LAW}`]), failing = tinyCheckerWasm(0)
    const store = Object.assign(new Store(), {
      lawShown: (p: string, l: string) => shown.has(`${p}:${l}`),
      blob: (hash: string) => hash === FAILS ? failing : null,
    })
    store.programs.set(ABOVE, above)
    store.programs.set(CHILD, child)
    const asks = (n: number, topic: string, begins?: Record<string, CborValue>) => declaring([fact(n, all('top', {}, cbor({
      topic, program: hexToBytes(CHILD), fuel: 20_000, input: set(key('hello'), key('world')), uses: [['t0', 'write']],
      ...(begins === undefined ? {} : { begins: { config: PUBLIC.config, notice: 0, ...begins } }),
    })), NOW + n)], ABOVE, CHILD, FAILS)[0]!

    const proved = asks(1, 'deal/1', { laws: [hexToBytes(LAW)] })
    const ran = run(above, new Map(), [proved], store, { ...PUBLIC, trace: 'evidence', neighbours: true, each: true })
    expect(ran.outcomes[0]!.code).toBe('accepted')
    const step = stepOf(ran.bounds[0]!.uses.map(use => use.name), new Map(), proved, ran.traces![0]!)
    expect(above.judge(PUBLIC, step, store)).toMatchObject({ code: 'accepted' })
    // Whatever is shown here, it says nothing of the log that took the step
    expect(above.verdict(judgeMessage(ABOVE, PUBLIC, step), store)).toBeNull()
    shown.clear()
    expect(above.verdict(judgeMessage(ABOVE, PUBLIC, step), store)).toBeNull()

    // The laws that a topic is tested for count also where the child's part alone is judged
    shown.add(`${CHILD}:${LAW}`)
    const begun = settle(above, new Map(), [asks(2, 'deal/2', { tested: [{ law: hexToBytes(LAW), module: hexToBytes(FAILS) }] } as unknown as Record<string, CborValue>)], store)
    expect(begun.outcomes[0]!.code).toBe('accepted')
    const layer = layerOf(above, begun.world, asks(3, 'deal/2'), 'deal/2', store)
    expect(child.judge(PUBLIC, layer, store)).toMatchObject({ code: 'accepted' })
    shown.clear()
    expect(child.judge(PUBLIC, layer, store)).toMatchObject({ code: 'program:law_failed' })
  })

  it('charges a topic for what the checker of its tested law computes, and refuses what its fuel does not reach for', async () => {
    // Names that no other test here gives to other bytes: what is compiled is kept by its name
    const ABOVE = 'b1'.repeat(32), CHILD = MODULE, QUICK = 'c1'.repeat(32), SLOW = 'c2'.repeat(32), ENDLESS = 'c3'.repeat(32)
    const [above, child] = await Promise.all([load(aboveOf(WASM), {}, ABOVE), load(WASM, {}, CHILD)])
    // One round, 1,000,000 and 2^31 - 1: the last takes more than any ask here gives
    const checkers = new Map([[QUICK, tinyCheckerWasm(1)], [SLOW, tinyCheckerWasm(1, [0xc0, 0x84, 0x3d])], [ENDLESS, tinyCheckerWasm(1, [0xff, 0xff, 0xff, 0xff, 0x07])]])
    const store = Object.assign(new Store(), { blob: (hash: string) => checkers.get(hash) ?? null })
    store.programs.set(ABOVE, above)
    store.programs.set(CHILD, child)
    const outcome = (module: string) => run(above, new Map(), declaring([fact(1, all('top', {}, cbor({
      topic: 'deal/1', program: hexToBytes(CHILD), fuel: 20_000, input: set(key('hello'), key('world')), uses: [['t0', 'write']],
      begins: { config: PUBLIC.config, notice: 0, tested: [{ module: hexToBytes(module) }] },
    })), NOW)], ABOVE, CHILD, module), store).outcomes[0]!
    const quick = outcome(QUICK), slow = outcome(SLOW)
    expect([quick.code, slow.code]).toEqual(['accepted', 'accepted'])
    // At least one instruction a round, 10,000 of them for one of fuel
    expect(slow.fuel - quick.fuel).toBeGreaterThanOrEqual(100)
    expect(outcome(SLOW)).toEqual(slow)
    expect(outcome(ENDLESS)).toMatchObject({ code: WORK_LIMIT, at: 'deal/1' })
  })

  it('holds a program that begins with the one above to its laws', async () => {
    const ABOVE = 'b1'.repeat(32), CHILD = MODULE, LAW = 'aa'.repeat(32), FAILS = 'dd'.repeat(32)
    const [above, child] = await Promise.all([load(aboveOf(WASM), {}, ABOVE), load(WASM, {}, CHILD)])
    const shown = new Set<string>(), failing = tinyCheckerWasm(0)
    const store = Object.assign(new Store(), {
      lawShown: (p: string, l: string) => shown.has(`${p}:${l}`),
      blob: (hash: string) => hash === FAILS ? failing : null,
    })
    store.programs.set(ABOVE, above)
    store.programs.set(CHILD, child)
    const begins = (topic: string, more: Record<string, unknown>) => ({ topic, program: hexToBytes(CHILD), config: PUBLIC.config, notice: 0, genesis: encodeCanonicalCbor([]), ...more })
    const started = above.start(PUBLIC, encodeCanonicalCbor(cbor({ begins: [
      begins('deal/1', { laws: [hexToBytes(LAW)] }), begins('deal/2', { tested: [{ law: hexToBytes(LAW), module: hexToBytes(FAILS) }] }),
    ] })), store)
    if ('refused' in started) return expect.fail(started.refused)
    store.keep(started.nodes, started.topics.map(t => t.state.top.hash))
    const world: World = new Map(started.topics.map(t => [t.name, t.state]))
    const outcome = (topic: string) => run(above, world, declaring([fact(1, all('top', {}, cbor({
      topic, program: hexToBytes(CHILD), fuel: 20_000, input: set(key('hello'), key('world')), uses: [['t0', 'write']],
    })), NOW)], ABOVE, CHILD, FAILS), store).outcomes[0]!
    expect(outcome('deal/1')).toMatchObject({ code: 'program:unshown', at: 'deal/1' })
    expect(outcome('deal/2')).toMatchObject({ code: 'program:law_failed', at: 'deal/2' })
    shown.add(`${CHILD}:${LAW}`)
    expect([outcome('deal/1').code, outcome('deal/2').code]).toEqual(['accepted', 'accepted'])
  })
})
