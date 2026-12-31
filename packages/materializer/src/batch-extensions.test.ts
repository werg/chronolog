import { readFileSync } from 'node:fs'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, type CborMapKey, type CborValue } from '@chronolog/canonical'
import type { Given } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { withAsks } from './batch-below.js'
import { factMessages } from './batch-messages.js'
import { loadBatchProgram } from './batch-program.js'
import { aboveOf, all, cbor, declaring, fact, key, load, MODULE, NOW, PUBLIC, run, set, settle, Store } from './batch-program.test-support.js'

const WASM = new Uint8Array(readFileSync(new URL('./fixtures/batch-program/program.wasm', import.meta.url)))

/** Minimal deterministic Wasm `call(ptr, len) -> (ptr << 32 | len)` checker returning a 1-byte verdict `[byte]`. */
function tinyCheckerWasm(verdictByte: number): Uint8Array {
  const sec = (id: number, body: number[]): number[] => [id, body.length, ...body]
  const str = (s: string): number[] => [s.length, ...[...s].map(c => c.charCodeAt(0))]
  const allocBody = [0x00, 0x41, 0x10, 0x0b]
  const callBody = [0x00, 0x41, 0x00, 0x41, verdictByte & 0x7f, 0x3a, 0x00, 0x00, 0x42, 0x01, 0x0b]
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7e]),
    ...sec(3, [2, 0, 1]),
    ...sec(5, [1, 1, 1, 1]),
    ...sec(7, [3, ...str('memory'), 2, 0, ...str('alloc'), 0, 0, ...str('call'), 0, 1]),
    ...sec(10, [2, allocBody.length, ...allocBody, callBody.length, ...callBody]),
  ])
}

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
        validAtMinute: 42,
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
    expect(zk.get('depth')).toBe(8n)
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
    // Minimal child batch program answering `about`, `bound`, `run` with `over: true`
    const cborAnswer = (map: ReadonlyMap<string, CborValue>): Uint8Array => encodeCanonicalCbor(map)
    const about = cborAnswer(new Map<string, CborValue>([['kind', 'about'], ['interfaces', []], ['adopts', []], ['functions', ['run']]]))
    const bound = cborAnswer(new Map<string, CborValue>([['kind', 'bound'], ['fuel', 50n], ['uses', [['', 'write']]], ['signers', []]]))
    const judged = cborAnswer(new Map<string, CborValue>([['kind', 'judged'], ['code', 'accepted'], ['stage', 'done'], ['answer', new Uint8Array()], ['over', true]]))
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
    const wasmBytes = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7e]),
      ...sec(3, [2, 0, 1]),
      ...sec(5, [1, 1, 1, 1]),
      ...sec(7, [3, ...str('memory'), 2, 0, ...str('alloc'), 0, 0, ...str('call'), 0, 1]),
      ...sec(10, [2, ...encodeUleb(allocBody.length), ...allocBody, ...encodeUleb(callBody.length), ...callBody]),
      ...sec(11, [1, 0, 0x41, 0, 0x0b, ...encodeUleb(memInit.length), ...memInit]),
    ])
    const [above, overChild] = await Promise.all([load(aboveOf(WASM), {}, ABOVE), loadBatchProgram(OVER_CHILD, wasmBytes, { maxGuard: 2 ** 30, memoryBytes: 16 * 1024 * 1024, judgeFuel: 200_000 })])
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
  })
})
