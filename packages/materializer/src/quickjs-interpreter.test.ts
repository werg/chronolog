import { perfCounters, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { builtAgain, doing, QUICKJS_WASM, refOf, rewritten, SAYS_OTHERWISE, withGlobal, withSection } from './quickjs-builds.fixture.js'
import { QUICKJS_MEMORY } from './quickjs-engine.js'
import { QUICKJS_INTERPRETER_REF } from './quickjs-interpreter-artifact.js'
import { interpreterBody, INTERPRETER_SECTION } from './quickjs-interpreter.js'
import { DETERMINISM_PRELUDE } from './quickjs-prelude.js'
import { QuickJsSandbox, type ReducerInvocationInput } from './quickjs-sandbox.js'

const SOURCE = `
  let reached = 0;
  const probe = k => { reached = k; probe(k + 1); };
  const divided = () => { try { return String(1n / 0n); } catch (e) { return e.message; } };
  export default {
    reduce(state, tx, ctx) {
      const words = {};
      for (let i = 0; i < tx.payload.n; i++) { const w = 'w' + (i * 7919) % 97; words[w] = (words[w] ?? 0) + Math.sqrt(i) / 3; }
      const sorted = Object.entries(words).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 5);
      return { ok: true, state: { sorted, text: JSON.stringify(sorted).replace(/w(\\d)/gu, '$1'), divided: divided(), other: ctx.query('other', { of: tx.payload.n }) } };
    },
    query(state, input) { return { state, input, divided: divided() }; },
  };
  export const deep = { reduce() { try { probe(0); } catch (e) { return { ok: true, state: { reached, error: String(e) } }; } } };
  export const deeper = { reduce() { let v = []; for (let i = 0; i < 100000; i++) v = [v]; try { return { ok: true, state: JSON.stringify(v).length }; } catch (e) { return { ok: true, state: String(e) }; } } };
  export const wide = { reduce() { const all = []; for (;;) all.push('x'.repeat(1000) + all.length); } };
  export const asks = { query(state, input, ctx) { return ctx.query('none', 1); }, reduce(state, tx, ctx) { try { ctx.query('other', 1); } catch {} return { ok: true, state: 'went on' }; } };
  export const endless = { reduce() { for (;;) {} } };
`

async function store(...bodies: readonly Uint8Array[]) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const module = `cas:sha256-${await cas.put(utf8(SOURCE), [], 'private')}`
  for (const body of bodies) await putBlobDag(cas, body, 'public')
  return { cas, module }
}
const call = ({ cas, module }: Awaited<ReturnType<typeof store>>, over: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput => ({
  imports: {}, builtins: {}, moduleSpecifier: module, exportName: 'default', logId: 'ab'.repeat(32), method: 'reduce', state: null, payload: { n: 5_000 },
  tx: { opId: '0'.repeat(64), author: '1'.repeat(64), authorTimestampMs: 5, operationId: 'op' }, topics: { other: { kept: [1, 2, 3] } }, topicBindings: { other: { module } },
  cas, casPartition: 'private', readOnly: false, reportUsage: true, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 3_000, ...over,
})
const divided = (result: { readonly ok: boolean; readonly value?: unknown }) => { const { state } = result.value as { state: { divided: string; other: { divided: string } } }; return [state.divided, state.other.divided] }

describe('an interpreter by the hash of its body', () => {
  it('is, for this version, the QuickJS of its package with its prelude', () => {
    expect(QUICKJS_INTERPRETER_REF).toBe(refOf(interpreterBody(QUICKJS_WASM, DETERMINISM_PRELUDE)))
  })

  it('runs another build of the same program to the same result, fuel and limits, from memory images and without', async () => {
    const again = builtAgain('another day'), at = await store(again), interpreter = refOf(again), sandboxes = [new QuickJsSandbox(), new QuickJsSandbox({ vmImages: false, nestedQueryMemo: false })]
    for (const over of [{}, { payload: { n: 5_000 } }, { exportName: 'deep' }, { exportName: 'deeper' }, { exportName: 'wide' }, { exportName: 'endless' }, { exportName: 'none' }, { method: 'query' as const, local: true }]) {
      const own = await sandboxes[0]!.invoke(call(at, over))
      if (Object.keys(over).length === 0) expect(own).toMatchObject({ ok: true })
      for (const sandbox of sandboxes) for (let i = 0; i < 2; i++) expect(await sandbox.invoke(call(at, { ...over, interpreter, topicBindings: { other: { module: at.module, interpreter } } }))).toEqual(own)
    }
    // The own build by its hash is the own build: nothing is read
    expect(await sandboxes[0]!.invoke(call(at, { interpreter: QUICKJS_INTERPRETER_REF }))).toEqual(await sandboxes[0]!.invoke(call(at)))
  }, 240_000)

  it('runs one that behaves otherwise as it is, beside the own one, each topic under its own', async () => {
    const at = await store(SAYS_OTHERWISE), interpreter = refOf(SAYS_OTHERWISE), sandbox = new QuickJsSandbox(), other = { other: { module: at.module, interpreter } }
    for (let i = 0; i < 2; i++) {
      expect(divided(await sandbox.invoke(call(at)))).toEqual(['BigInt division by zero', 'BigInt division by zero'])
      expect(divided(await sandbox.invoke(call(at, { interpreter })))).toEqual(['BigInt division by null', 'BigInt division by zero'])
      expect(divided(await sandbox.invoke(call(at, { topicBindings: other })))).toEqual(['BigInt division by zero', 'BigInt division by null'])
      expect(divided(await sandbox.invoke(call(at, { interpreter, topicBindings: other })))).toEqual(['BigInt division by null', 'BigInt division by null'])
    }
  }, 60_000)

  it('is compiled once for all sandboxes, also after one of its instances was given up', async () => {
    const body = builtAgain('compiled once'), at = await store(body), interpreter = refOf(body), count = () => perfCounters()['wasm.compile.async:interpreter'] ?? 0, before = count()
    await Promise.all([1, 2, 3].map(() => new QuickJsSandbox().invoke(call(at, { interpreter }))))
    expect((await new QuickJsSandbox().invoke(call(at, { interpreter }))).ok).toBe(true)
    expect(count() - before).toBe(1)
  }, 60_000)

  it('is missing content where the store lacks it or a part of it, also for a query on the way, and runs once it is there', async () => {
    const body = builtAgain('not here'), at = await store(), interpreter = refOf(body), sandbox = new QuickJsSandbox(), whole = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const lacks = { code: 'MISSING_DEPENDENCY', hash: interpreter.slice('cas:sha256-'.length) }, nested = { topicBindings: { other: { module: at.module, interpreter } } }
    await expect(sandbox.invoke(call(at, { interpreter }))).rejects.toMatchObject(lacks)
    await expect(sandbox.invoke(call(at, nested))).rejects.toMatchObject(lacks)
    // Its root without the rest
    await putBlobDag(whole, body, 'public')
    const root = (await whole.get(lacks.hash, 'public'))!
    await at.cas.put(root.bytes, root.links, 'public')
    await expect(sandbox.invoke(call(at, { interpreter }))).rejects.toMatchObject({ code: 'MISSING_DEPENDENCY', hash: expect.toBeOneOf([...root.links]) })
    await putBlobDag(at.cas, body, 'public')
    expect(await sandbox.invoke(call(at, nested))).toEqual(await sandbox.invoke(call(at)))
  }, 60_000)

  it('waits on a device whose host bridge is another than the one it is written for', async () => {
    const body = interpreterBody(QUICKJS_WASM, DETERMINISM_PRELUDE, 'quickjs-bridge@999'), at = await store(body)
    await expect(new QuickJsSandbox().invoke(call(at, { interpreter: refOf(body) }))).rejects.toMatchObject({ code: 'UNSUPPORTED_REDUCER_RUNTIME', required: { js: 'quickjs-bridge@999' }, supported: { js: DEFAULT_RUNTIME_MANIFEST.js } })
  })

  it('ends a call in which it traps as refused, one for which content is missing as that, and one that never asks whether to stop as a fault of the device', async () => {
    // `QTS_ArgvGetJSValueConstPointer`, which only a call of a function of the host needs: `unreachable`, and a loop without end
    const traps = interpreterBody(doing(QUICKJS_WASM, 'Fa', [0x00]), DETERMINISM_PRELUDE), loops = interpreterBody(doing(QUICKJS_WASM, 'Fa', [0x03, 0x40, 0x0c, 0x00, 0x0b, 0x00]), DETERMINISM_PRELUDE)
    const at = await store(traps, loops, SAYS_OTHERWISE)
    for (const sandbox of [new QuickJsSandbox(), new QuickJsSandbox({ vmImages: false })]) {
      for (let i = 0; i < 2; i++) expect(await sandbox.invoke(call(at, { interpreter: refOf(traps) }))).toMatchObject({ ok: false, code: 'vm:module_rejected', detail: 'interpreter_stopped' })
      await expect(sandbox.invoke(call(at, { interpreter: refOf(traps), moduleSpecifier: `cas:sha256-${'0'.repeat(64)}` }))).rejects.toMatchObject({ code: 'MISSING_DEPENDENCY' })
      // Also under a query of a topic that has another
      for (const interpreter of [undefined, refOf(SAYS_OTHERWISE)]) expect(await sandbox.invoke(call(at, { exportName: 'asks', ...(interpreter === undefined ? {} : { interpreter }), topicBindings: { other: { module: at.module, export: 'asks', interpreter: refOf(traps) } } }))).toMatchObject({ ok: false, code: 'vm:module_rejected', detail: 'interpreter_stopped' })
      expect((await sandbox.invoke(call(at))).ok).toBe(true)
    }
    await expect(new QuickJsSandbox().invoke(call(at, { interpreter: refOf(loops) }))).rejects.toMatchObject({ code: 'REDUCER_STUCK' })
  }, 120_000)

  const of = (wasm: Uint8Array) => interpreterBody(wasm, DETERMINISM_PRELUDE)
  const tiny = (...sections: readonly (readonly number[])[]) => of(new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, ...sections.flatMap(([id, ...content]) => [id!, content.length, ...content])]))
  /** The bytes of the name that the glue imports `i` by: `a` `.` `i`, a function. */
  const imported = (name: string) => `\u0001a\u0001${name}\u0000`
  it.each<[string, () => Uint8Array, string]>([
    ['text', () => utf8('not a program'), 'interpreter_not_wasm'],
    ['QuickJS without what it is written for', () => QUICKJS_WASM, 'interpreter_section'],
    ['one that says it twice', () => of(of(QUICKJS_WASM)), 'interpreter_section'],
    ['one written for no bridge', () => interpreterBody(QUICKJS_WASM, DETERMINISM_PRELUDE, 'chronolog'), 'interpreter_section'],
    ['one that is cut off', () => of(QUICKJS_WASM).slice(0, -5), 'interpreter_section'],
    ['one that says it in no text', () => withSection(QUICKJS_WASM, 0, [INTERPRETER_SECTION.length, ...utf8(INTERPRETER_SECTION), 0xff, 0xfe]), 'interpreter_text'],
    ['one that wants something else of the host', () => of(rewritten(QUICKJS_WASM, imported('i'), imported('z'))), 'interpreter_import'],
    ['one that takes a function of the host for another', () => of(rewritten(QUICKJS_WASM, imported('i'), imported('t'))), 'interpreter_import'],
    ['one that imports from elsewhere', () => tiny([1, 1, 0x60, 0, 0], [2, 1, 3, ...utf8('env'), 1, 0x69, 0, 0]), 'interpreter_import'],
    ['one with another memory', () => tiny([2, 1, 1, 0x61, 1, 0x61, 2, 0, 1]), 'interpreter_memory'],
    ['one with no memory', () => tiny(), 'interpreter_memory'],
    ['one that lacks what the bridge calls', () => tiny([2, 1, 1, 0x61, 1, 0x61, 2, 1, QUICKJS_MEMORY.initial, 0x80, 0x80, 2]), 'interpreter_export'],
    ['one whose code is broken', () => { const wasm = QUICKJS_WASM.slice(); wasm.fill(0xff, 5_000, 5_016); return of(wasm) }, 'invalid_module'],
    ['one with a second global to write to', () => of(withGlobal(QUICKJS_WASM)), 'interpreter_state'],
    ['one that writes to its table', () => of(doing(QUICKJS_WASM, 'Fa', [0x41, 0x00, 0xd0, 0x70, 0x26, 0x00, 0x00])), 'interpreter_state'],
    ['one that gives up a part of its data', () => of(doing(QUICKJS_WASM, 'Fa', [0xfc, 0x09, 0x00, 0x00])), 'interpreter_state'],
    ['a prelude that throws', () => interpreterBody(QUICKJS_WASM, 'throw new Error("no")'), 'interpreter_start'],
    ['a prelude that answers with less', () => interpreterBody(QUICKJS_WASM, '[JSON, JSON.parse]'), 'interpreter_start'],
    ['a prelude that never ends', () => interpreterBody(QUICKJS_WASM, 'for (;;) {}'), 'interpreter_start'],
  ])('is not %s: refused, and again', async (_, make, why) => {
    const body = make(), at = await store(body), interpreter = refOf(body), sandbox = new QuickJsSandbox()
    for (const each of [sandbox, sandbox, new QuickJsSandbox({ vmImages: false })]) {
      expect(await each.invoke(call(at, { interpreter }))).toMatchObject({ ok: false, code: 'vm:module_rejected', detail: `interpreter ${interpreter}: ${why}` })
    }
    // Also under a query, where the program that asked can go on
    const nested = await sandbox.invoke(call(at, { topicBindings: { other: { module: at.module, interpreter } } }))
    expect(nested).toMatchObject({ ok: false, detail: expect.stringContaining(why) })
  }, 60_000)
})
