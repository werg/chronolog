import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, type ReducerInvocationInput, type ReducerInvocationResult } from './quickjs-sandbox.js'
import { runStackProbe } from './quickjs-stack-probe.js'

const TX = { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 5, operationId: 'op' }

// A reducer that catches the overflow observes the depth it reached: that depth must be a pure
// function of the code (QuickJS's shadow stack), never of the host engine's native stack.
const SOURCE = `
  let reached = 0;
  function probe(k) { reached = k; probe(k + 1); }
  export const observe = { reduce() {
    try { probe(0); } catch (e) { return { ok: true, state: { reached, error: String(e) } }; }
  } };
`

async function setup(sandbox = new QuickJsSandbox()) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(utf8(SOURCE), [], 'private')
  return (over: Partial<ReducerInvocationInput> = {}): Promise<ReducerInvocationResult> => sandbox.invoke({
    imports: { 'app/m': `cas:sha256-${hash}` }, builtins: {}, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32),
    method: 'reduce', state: null, payload: null, tx: TX, topics: { t: null }, cas, casPartition: 'private', readOnly: false,
    executionState: null, publicOnly: false, maxMemoryBytes: 256 * 1024 * 1024, maxFuel: 50_000_000, ...over,
  })
}

describe('QuickJsSandbox deterministic stack limit', () => {

  it('throws a caught overflow at the same depth on fresh and pooled runtimes and fresh sandboxes', async () => {
    const results: JsonValue[] = []
    for (const sandbox of [new QuickJsSandbox(), new QuickJsSandbox()]) {
      const invoke = await setup(sandbox)
      for (const local of [false, true, true, false]) {
        const res = await invoke({ exportName: 'observe', ...(local ? { local, method: 'reduce' } : {}) })
        if (!res.ok) throw new Error(res.code)
        results.push(res.value)
      }
    }
    const first = results[0] as { state: { reached: number; error: string } }
    expect(first.state.error).toBe('RangeError: Maximum call stack size exceeded')
    for (const r of results) expect(r).toEqual(first)
  })

  it('sizes a nested runtime\'s stack from its module\'s source: a large module\'s initialisers run, past the cap they fail alike on every run', async () => {
    // A generated module of `chars` characters whose initialiser recurses `depth` frames deep
    const generated = (chars: number, depth: number, nested = ''): string => {
      const lines = [`function rec(k) { return k === 0 ? 0 : 1 + rec(k - 1); }`, `const ROOT = rec(${depth});`]
      for (let i = 0; lines.join('\n').length < chars; i++) lines.push(`export const table_${i} = Object.freeze({ id: ${i}, name: 'entry-${i}-${'p'.repeat(40)}', f(x) { return x * ${i} + ROOT; } });`)
      lines.push(`export default { query(state, input, ctx) { return ${nested === '' ? '{ root: ROOT }' : `{ root: ROOT, inner: (() => { try { return ctx.query('${nested}', {}); } catch (e) { return String(e && e.message); } })() }`}; } };`)
      return lines.join('\n')
    }
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = async (source: string) => `cas:sha256-${await cas.put(utf8(source), [], 'private')}`
    const caller = await ref(`export default { reduce(s, tx, ctx) { try { return { ok: true, state: ctx.query(tx.payload, {}) }; } catch (e) { return { ok: true, state: String(e && e.message) }; } } };`)
    // ~160 KB with 100 frames of initialiser (~17.6 KiB): over the 8 KiB floor, under its 20,000 bytes
    const large = await ref(generated(160_000, 100))
    // Past the cap: 32 KiB at most, 250 frames need ~44 KiB
    const huge = await ref(generated(400_000, 250))
    // At the cap and itself querying: the chain has no room left for a further runtime
    const greedy = await ref(generated(400_000, 10, 'large'))
    const topicBindings = { large: { module: large, export: 'default' }, huge: { module: huge, export: 'default' }, greedy: { module: greedy, export: 'default' } }
    const query = (sandbox: QuickJsSandbox, topic: string) => sandbox.invoke({
      imports: { 'app/m': caller }, builtins: {}, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32),
      method: 'reduce', state: null, payload: topic, tx: TX, topics: { large: null, huge: null, greedy: null }, topicBindings, cas, casPartition: 'private', readOnly: false,
      executionState: null, publicOnly: false, maxMemoryBytes: 256 * 1024 * 1024, maxFuel: 50_000_000, reportUsage: true,
    })
    const runs = []
    for (const sandbox of [new QuickJsSandbox(), new QuickJsSandbox({ vmImages: false, nestedQueryMemo: false })]) {
      for (let i = 0; i < 2; i++) runs.push({ large: await query(sandbox, 'large'), huge: await query(sandbox, 'huge'), greedy: await query(sandbox, 'greedy') })
    }
    expect(runs[0]!.large).toMatchObject({ ok: true, value: { ok: true, state: { root: 100 } } })
    expect(runs[0]!.huge).toMatchObject({ ok: true, value: { ok: true, state: 'TOPIC_QUERY_FAILED:vm:module_load_error:Maximum call stack size exceeded' } })
    expect(runs[0]!.greedy).toMatchObject({ ok: true, value: { ok: true, state: { root: 10, inner: 'TOPIC_QUERY_STACK_EXCEEDED' } } })
    // The same stack, outcome and fuel fresh, memoized, from an image and without either
    for (const run of runs) expect(run).toEqual(runs[0])
  }, 120_000)

  it('pins the exact trap depths and builtin errors tools/test-quickjs-stack.mjs compares across hosts', async () => {
    const probe = await runStackProbe()
    const top = probe.top as { trap: string; builtins: Record<string, string> }
    expect(top.trap).toBe('276 RangeError: Maximum call stack size exceeded')
    for (const kind of ['stringify', 'parse', 'join', 'flat', 'toString', 'proxy', 'sort']) {
      expect(top.builtins[kind], kind).toBe('RangeError: Maximum call stack size exceeded')
    }
    // Dynamic code is disabled; the constructors still serve instanceof.
    for (const kind of ['eval', 'Function', 'generator']) expect(top.builtins[kind], kind).toBe('EvalError: DYNAMIC_CODE_DISABLED')
    expect(top.builtins.instanceofFunction).toBe('true')
    let level = probe.nested as { level: number; trap: string; inner: unknown } | { trap: string; builtins: Record<string, string> }
    const traps: string[] = []
    for (let i = 0; i < 5; i++) {
      expect(level).toMatchObject({ level: i })
      traps.push((level as { trap: string }).trap)
      level = (level as { inner: typeof level }).inner
    }
    expect(traps.map(t => Number(t.split(' ')[0]))).toEqual([274, 41, 41, 41, 41])
    expect(level).toMatchObject({ trap: '15 RangeError: Maximum call stack size exceeded', builtins: { stringify: 'RangeError: Maximum call stack size exceeded' } })
  }, 90_000)
})
