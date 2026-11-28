import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, type ReducerInvocationInput, type ReducerInvocationResult } from './quickjs-sandbox.js'

const TX = { opId: '0'.repeat(64), author: '1'.repeat(64), authorTimestampMs: 5, operationId: 'op' }

const SOURCE = `
  const deep = (n) => { let a = []; for (let i = 0; i < n; i++) a = [a]; return a; };
  function rec(k) { return k === 0 ? 0 : 1 + rec(k - 1); }
  let reached = 0;
  function probe(k) { reached = k; probe(k + 1); }
  export const uncaught = { reduce() { return { ok: true, state: rec(1e6) }; } };
  export const shallow = { reduce() { return { ok: true, state: rec(100) }; } };
  // A reducer that catches the overflow observes the depth it reached: that depth must be a pure
  // function of the code (QuickJS's shadow stack), never of the host engine's native stack.
  export const observe = { reduce() {
    try { probe(0); } catch (e) { return { ok: true, state: { reached, error: String(e) } }; }
  } };
  export const builtins = { reduce(state, tx) {
    const kind = tx.payload;
    const n = 200000;
    const out = [];
    const attempt = (f) => { try { f(); out.push('ok'); } catch (e) { out.push(String(e)); } };
    if (kind === 'stringify') attempt(() => JSON.stringify(deep(n)));
    if (kind === 'parse') attempt(() => JSON.parse('['.repeat(n) + ']'.repeat(n)));
    if (kind === 'join') attempt(() => deep(n).join());
    if (kind === 'eval') attempt(() => (0, eval)('('.repeat(n) + '1' + ')'.repeat(n)));
    if (kind === 'flat') attempt(() => deep(n).flat(Infinity));
    if (kind === 'toString') attempt(() => { let o = {}; for (let i = 0; i < n; i++) o = { p: o, toString() { return String(this.p); } }; String(o); });
    return { ok: true, state: out };
  } };
  // Every level re-enters ctx.query() from the bottom of the deepest JSON.stringify it can afford
  // (toJSON), down to the maximum nesting: the worst native-stack case the budget must cover.
  function leaf() { try { JSON.stringify(deep(200000)); return 'leaf:ok'; } catch (e) { return 'leaf:' + String(e); } }
  // Deepest nesting at which JSON.stringify still reaches (and calls) a toJSON at the bottom.
  function bottomDepth(start, onBottom) {
    for (let depth = start; depth > 0; depth -= 10) {
      let a = { toJSON: onBottom };
      for (let i = 0; i < depth; i++) a = [a];
      try { JSON.stringify(a); return depth; } catch (e) { /* too deep */ }
    }
    return 0;
  }
  function dive(ctx, level) {
    let inner = 'query failed';
    const depth = Math.floor(bottomDepth(level === 0 ? 2500 : 700, () => 0) * 0.75);
    let a = { toJSON() { inner = level >= 4 ? leaf() : ctx.query('t', { level: level + 1 }); return 0; } };
    for (let i = 0; i < depth; i++) a = [a];
    try { JSON.stringify(a); } catch (e) { inner = inner + ' / ' + String(e); }
    return { level, depth, inner };
  }
  export const nested = {
    query(state, input, ctx) { return dive(ctx, input.level); },
    reduce(state, tx, ctx) { return { ok: true, state: dive(ctx, 0) }; },
  };
`

async function setup(sandbox = new QuickJsSandbox()) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(utf8(SOURCE), [], 'private')
  return (over: Partial<ReducerInvocationInput> = {}): Promise<ReducerInvocationResult> => sandbox.invoke({
    imports: { 'app/m': `cas:sha256-${hash}` }, builtins: {}, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32),
    method: 'reduce', state: null, payload: null, tx: TX, topics: { t: null }, cas, casPartition: 'private', readOnly: false,
    maxMemoryBytes: 256 * 1024 * 1024, maxFuel: 50_000_000, ...over,
  })
}

describe('QuickJsSandbox deterministic stack limit', () => {
  it('ends runaway recursion as vm:stack_exhausted and allows ordinary recursion', async () => {
    const invoke = await setup()
    expect(await invoke({ exportName: 'shallow' })).toEqual({ ok: true, value: { ok: true, state: 100 } })
    for (let i = 0; i < 3; i++) {
      const res = await invoke({ exportName: 'uncaught' })
      expect(res).toMatchObject({ ok: false, code: 'vm:stack_exhausted' })
    }
    expect(await invoke({ exportName: 'shallow' })).toEqual({ ok: true, value: { ok: true, state: 100 } })
  })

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
    expect(first.state.reached).toBeGreaterThan(100)
    for (const r of results) expect(r).toEqual(first)
  })

  it('reaches the deterministic QuickJS limit before the native stack in C-recursive builtins', async () => {
    const invoke = await setup()
    for (const kind of ['stringify', 'parse', 'join', 'eval', 'flat', 'toString']) {
      const res = await invoke({ exportName: 'builtins', payload: kind })
      expect(res, kind).toEqual({ ok: true, value: { ok: true, state: [expect.stringMatching(/^(?:RangeError: Maximum call stack size exceeded|SyntaxError: stack overflow)$/u)] } })
    }
  })

  it('keeps nested ctx.query() runtimes inside the native stack at maximum nesting', async () => {
    const invoke = await setup()
    const bindings = { t: { module: 'app/m', export: 'nested' } }
    const runs = [await invoke({ exportName: 'nested', topicBindings: bindings }), await invoke({ exportName: 'nested', topicBindings: bindings })]
    expect(runs[1]).toEqual(runs[0])
    // Five runtimes deep, each parked at the bottom of a deep stringify, the innermost overflowing
    // QuickJS's own limit: a deterministic RangeError, never a host-native overflow.
    let level: JsonValue = runs[0]!.ok ? (runs[0]!.value as { state: JsonValue }).state : null
    for (let i = 0; i < 5; i++) {
      expect(level).toMatchObject({ level: i, depth: expect.any(Number) })
      level = (level as { inner: JsonValue }).inner
    }
    expect(level).toBe('leaf:RangeError: Maximum call stack size exceeded')
  })
})
