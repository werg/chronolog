/**
 * Stack-depth probe of the deterministic QuickJS budget (`QUICKJS_STACK_BYTES`), shared by the unit
 * test (Node) and `tools/test-quickjs-stack.mjs` (Node, Chromium, Firefox, WebKit, workerd). Every
 * host must report the identical result: the same trap depths and the same QuickJS errors, never a
 * host-native overflow.
 */
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, QUICKJS_NESTED_STACK_BYTES, QUICKJS_STACK_BYTES } from './quickjs-sandbox.js'

const SOURCE = `
  const deep = (n) => { let a = []; for (let i = 0; i < n; i++) a = [a]; return a; };
  let reached = 0;
  function probe(k) { reached = k; probe(k + 1); }
  const trapDepth = () => { reached = 0; try { probe(0); return 'no trap'; } catch (e) { return reached + ' ' + String(e); } };
  const attempt = (f) => { try { f(); return 'ok'; } catch (e) { return String(e); } };
  function builtins() {
    const n = 400000;
    return {
      stringify: attempt(() => JSON.stringify(deep(n))),
      parse: attempt(() => JSON.parse('['.repeat(n) + ']'.repeat(n))),
      join: attempt(() => deep(n).join()),
      flat: attempt(() => deep(n).flat(Infinity)),
      toString: attempt(() => { let o = {}; for (let i = 0; i < n; i++) o = { p: o, toString() { return String(this.p); } }; String(o); }),
      proxy: attempt(() => { let p = {}; for (let i = 0; i < n; i++) p = new Proxy(p, {}); return p.x; }),
      sort: attempt(() => [1, 2].sort(function f() { return [3, 4].sort(f); })),
      eval: attempt(() => (0, eval)('1')),
      Function: attempt(() => Function('return 1')()),
      generator: attempt(() => (function* () {}).constructor('yield 1')),
      instanceofFunction: String((() => 0) instanceof Function),
    };
  }
  // Deepest JSON.stringify nesting that still reaches (and calls) a toJSON at the bottom.
  function bottomDepth(start, onBottom) {
    for (let depth = start; depth > 0; depth -= 10) {
      let a = { toJSON: onBottom };
      for (let i = 0; i < depth; i++) a = [a];
      try { JSON.stringify(a); return depth; } catch (e) { /* too deep */ }
    }
    return 0;
  }
  // Every level re-enters ctx.query() from the bottom of the deepest JSON.stringify it can afford,
  // down to the maximum nesting, where the innermost runtime also probes its trap depth and builtins:
  // the worst native-stack case the budget must cover. 40% of the bottom is left for ctx.query()
  // itself: the call and building the frozen JSON view of its result.
  function dive(ctx, level) {
    let inner = 'query failed';
    const depth = Math.floor(bottomDepth(level === 0 ? 4000 : 1000, () => 0) * 0.6);
    let a = { toJSON() { inner = level >= 4 ? { trap: trapDepth(), builtins: builtins() } : ctx.query('t', { level: level + 1 }); return 0; } };
    for (let i = 0; i < depth; i++) a = [a];
    try { JSON.stringify(a); } catch (e) { inner = { error: String(e), inner }; }
    return { level, depth, trap: trapDepth(), inner };
  }
  export const top = { reduce() { return { ok: true, state: { trap: trapDepth(), builtins: builtins() } }; } };
  export const nested = {
    query(state, input, ctx) { return dive(ctx, input.level); },
    reduce(state, tx, ctx) { return { ok: true, state: dive(ctx, 0) }; },
  };
`

export interface StackProbeResult {
  readonly stackBytes: number
  readonly nestedStackBytes: number
  readonly top: JsonValue
  readonly nested: JsonValue
}

/** Run the probe on a fresh sandbox (`wasmModule` for hosts that need a precompiled QuickJS module). */
export async function runStackProbe(wasmModule?: WebAssembly.Module): Promise<StackProbeResult> {
  const sandbox = new QuickJsSandbox(wasmModule === undefined ? {} : { wasmModule })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(utf8(SOURCE), [], 'private')
  const invoke = async (exportName: string): Promise<JsonValue> => {
    const res = await sandbox.invoke({
      imports: { 'app/m': `cas:sha256-${hash}` }, builtins: {}, moduleSpecifier: 'app/m', exportName, logId: 'ab'.repeat(32),
      method: 'reduce', state: null, payload: null,
      tx: { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 5, operationId: 'op' },
      topics: { t: null }, topicBindings: { t: { module: 'app/m', export: 'nested' } },
      cas, casPartition: 'private', readOnly: false, executionState: null, publicOnly: false, maxMemoryBytes: 256 * 1024 * 1024, maxFuel: 500_000_000,
    })
    return res.ok ? (res.value as { state: JsonValue }).state : `FAILED:${res.code}`
  }
  return { stackBytes: QUICKJS_STACK_BYTES, nestedStackBytes: QUICKJS_NESTED_STACK_BYTES, top: await invoke('top'), nested: await invoke('nested') }
}
