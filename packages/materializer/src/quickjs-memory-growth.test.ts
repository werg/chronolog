import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { HostFaultError, QuickJsSandbox, type ReducerInvocationInput } from './quickjs-sandbox.js'

const TX = { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 5, operationId: 'op' }

async function setup(source: string): Promise<(over?: Partial<ReducerInvocationInput>) => ReducerInvocationInput> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(utf8(source), [], 'private')
  return (over = {}) => ({
    imports: { 'app/m': `cas:sha256-${hash}` }, builtins: {}, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32),
    method: 'reduce', state: null, payload: null, tx: TX, topics: {}, cas, casPartition: 'private', readOnly: false,
    maxMemoryBytes: 256 * 1024 * 1024, maxFuel: 2_000_000, ...over,
  })
}

/** Run `fn` while the host refuses to grow any WebAssembly memory past `atBytes`. */
async function refusingGrowth<T>(atBytes: number, fn: () => Promise<T>): Promise<T> {
  const grow = Object.getOwnPropertyDescriptor(WebAssembly.Memory.prototype, 'grow')!
  Object.defineProperty(WebAssembly.Memory.prototype, 'grow', {
    configurable: true,
    writable: true,
    value: function (this: WebAssembly.Memory, delta: number): number {
      if (this.buffer.byteLength + delta * 65_536 > atBytes) throw new RangeError('WebAssembly.Memory.grow(): Unable to grow instance memory')
      return (grow.value as (d: number) => number).call(this, delta)
    },
  })
  try { return await fn() } finally { Object.defineProperty(WebAssembly.Memory.prototype, 'grow', grow) }
}

// The program catches the out-of-memory error it sees and answers as if nothing happened: a host
// that refused memory must still never turn into that answer
const ALLOCATE = `
export default {
  reduce(state, tx) {
    const kept = [];
    for (let i = 0; i < (tx.payload.objects ?? 0); i++) kept.push({ i, s: 'x' + i });
    try {
      const chunks = [];
      for (let i = 0; i < tx.payload.chunks; i++) chunks.push(new ArrayBuffer(tx.payload.bytes));
      return { ok: true, state: 'allocated' };
    } catch (e) {
      return { ok: true, state: 'caught: ' + String(e && e.message) };
    }
  },
};
`

describe('QuickJsSandbox out-of-memory: the program limit or the host', () => {
  it('reports a host fault when the host refuses to grow memory below the measured limit of the program', async () => {
    const input = await setup(ALLOCATE)
    const sandbox = new QuickJsSandbox()
    // Warm the instance, then refuse any growth: a 64 MiB allocation under a 256 MiB limit fails only for the host
    expect(await sandbox.invoke(input({ payload: { chunks: 1, bytes: 1024 } }))).toMatchObject({ ok: true, value: { ok: true, state: 'allocated' } })
    const err = await refusingGrowth(0, () => sandbox.invoke(input({ payload: { chunks: 1, bytes: 64 * 1024 * 1024 } }))).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(HostFaultError)
    expect((err as HostFaultError).message).toMatch(/refused to grow the heap/u)
    // The same call with memory to spare answers normally
    expect(await sandbox.invoke(input({ payload: { chunks: 1, bytes: 64 * 1024 * 1024 } }))).toMatchObject({ ok: true, value: { ok: true, state: 'allocated' } })
  })

  it('keeps nothing of a module that loaded while the host refused memory, whatever the module made of that', async () => {
    const input = await setup(`
      let got = 'all';
      try { new ArrayBuffer(160 * 1024 * 1024); } catch { got = 'none'; }
      export default { reduce() { return { ok: true, state: got }; } };
    `)
    const sandbox = new QuickJsSandbox()
    // The interpreter is there; its memory has never been as large as this module wants it
    await sandbox.invoke((await setup(ALLOCATE))({ payload: { chunks: 1, bytes: 1024 } }))
    expect(await refusingGrowth(0, () => sandbox.invoke(input())).catch((e: unknown) => e)).toBeInstanceOf(HostFaultError)
    for (let i = 0; i < 2; i++) expect(await sandbox.invoke(input())).toMatchObject({ ok: true, value: { ok: true, state: 'all' } })
  })

  it('reports vm:limit when growth is refused with the heap at or over the limit of the program', async () => {
    const input = await setup(ALLOCATE)
    const sandbox = new QuickJsSandbox()
    // Live objects past the 1 MiB limit, then an allocation the host refuses: the program ran out, not the host
    const res = await refusingGrowth(0, () => sandbox.invoke(input({ maxMemoryBytes: 1024 * 1024, payload: { objects: 40_000, chunks: 1, bytes: 1536 * 1024 * 1024 } })))
    expect(res).toMatchObject({ ok: false, code: 'vm:limit' })
  })
})
