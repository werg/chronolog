import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QuickJsSandbox } from './quickjs-sandbox.js'
import { ReducerStuckError, UNMETERED_FUEL } from './wasm-sandbox.js'

const BUILTINS = { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID }
const LOOP_SOURCE = `export default { reduce(state, tx) { if (tx.payload.forever) { for (;;) {} } let n = 0; for (let i = 0; i < tx.payload.n; i++) n += i; return { ok: true, state: n }; } };`

/** One module under a metered budget and unmetered. */
async function fixture(sandbox: QuickJsSandbox) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const loop = `cas:sha256-${await cas.put(utf8(LOOP_SOURCE), [], 'public')}`
  const budgets = {
    loop: { maxFuel: 400 },
    free: { maxFuel: UNMETERED_FUEL, unmetered: true as const },
  }
  return (budget: keyof typeof budgets, payload: JsonValue) => sandbox.invoke({
    imports: { '@app/loop': loop }, builtins: BUILTINS, moduleSpecifier: '@app/loop', exportName: 'default',
    method: 'reduce', logId: 'ab'.repeat(32), state: null, payload, topics: {},
    tx: { opId: '0'.repeat(64), author: '1'.repeat(3904), operationId: 'loop', authorTimestampMs: 10 },
    cas, casPartition: 'public', readOnly: false, executionState: null, publicOnly: false,
    maxMemoryBytes: 32 * 1024 * 1024, ...budgets[budget],
  })
}

describe('QuickJS unmetered calls', () => {

  it('interrupts a stuck unmetered call without returning an outcome and runs the next call', async () => {
    const sandbox = new QuickJsSandbox(), impatient = new QuickJsSandbox({ unmeteredWatchdogMs: 150 })
    try {
      // Unmetered runs past the budget a metered call is held to
      const run = await fixture(sandbox), runImpatient = await fixture(impatient)
      expect(await run('loop', { n: 2_000_000 })).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
      expect(await run('free', { n: 2_000_000 })).toMatchObject({ ok: true, value: { state: 1_999_999_000_000 } })
      await expect(runImpatient('free', { forever: true })).rejects.toThrow(ReducerStuckError)
      expect(await runImpatient('loop', { n: 3 })).toEqual({ ok: true, value: { ok: true, state: 3 } })
    } finally { sandbox.dispose(); impatient.dispose() }
  })
})
