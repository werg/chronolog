import { describe, expect, it } from 'vitest'
import { installZkSeatWasm, loadZkSeat } from './index.js'

describe('zk-seat runtime loader resilience', () => {
  it('loads zk-seat.wasm and does not cache failed loads forever', async () => {
    // Rejecting with an invalid WASM buffer must not poison subsequent default loads
    await expect(loadZkSeat(new Uint8Array([0x3c, 0x68, 0x74, 0x6d, 0x6c]))).rejects.toThrow()
    const runtime = await loadZkSeat()
    expect(runtime.statementBytes).toBe(171)
    expect(runtime.memoryBytes()).toBeGreaterThan(0)
  })

  it('recovers when cached default load fails and later succeeds via installZkSeatWasm', async () => {
    // Pass an invalid module via installZkSeatWasm to force default load failure, then recover
    installZkSeatWasm({})
    await expect(loadZkSeat()).rejects.toThrow()
    // Reset to default file loader and verify cachedRuntime was cleared on rejection
    installZkSeatWasm(null as unknown as WebAssembly.Module)
    const runtime = await loadZkSeat()
    expect(runtime.statementBytes).toBe(171)
  })
})
