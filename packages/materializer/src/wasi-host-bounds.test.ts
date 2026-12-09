import { describe, expect, it, vi } from 'vitest'
import { runWasiProcess } from './wasi-cas-runner.js'
import { leb, section, sleb, str } from './wasi-process-test-fixture.js'

const c = (value: number): number[] => [0x41, ...sleb(value)]

/** Fixed-count loops deliberately use raw metering so tests isolate host accounting. */
function repeatedHostCall(kind: 'write' | 'open' | 'args' | 'env', count: number, writeBytes = 1): Uint8Array {
  const parameters = kind === 'write'
    ? [0x7f, 0x7f, 0x7f, 0x7f]
    : kind === 'open'
      ? [0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f]
      : [0x7f, 0x7f]
  const call = kind === 'write'
    ? [...c(1), ...c(0), ...c(1), ...c(32), 0x10, 0, 0x1a]
    : kind === 'open'
      ? [...c(3), ...c(0), ...c(64), ...c(1), ...c(1), 0x42, 0, 0x42, 0, ...c(0), ...c(32), 0x10, 0, 0x1a]
      : [...c(0), ...c(128), 0x10, 0, 0x1a]
  const importName = { write: 'fd_write', open: 'path_open', args: 'args_get', env: 'environ_get' }[kind]
  const body = [
    1, 1, 0x7f, // One local loop counter.
    ...c(count), 0x21, 0,
    0x03, 0x40, ...call,
    0x20, 0, ...c(1), 0x6b, 0x22, 0, 0x0d, 0,
    0x0b, 0x0b,
  ]
  const iovec = new Uint8Array(8)
  const dv = new DataView(iovec.buffer)
  dv.setUint32(0, 64, true)
  dv.setUint32(4, writeBytes, true)
  return Uint8Array.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [2, 0x60, parameters.length, ...parameters, 1, 0x7f, 0x60, 0, 0]),
    ...section(2, [1, ...str('wasi_snapshot_preview1'), ...str(importName), 0, 0]),
    ...section(3, [1, 1]),
    ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 1]),
    ...section(10, [1, ...leb(body.length), ...body]),
    ...section(11, [2, 0, ...c(0), 0x0b, 8, ...iovec, 0, ...c(64), 0x0b, 1, 120]),
  ])
}

const base = {
  intentId: 'host-resource-bound-test', authorTimestampMs: 1,
  sovereign: false, metering: 'none' as const, maxFuel: 10_000_000,
}

describe('WASI host work and allocation bounds', () => {
  it.each([0, 1])('assembles 140,000 writes of %i bytes without engine argument-limit failures', async size => {
    const result = await runWasiProcess({ ...base, wasmBytes: repeatedHostCall('write', 140_000, size) })
    expect(result.exitCode).toBe(0)
    expect(result.stdout.byteLength).toBe(140_000 * size)
    if (size > 0) {
      expect(result.stdout[0]).toBe(120)
      expect(result.stdout.at(-1)).toBe(120)
    }
    expect(result.usage.casBytes).toBe(140_000 * size)
  })

  it('charges write bytes before copying guest memory when host fuel is insufficient', async () => {
    const original = Uint8Array
    let largeCopies = 0
    vi.stubGlobal('Uint8Array', new Proxy(original, {
      construct(target, args, newTarget) {
        if (args[0] instanceof original && args[0].byteLength === 65_472) largeCopies++
        return Reflect.construct(target, args, newTarget) as Uint8Array
      },
    }))
    const slice = vi.spyOn(Uint8Array.prototype, 'slice')
    try {
      await expect(runWasiProcess({
        ...base, maxFuel: 1, wasmBytes: repeatedHostCall('write', 1, 65_472),
      })).rejects.toThrow('WASI_FUEL_EXHAUSTED')
      expect(slice.mock.contexts.filter(value => value instanceof Uint8Array && value.byteLength === 65_536)).toHaveLength(0)
      expect(largeCopies).toBe(0)
    } finally { slice.mockRestore(); vi.unstubAllGlobals() }
  })

  it('bounds descriptor metadata even when opening the same empty file repeatedly', async () => {
    await expect(runWasiProcess({
      ...base, wasmBytes: repeatedHostCall('open', 20_000), maxHostBytes: 65_536,
    })).rejects.toThrow('WASI_HOST_LIMIT_EXCEEDED')
  })

  it('bounds empty iovec scans even though they produce no stream content', async () => {
    await expect(runWasiProcess({
      ...base, wasmBytes: repeatedHostCall('write', 20_000, 0), maxHostBytes: 65_536,
    })).rejects.toThrow('WASI_HOST_LIMIT_EXCEEDED')
  })

  it.each(['args', 'env'] as const)('bounds repeated %s copies even when the captured image is small', async kind => {
    await expect(runWasiProcess({
      ...base, wasmBytes: repeatedHostCall(kind, 20_000), maxHostBytes: 65_536,
      args: ['x'.repeat(100)], env: { KEY: 'x'.repeat(100) },
    })).rejects.toThrow('WASI_HOST_LIMIT_EXCEEDED')
  })

  it('preserves successful output and usage with a sufficient host work budget', async () => {
    const options = { ...base, wasmBytes: repeatedHostCall('write', 42) }
    const original = await runWasiProcess(options)
    const bounded = await runWasiProcess({ ...options, maxHostBytes: 65_536 })
    expect(bounded).toEqual(original)
  })
})
