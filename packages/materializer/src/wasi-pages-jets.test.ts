import { describe, expect, it } from 'vitest'
import { bytesToHex, decodeUtf8, sha256Sync, utf8 } from '@chronolog/canonical'
import { JetRegistry, ZERO_USAGE } from '@chronolog/kernel'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, MerklePageFile } from '@chronolog/records'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { runWasiProcess } from './wasi-cas-runner.js'
import { verifyJetEquivalence } from './wasm-sandbox.js'

/** Encode unsigned LEB128 for hand-assembled minimal WASM test modules. */
function leb(n: number): number[] {
  const out: number[] = []
  let v = n >>> 0
  do {
    let b = v & 0x7f
    v >>>= 7
    if (v !== 0) b |= 0x80
    out.push(b)
  } while (v !== 0)
  return out
}

/** Encode signed LEB128 (i32.const). */
function sleb(n: number): number[] {
  const out: number[] = []
  let v = n | 0
  for (;;) {
    const b = v & 0x7f
    v >>= 7
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      out.push(b)
      return out
    }
    out.push(b | 0x80)
  }
}

function section(id: number, body: readonly number[]): number[] {
  return [id, ...leb(body.length), ...body]
}

function str(s: string): number[] {
  const b = utf8(s)
  return [...leb(b.length), ...b]
}

/**
 * Hand-assembled minimal valid `wasi-proc-v1` + `chronolog_pages` WASM module:
 * - Imports:
 *   0: wasi_snapshot_preview1.clock_time_get(i32, i64, i32) -> i32
 *   1: wasi_snapshot_preview1.random_get(i32, i32) -> i32
 *   2: wasi_snapshot_preview1.fd_write(i32, i32, i32, i32) -> i32
 *   3: chronolog_pages.open(i32, i32) -> i32
 *   4: chronolog_pages.write(i32, i32, i32, i32) -> i32
 *   5: chronolog_pages.commit(i32, i32) -> i32
 * - Exports: `memory` (1 page), `_start()`
 * - `_start()` calls:
 *   - `clock_time_get(0, 0n, 64)` -> writes 8 bytes at offset 64
 *   - `random_get(72, 16)` -> writes 16 bytes at offset 72
 *   - `fd_write(1, iov@0 {ptr=64, len=24}, 1, 32)` -> emits 24 bytes (time + rand) to stdout
 *   - `h = chronolog_pages.open(-1, 4096)`
 *   - `chronolog_pages.write(h, 4090, 64, 24)` -> spans pages 0 and 1
 *   - `chronolog_pages.commit(h, 128)` -> commits MerklePageFile root
 */
function buildTestWasiProcWasm(): Uint8Array {
  // Types:
  // 0: (i32, i64, i32) -> i32
  // 1: (i32, i32) -> i32
  // 2: (i32, i32, i32, i32) -> i32
  // 3: () -> ()
  const typeSec = section(1, [
    4,
    0x60, 3, 0x7f, 0x7e, 0x7f, 1, 0x7f,
    0x60, 2, 0x7f, 0x7f, 1, 0x7f,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
    0x60, 0, 0,
  ])
  const importSec = section(2, [
    6,
    ...str('wasi_snapshot_preview1'), ...str('clock_time_get'), 0x00, 0,
    ...str('wasi_snapshot_preview1'), ...str('random_get'), 0x00, 1,
    ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, 2,
    ...str('chronolog_pages'), ...str('open'), 0x00, 1,
    ...str('chronolog_pages'), ...str('write'), 0x00, 2,
    ...str('chronolog_pages'), ...str('commit'), 0x00, 1,
  ])
  const funcSec = section(3, [1, 3])
  const memSec = section(5, [1, 0x01, 1, 2]) // min 1 page, max 2 pages
  const exportSec = section(7, [
    2,
    ...str('memory'), 0x02, 0,
    ...str('_start'), 0x00, 6,
  ])
  // Data segment at offset 0: iov { ptr: 64 (0x40), len: 24 (0x18) }
  const dataSec = section(11, [
    1,
    0, 0x41, 0, 0x0b,
    8,
    64, 0, 0, 0,
    24, 0, 0, 0,
  ])
  const body = [
    1, 1, 0x7f, // 1 local i32 (handle)
    // clock_time_get(0, 0n, 64)
    0x41, ...sleb(0), 0x42, 0, 0x41, ...sleb(64), 0x10, 0, 0x1a,
    // random_get(72, 16)
    0x41, ...sleb(72), 0x41, ...sleb(16), 0x10, 1, 0x1a,
    // fd_write(1, 0, 1, 32)
    0x41, ...sleb(1), 0x41, ...sleb(0), 0x41, ...sleb(1), 0x41, ...sleb(32), 0x10, 2, 0x1a,
    // local 0 = chronolog_pages.open(-1, 4096)
    0x41, ...sleb(-1), 0x41, ...sleb(4096), 0x10, 3, 0x21, 0,
    // chronolog_pages.write(local 0, 4090, 64, 24)
    0x20, 0, 0x41, ...sleb(4090), 0x41, ...sleb(64), 0x41, ...sleb(24), 0x10, 4, 0x1a,
    // chronolog_pages.commit(local 0, 128)
    0x20, 0, 0x41, ...sleb(128), 0x10, 5, 0x1a,
    0x0b,
  ]
  const codeSec = section(10, [1, ...leb(body.length), ...body])
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
    ...dataSec,
  ])
}

describe('Phase 5: chronolog:pages builtin, wasi-proc-v1, opt-in metering, and JetRegistry', () => {
  it('exposes chronolog:pages (MerklePageFile + diffRoots) inside QuickJsSandbox with logical usage accounting', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const modSrc = `
      import { open, diffRoots } from 'chronolog:pages';
      export default {
        reduce(state, tx) {
          const prev = state?.root ?? null;
          const f = open(prev, { pageSize: 4096 });
          if (tx.payload.kind === 'write') {
            f.write(tx.payload.offset, tx.payload.text);
          } else if (tx.payload.kind === 'truncate') {
            f.truncate(tx.payload.size);
          }
          const next = f.commit();
          const size = f.size();
          f.close();
          const diff = diffRoots(prev, next);
          return { ok: true, state: { root: next, size, diff } };
        },
        query(state, req) {
          const f = open(state.root, { pageSize: 4096, readOnly: true });
          const bytes = f.read(req.offset, req.length);
          f.close();
          return Array.from(bytes);
        },
      };
    `
    const modHash = await cas.put(utf8(modSrc), [], 'public')
    const modRef = `cas:sha256-${modHash}`
    const sandbox = new QuickJsSandbox()

    const r1 = await sandbox.invoke({
      imports: { 'app/pages': modRef },
      builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
      moduleSpecifier: 'app/pages',
      exportName: 'default',
      method: 'reduce',
      logId: 'a'.repeat(64),
      state: null,
      payload: { kind: 'write', offset: 4092, text: 'HELLO_PAGES' },
      tx: {
        logId: 'a'.repeat(64),
        opId: 'b'.repeat(64),
        author: 'c'.repeat(64),
        authorTimestampMs: 1_700_000_000_000,
        operationId: 'b'.repeat(64),
      },
      topics: {},
      executionState: null,
      publicOnly: true,
      cas,
      casPartition: 'public',
      readOnly: false,
      maxMemoryBytes: 32 * 1024 * 1024,
      maxFuel: 100_000,
      reportUsage: true,
    })
    expect(r1.ok).toBe(true)
    if (!r1.ok) throw new Error(r1.code)
    const out1 = (r1.value as { state: { root: string; size: number; diff: { addedPages: number[] } } }).state
    expect(out1.size).toBe(4103)
    expect(out1.diff.addedPages).toEqual([0, 1])
    expect(r1.usage!.pageWrites).toBeGreaterThanOrEqual(2)

    const q1 = await sandbox.invoke({
      imports: { 'app/pages': modRef },
      builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
      moduleSpecifier: 'app/pages',
      exportName: 'default',
      method: 'query',
      logId: 'a'.repeat(64),
      state: out1,
      payload: { offset: 4092, length: 11 },
      topics: {},
      executionState: null,
      publicOnly: true,
      cas,
      casPartition: 'public',
      readOnly: true,
      maxMemoryBytes: 32 * 1024 * 1024,
      maxFuel: 100_000,
    })
    expect(q1.ok).toBe(true)
    if (!q1.ok) throw new Error(q1.code)
    expect(decodeUtf8(Uint8Array.from(q1.value as number[]))).toBe('HELLO_PAGES')

    sandbox.dispose()
  })

  it('runs wasi-proc-v1 with intentId-seeded RNG, authorTimestampMs clock, chronolog_pages, opt-in metering, and JetRegistry', async () => {
    const wasm = buildTestWasiProcWasm()
    const programHash = bytesToHex(sha256Sync(wasm))
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    // Sovereign mode MUST reject non-bytecode metering
    await expect(
      runWasiProcess({
        wasmBytes: wasm,
        intentId: 'intent-1',
        authorTimestampMs: 1_700_000_000_000,
        cas,
        metering: 'none',
        sovereign: true,
      }),
    ).rejects.toThrow('METERING_POLICY_FORBIDDEN_SOVEREIGN:none')

    // Run under bytecode metering (sovereign)
    const meteredRes = await runWasiProcess({
      wasmBytes: wasm,
      intentId: 'intent-abc',
      authorTimestampMs: 1_700_000_000_123,
      cas,
      metering: 'bytecode',
      sovereign: true,
    })
    expect(meteredRes.exitCode).toBe(0)
    expect(meteredRes.viaJet).toBe(false)
    expect(meteredRes.stdout.byteLength).toBe(24)
    expect(new DataView(meteredRes.stdout.buffer, meteredRes.stdout.byteOffset).getBigUint64(0, true)).toBe(1_700_000_000_123n * 1_000_000n)
    expect(meteredRes.usage.wasmOps).toBeGreaterThan(0)
    expect(meteredRes.usage.pageWrites).toBeGreaterThanOrEqual(2)
    const root1 = meteredRes.committedPageRoots[1]!
    expect(root1).toMatch(/^[0-9a-f]{64}$/u)

    // Verify MerklePageFile written by WASM matches stdout bytes verbatim!
    const pf = new MerklePageFile({ dbRoot: root1, cas, partition: 'public', pageSize: 4096, onMissingCas: h => { throw new Error(h) } })
    expect(pf.readRange(4090, 24)).toEqual(meteredRes.stdout)

    // Cooperative unmetered mode produces bit-identical stdout & page root!
    const fastRes = await runWasiProcess({
      wasmBytes: wasm,
      intentId: 'intent-abc',
      authorTimestampMs: 1_700_000_000_123,
      cas,
      metering: 'none',
      sovereign: false,
    })
    expect(fastRes.stdout).toEqual(meteredRes.stdout)
    expect(fastRes.committedPageRoots[1]).toBe(root1)

    // Different intentId yields a different deterministic random stream
    const otherIntent = await runWasiProcess({
      wasmBytes: wasm,
      intentId: 'intent-xyz',
      authorTimestampMs: 1_700_000_000_123,
      cas,
      metering: 'bytecode',
      sovereign: true,
    })
    expect(bytesToHex(otherIntent.stdout.subarray(8))).not.toBe(bytesToHex(meteredRes.stdout.subarray(8)))

    // JetRegistry dispatch + auditMode bypass + differential quarantine
    const { usage: meteredUsage, viaJet: _viaJet, ...meteredValue } = meteredRes
    const registry = new JetRegistry()
    registry.register({
      jetId: 'test-wasi-jet',
      profileId: 'wasi-proc-v1',
      programHash,
      version: '1.0.0',
      invoke: () => ({ value: meteredValue, usage: meteredUsage, maxCallDepth: 1 }),
    })

    const viaJet = await runWasiProcess({
      wasmBytes: wasm,
      programHash,
      intentId: 'intent-abc',
      authorTimestampMs: 1_700_000_000_123,
      cas,
      jetRegistry: registry,
      auditMode: false,
    })
    expect(viaJet.viaJet).toBe(true)
    expect(viaJet.stdout).toEqual(meteredRes.stdout)
    expect(viaJet.usage).toEqual(meteredRes.usage)

    // The jet's reported usage is held to the canonical run's limits: over budget it fails as the
    // canonical run would, whatever value the jet returns.
    const smallFuel = meteredUsage.wasmOps - 1
    await expect(runWasiProcess({
      wasmBytes: wasm, programHash, intentId: 'intent-abc', authorTimestampMs: 1_700_000_000_123, cas, maxFuel: smallFuel, jetRegistry: registry,
    })).rejects.toThrow(/WASI_FUEL_EXHAUSTED/)
    await expect(runWasiProcess({
      wasmBytes: wasm, programHash, intentId: 'intent-abc', authorTimestampMs: 1_700_000_000_123, cas, maxFuel: smallFuel,
    })).rejects.toThrow(/WASI_FUEL_EXHAUSTED/)

    const audited = await runWasiProcess({
      wasmBytes: wasm,
      programHash,
      intentId: 'intent-abc',
      authorTimestampMs: 1_700_000_000_123,
      cas,
      jetRegistry: registry,
      auditMode: true,
    })
    expect(audited.viaJet).toBe(false)

    // Bad jet diverges -> verifyJetEquivalence automatically quarantines it!
    const badJet = {
      jetId: 'buggy-jet',
      profileId: 'wasi-proc-v1' as const,
      programHash,
      version: '1.0.1',
      invoke: () => ({ value: { exitCode: 99 }, usage: ZERO_USAGE, maxCallDepth: 0 }),
    }
    registry.register(badJet)
    const check = await verifyJetEquivalence({
      jet: badJet,
      canonical: () => ({ value: { exitCode: 0 }, usage: ZERO_USAGE, maxCallDepth: 0 }),
      inputs: [{ input: {}, ctx: {} }],
      registry,
    })
    expect(check.ok).toBe(false)
    expect(registry.isQuarantined('buggy-jet')).toBe(true)
    expect(registry.resolve(programHash, { profileId: 'wasi-proc-v1' })).toBeNull()
  })

  it('ends an infinite loop deterministically on fuel, and refuses a wall-clock watchdog on sovereign runs', async () => {
    // Minimal WASM module with `_start() { loop { br 0 } }` and a memory without a maximum.
    const typeSec = section(1, [1, 0x60, 0, 0])
    const funcSec = section(3, [1, 0])
    const memSec = section(5, [1, 0x00, 1])
    const exportSec = section(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 0])
    const body = [0, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b] // loop void; br 0; end; end
    const codeSec = section(10, [1, ...leb(body.length), ...body])
    const infiniteWasm = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...typeSec,
      ...funcSec,
      ...memSec,
      ...exportSec,
      ...codeSec,
    ])
    const base = { wasmBytes: infiniteWasm, intentId: 'infinite-loop-test', authorTimestampMs: 1_700_000_000_000, maxFuel: 100_000 }
    await expect(runWasiProcess(base)).rejects.toThrow(/WASI_FUEL_EXHAUSTED:100000/)
    await expect(runWasiProcess({ ...base, maxWallMs: 1_000 })).rejects.toThrow('WASI_WALL_CLOCK_FORBIDDEN_SOVEREIGN')
  })

  it('charges every byte a seek-then-write, a positioned write or a size change allocates', async () => {
    const slebBig = (n: bigint): number[] => {
      const out: number[] = []
      for (;;) {
        const b = Number(n & 0x7fn)
        n >>= 7n
        if ((n === 0n && (b & 0x40) === 0) || (n === -1n && (b & 0x40) !== 0)) { out.push(b); return out }
        out.push(b | 0x80)
      }
    }
    const build = (op: 'pwrite' | 'seek' | 'truncate', offset: bigint): Uint8Array => {
      const typeSec = section(1, [
        6,
        0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, // path_open
        0x60, 5, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 1, 0x7f, // fd_pwrite
        0x60, 4, 0x7f, 0x7e, 0x7f, 0x7f, 1, 0x7f, // fd_seek
        0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // fd_write
        0x60, 2, 0x7f, 0x7e, 1, 0x7f, // fd_filestat_set_size
        0x60, 0, 0,
      ])
      const importSec = section(2, [
        5,
        ...str('wasi_snapshot_preview1'), ...str('path_open'), 0x00, 0,
        ...str('wasi_snapshot_preview1'), ...str('fd_pwrite'), 0x00, 1,
        ...str('wasi_snapshot_preview1'), ...str('fd_seek'), 0x00, 2,
        ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, 3,
        ...str('wasi_snapshot_preview1'), ...str('fd_filestat_set_size'), 0x00, 4,
      ])
      const dataSec = section(11, [
        3,
        0, 0x41, ...sleb(0), 0x0b, 5, ...utf8('a.txt'),
        0, 0x41, ...sleb(32), 0x0b, 5, ...utf8('hello'),
        0, 0x41, ...sleb(48), 0x0b, 8, 32, 0, 0, 0, 5, 0, 0, 0,
      ])
      const opBody = op === 'pwrite'
        ? [0x20, 0, 0x41, ...sleb(48), 0x41, ...sleb(1), 0x42, ...slebBig(offset), 0x41, ...sleb(96), 0x10, 1, 0x1a]
        : op === 'seek'
          ? [0x20, 0, 0x42, ...slebBig(offset), 0x41, ...sleb(0), 0x41, ...sleb(104), 0x10, 2, 0x1a,
             0x20, 0, 0x41, ...sleb(48), 0x41, ...sleb(1), 0x41, ...sleb(96), 0x10, 3, 0x1a]
          : [0x20, 0, 0x42, ...slebBig(offset), 0x10, 4, 0x1a]
      const body = [
        1, 1, 0x7f,
        0x41, ...sleb(3), 0x41, ...sleb(0), 0x41, ...sleb(0), 0x41, ...sleb(5), 0x41, ...sleb(1),
        0x42, 0, 0x42, 0, 0x41, ...sleb(0), 0x41, ...sleb(80), 0x10, 0, 0x1a,
        0x41, ...sleb(80), 0x28, 2, 0, 0x21, 0,
        ...opBody,
        0x0b,
      ]
      return Uint8Array.from([
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        ...typeSec, ...importSec, ...section(3, [1, 5]), ...section(5, [1, 0x00, 1]),
        ...section(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 5]),
        ...section(10, [1, ...leb(body.length), ...body]), ...dataSec,
      ])
    }
    for (const op of ['pwrite', 'seek', 'truncate'] as const) {
      const small = await runWasiProcess({ wasmBytes: build(op, 1000n), intentId: `grow-${op}`, authorTimestampMs: 1 })
      expect(small.files['a.txt']?.byteLength, op).toBe(op === 'truncate' ? 1000 : 1005)
      expect(small.usage.casBytes, op).toBeGreaterThanOrEqual(1000)
      // 50 MB of zero fill is far past the 10M default budget: refused before it is allocated.
      await expect(runWasiProcess({ wasmBytes: build(op, 50_000_000n), intentId: `grow-${op}`, authorTimestampMs: 1 }), op)
        .rejects.toThrow(/WASI_FUEL_EXHAUSTED/)
    }
  })

  it('supports extended WASI filesystem syscalls (fd_pwrite, fd_pread, fd_readdir, path_rename)', async () => {
    // Minimal WASM module that writes a file via fd_pwrite, reads back via fd_pread, and renames it via path_rename
    // Imports:
    //  0: path_open(i32,i32,i32,i32,i32,i64,i64,i32,i32) -> i32
    //  1: fd_pwrite(i32,i32,i32,i64,i32) -> i32
    //  2: fd_pread(i32,i32,i32,i64,i32) -> i32
    //  3: path_rename(i32,i32,i32,i32,i32,i32) -> i32
    //  4: fd_write(i32,i32,i32,i32) -> i32
    const typeSec = section(1, [
      6,
      0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f,
      0x60, 5, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 1, 0x7f,
      0x60, 5, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 1, 0x7f,
      0x60, 6, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
      0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
      0x60, 0, 0,
    ])
    const importSec = section(2, [
      5,
      ...str('wasi_snapshot_preview1'), ...str('path_open'), 0x00, 0,
      ...str('wasi_snapshot_preview1'), ...str('fd_pwrite'), 0x00, 1,
      ...str('wasi_snapshot_preview1'), ...str('fd_pread'), 0x00, 2,
      ...str('wasi_snapshot_preview1'), ...str('path_rename'), 0x00, 3,
      ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, 4,
    ])
    const funcSec = section(3, [1, 5])
    const memSec = section(5, [1, 0x00, 1])
    const exportSec = section(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 5])
    // Memory layout:
    //   0..5: "a.txt" (5 bytes)
    //   16..21: "b.txt" (5 bytes)
    //   32..37: "hello" (5 bytes)
    //   48..55: write iov { ptr=32, len=5 }
    //   64..71: read iov { ptr=128, len=5 }
    //   80..83: opened fd out
    //   96..99: nwritten / nread out
    const dataSec = section(11, [
      4,
      0, 0x41, ...sleb(0), 0x0b, 5, ...utf8('a.txt'),
      0, 0x41, ...sleb(16), 0x0b, 5, ...utf8('b.txt'),
      0, 0x41, ...sleb(32), 0x0b, 5, ...utf8('hello'),
      0, 0x41, ...sleb(48), 0x0b, 24,
      32, 0, 0, 0, 5, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0,
      128, 0, 0, 0, 5, 0, 0, 0,
    ])
    const body = [
      1, 1, 0x7f, // local 0 = fd
      // path_open(fd=3, dirflags=0, path=0, pathLen=5, oflags=1(CREAT), rightsBase=0, rightsInh=0, fdflags=0, openedFdPtr=80)
      0x41, ...sleb(3), 0x41, ...sleb(0), 0x41, ...sleb(0), 0x41, ...sleb(5), 0x41, ...sleb(1),
      0x42, 0, 0x42, 0, 0x41, ...sleb(0), 0x41, ...sleb(80), 0x10, 0, 0x1a,
      // local 0 = i32.load(80)
      0x41, ...sleb(80), 0x28, 2, 0, 0x21, 0,
      // fd_pwrite(local 0, iov=48, 1, offset=4n, nwritten=96)
      0x20, 0, 0x41, ...sleb(48), 0x41, ...sleb(1), 0x42, 4, 0x41, ...sleb(96), 0x10, 1, 0x1a,
      // fd_pread(local 0, iov=64, 1, offset=4n, nread=96)
      0x20, 0, 0x41, ...sleb(64), 0x41, ...sleb(1), 0x42, 4, 0x41, ...sleb(96), 0x10, 2, 0x1a,
      // fd_write(1, iov=64, 1, nwritten=96) -> prints "hello"
      0x41, ...sleb(1), 0x41, ...sleb(64), 0x41, ...sleb(1), 0x41, ...sleb(96), 0x10, 4, 0x1a,
      // path_rename(3, 0, 5, 3, 16, 5) -> renames a.txt -> b.txt
      0x41, ...sleb(3), 0x41, ...sleb(0), 0x41, ...sleb(5), 0x41, ...sleb(3), 0x41, ...sleb(16), 0x41, ...sleb(5), 0x10, 3, 0x1a,
      0x0b,
    ]
    const codeSec = section(10, [1, ...leb(body.length), ...body])
    const wasm = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...typeSec,
      ...importSec,
      ...funcSec,
      ...memSec,
      ...exportSec,
      ...codeSec,
      ...dataSec,
    ])
    const res = await runWasiProcess({
      wasmBytes: wasm,
      programHash: bytesToHex(sha256Sync(wasm)),
      intentId: 'wasi-fs-ext-1',
      authorTimestampMs: 1_700_000_000_000,
      files: {},
    })
    expect(res.exitCode).toBe(0)
    expect(decodeUtf8(res.stdout)).toBe('hello')
    expect(res.files['a.txt']).toBeUndefined()
    expect(res.files['b.txt']?.byteLength).toBe(9)
    expect(decodeUtf8(res.files['b.txt']!.subarray(4, 9))).toBe('hello')
  })
})
