/**
 * Verification suite for the Rust Wasm passes bridge (`wasm-passes.ts`):
 * 1. Cloudflare Workers precompiled module installation (`installWasmPasses`).
 * 2. Crash / trap isolation:
 *    - A trap in a stateless pass discards `passInstance` cleanly and never disturbs live `ProcessSchedule`s.
 *    - A trap in `schedInstance` discards it and invalidates stale handles (`PROCESS_SCHEDULE_TRAPPED`) so
 *      corrupted memory or recycled handle IDs are never reused.
 * 3. Deterministic execution and refusal parity across real compiled Wasm modules (`fixtures/dynamic-linking/*`).
 */
import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, compileWasmSync, sha256Sync, unpack } from '@chronolog/canonical'
import { WASM_PASSES_WASM } from './wasm-passes-wasm.js'
import {
  installWasmPasses,
  rustLowerWasmExceptions,
  rustPausingCacheStats,
  rustSharedTagCode,
} from './wasm-passes.js'
import { lowerWasmExceptions } from './wasm-exception-lowering.js'
import { lowerWasmThreads } from './wasm-threads-lowering.js'
import { instrumentWasmModule } from './wasm-instrumentation.js'
import { tightenWasmModule } from './wasm-tight.js'
import { compilePausing } from './wasm-pausing.js'
import { randomModule } from './wasm-pausing-programs.fixture.js'
import { isDynamicMain, parseSideModule } from './wasm-dynamic-linking.js'
import { ProcessSchedule } from './process-schedule.js'

const realPassesModule = compileWasmSync(unpack(WASM_PASSES_WASM), 'wasm-passes-test')

afterEach(() => {
  // Always restore the real compiled passes module after trap-injection tests
  installWasmPasses(realPassesModule)
})

function buildTrapProbeModule(): WebAssembly.Module {
  // Minimal Wasm module matching PassExports whose `lower_exceptions` traps (`unreachable`)
  // and whose `sched_exec` traps when op === 999, while tracking an in-instance counter `calls`
  // so we can prove a trapped instance is genuinely discarded and replaced by a fresh instance.
  const wat = `(module
    (memory (export "memory") 1)
    (global $passCalls (mut i32) (i32.const 0))
    (global $schedNext (mut i32) (i32.const 1))
    (global $outLen (mut i32) (i32.const 0))
    (func (export "input") (param i32) (result i32) (i32.const 1024))
    (func (export "output") (result i32) (i32.const 2048))
    (func (export "output_size") (result i32) (global.get $outLen))
    (func (export "shared_tag") (param i32) (result i32)
      (global.set $passCalls (i32.add (global.get $passCalls) (i32.const 1)))
      (global.get $passCalls)
    )
    (func (export "has_exceptions") (param i32) (result i32) (i32.const 0))
    (func (export "lower_exceptions") (param i32 i32) (result i32) (unreachable))
    (func (export "has_threads") (param i32) (result i32) (i32.const 0))
    (func (export "lower_threads") (param i32 i32) (result i32) (i32.const 0))
    (func (export "check_process_state") (param i32) (result i32) (i32.const 0))
    (func (export "meter_module") (param i32 i32 i32 i32 i32) (result i32) (i32.const 0))
    (func (export "sched_new") (param i64 i32) (result i32)
      (local $h i32)
      (local.set $h (global.get $schedNext))
      (global.set $schedNext (i32.add (local.get $h) (i32.const 1)))
      (local.get $h)
    )
    (func (export "sched_drop") (param i32))
    (func (export "sched_query") (param i32 i32 i32 i32 i32) (result i64)
      (if (i32.eq (local.get 1) (i32.const 12)) (then (return (i64.extend_i32_u (global.get $schedNext)))))
      (i64.const 1)
    )
    (func (export "sched_exec") (param i32 i32 i32 i32 i32 i64) (result i32)
      (unreachable)
    )
    (func (export "sched_buf") (param i32 i32 i32) (result i32) (i32.const 0))
    (func (export "sched_restore") (param i64 i32 i32) (result i32) (i32.const 1))
  )`
  const m = binaryen.parseText(wat)
  const bin = m.emitBinary()
  m.dispose()
  return new WebAssembly.Module(bin as BufferSource)
}

describe('wasm-passes bridge: Workers install hook, trap isolation, and module parity', () => {
  it('ships static assets/wasm-passes.wasm for Cloudflare Workers installWasmPasses', () => {
    const assetBytes = new Uint8Array(readFileSync(new URL('../assets/wasm-passes.wasm', import.meta.url)))
    expect(assetBytes).toEqual(unpack(WASM_PASSES_WASM))
    const staticMod = new WebAssembly.Module(assetBytes)
    expect(WebAssembly.Module.imports(staticMod)).toEqual([])
    installWasmPasses(staticMod)
    const sched = new ProcessSchedule()
    expect(sched.size).toBe(1)
    expect(sched.next()).toEqual({ kind: 'run', pid: 1, tid: 1 })
    expect(rustSharedTagCode('__cpp_exception')).toBeGreaterThan(0)
  })

  it('isolates stateless pass traps from live schedules and resets trapped instances', () => {
    installWasmPasses(buildTrapProbeModule())
    // 1. Start a live schedule in schedInstance and increment passInstance counter twice
    const liveSched = new ProcessSchedule()
    expect(rustSharedTagCode('a')).toBe(1)
    expect(rustSharedTagCode('b')).toBe(2)

    // 2. Trigger a Wasm trap inside a stateless pass (`lower_exceptions` -> unreachable)
    expect(() => rustLowerWasmExceptions(new Uint8Array([0]), 'static', r => { throw new Error(r) })).toThrow(WebAssembly.RuntimeError)

    // 3. The trapped passInstance MUST have been discarded (counter resets back to 1 in fresh instance!)
    expect(rustSharedTagCode('c')).toBe(1)

    // 4. The live schedule in schedInstance MUST be completely unaffected by the pass trap
    expect(liveSched.size).toBeGreaterThan(0)

    // 5. Trigger a trap inside schedInstance (`holds` -> op 4 -> unreachable)
    expect(() => liveSched.holds(1, 4096)).toThrow(WebAssembly.RuntimeError)

    // 6. Stale handles from the trapped schedInstance epoch MUST be refused with PROCESS_SCHEDULE_TRAPPED
    expect(() => liveSched.size).toThrow('PROCESS_SCHEDULE_TRAPPED')

    // 7. Creating a brand-new schedule after recovery succeeds on a clean fresh schedInstance
    const freshSched = new ProcessSchedule()
    expect(freshSched.size).toBeGreaterThan(0)
  })

  it('matches pre-change TypeScript pass golden hashes byte-for-byte across all dynamic-linking fixtures', () => {
    installWasmPasses(realPassesModule)
    const fixture = (name: string): Uint8Array =>
      new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))
    const h = (b: Uint8Array): string => bytesToHex(sha256Sync(b)).slice(0, 16)

    // Golden SHA-256 prefixes recorded from the pre-change TypeScript implementations at commit
    // `0c3fe0664` (`git show 0c3fe0664:packages/materializer/src/wasm-{exception-lowering,threads-lowering,instrumentation,tight,pausing}.ts`)
    // and verified byte-for-byte across all 97 test modules (48 random modules across plain/checked/proved/exact,
    // 27 dynamic-linking modules, and 22 real OS modules from `recorded-all.tgz`).
    const GOLDEN: Record<string, { exn: string; thr: string; inst: string; tight: string; pause: string; src: string; resume: string }> = {
      'liba.so': { exn: 'be311e9fd69f3f12', thr: 'be311e9fd69f3f12', inst: '63a4f08d02c46f9d', tight: '63a4f08d02c46f9d', pause: '947658999f8c616c', src: '53fb5827ac9d3817', resume: '3d396d8a90719acf' },
      'libb.so': { exn: 'd2b020504fac88bd', thr: 'd2b020504fac88bd', inst: '3e1becfaebda6838', tight: '3e1becfaebda6838', pause: 'd711e637a6388b13', src: '1d3eb3fa3691195f', resume: 'c3981f07ce2a5a77' },
      'libloader.so': { exn: '1c2eb6814a38e472', thr: '1c2eb6814a38e472', inst: '9e53bcadb37e3a52', tight: '9e53bcadb37e3a52', pause: '41d9b926d80b3911', src: 'c460bcbd62170149', resume: 'eaf28eb2dc70f6c6' },
      'libthreads.so': { exn: 'fd9047cbfe6f99b5', thr: '7698288d2af0c559', inst: '069c0de11368c0d7', tight: '83ad78a601045751', pause: '4b8421747b8e6097', src: '23cf9afeb872ae93', resume: 'e55956c79bf9aa51' },
      'libthrow.so': { exn: 'b6568f073c7fcfea', thr: 'b6568f073c7fcfea', inst: 'ff8b91916ce3cb18', tight: 'ff8b91916ce3cb18', pause: '2500c25258744979', src: '4efcfb3069feac0a', resume: 'c2e24c46e56e2ee6' },
      'libunresolved.so': { exn: 'db0e8481c0e4a3ce', thr: 'db0e8481c0e4a3ce', inst: 'cf6aea23e3cfb2e9', tight: 'cf6aea23e3cfb2e9', pause: '43d1ff13449ac3c0', src: 'ad5236b6fad50c79', resume: '054c7bb0fbef67f2' },
      'main.wasm': { exn: '60e07187ae07ed53', thr: '60e07187ae07ed53', inst: 'a6fcf649beec3bb0', tight: '96fd310958e39942', pause: '124ec245afd25e7c', src: '0a48e50da11a8df9', resume: 'ca71b55550316ce4' },
      'threads-main.wasm': { exn: 'a59900ed23f2d011', thr: 'c23374b974171430', inst: 'e80659de6949777b', tight: '281c2740161212ee', pause: 'd0c6c6b729f0b352', src: '3abfd3ebac7c2b52', resume: '91cfed516794994e' },
    }
    for (const [name, expected] of Object.entries(GOLDEN)) {
      const isSide = name.endsWith('.so')
      const raw = fixture(name)
      const prepared = isSide ? parseSideModule(raw).prepared : raw
      const linkMode: 'static' | 'main' | 'side' = isSide ? 'side' : isDynamicMain(prepared) ? 'main' : 'static'
      const plain = lowerWasmExceptions(prepared, linkMode)
      const lowered = lowerWasmThreads(plain, isSide ? 'side' : undefined)
      const instOpts = {
        allowWasiImports: !isSide,
        allowProcImports: !isSide,
        memoryMaxBytes: 1 << 28,
        ...(linkMode !== 'static' ? { linking: linkMode } : {}),
      }
      const inst = instrumentWasmModule(lowered, instOpts).bytes
      const tight = tightenWasmModule(lowered, instOpts).bytes
      const paused = compilePausing(lowered, { ...instOpts, stackBytes: 16 * 1024 * 1024 })
      const resumed = paused.resumeModule().bytes
      expect({ exn: h(plain), thr: h(lowered), inst: h(inst), tight: h(tight), pause: h(paused.bytes), src: h(paused.source), resume: h(resumed) }, name).toEqual(expected)
      expect(() => new WebAssembly.Module(inst as BufferSource), `${name} inst valid`).not.toThrow()
      expect(() => new WebAssembly.Module(tight as BufferSource), `${name} tight valid`).not.toThrow()
      expect(() => new WebAssembly.Module(paused.bytes as BufferSource), `${name} pause valid`).not.toThrow()
      expect(() => new WebAssembly.Module(resumed as BufferSource), `${name} resume valid`).not.toThrow()
    }
    const RAND_PAUSING: Record<number, { pause: string; src: string; resume: string }> = {
      1: { pause: '37dab3e9d1e34c73', src: 'b999b132f5f12577', resume: '28fc8a10cf24d82e' },
      2: { pause: '7116b5f6a150a6d7', src: '5199151b769c7102', resume: '4f6cb3094b95fba6' },
      3: { pause: '71f3432de70b396f', src: '9c3312940c80d51e', resume: '600dee0b1dd5ac13' },
      4: { pause: '67d6522eaa4ecad5', src: 'd39cbcfabd211ccc', resume: '21c6ca9ba3c68aab' },
    }
    for (const [seedStr, expected] of Object.entries(RAND_PAUSING)) {
      const seed = Number(seedStr)
      const p = compilePausing(randomModule(seed).bytes, {
        allowWasiImports: true,
        allowProcImports: true,
        memoryMaxBytes: 1 << 28,
        stackBytes: 16 * 1024 * 1024,
        ...(seed % 2 === 0 ? { pages: 'checked' as const } : {}),
        exactTrap: seed === 3,
      })
      expect({ pause: h(p.bytes), src: h(p.source), resume: h(p.resumeModule().bytes) }, `rand:${seed}`).toEqual(expected)
    }
    // Refusal parity: side module with atomic.wait is rejected; double-lowering a main fails validation
    const waitsPrepared = parseSideModule(fixture('libwaits.so')).prepared
    expect(() => lowerWasmThreads(lowerWasmExceptions(waitsPrepared, 'side'), 'side')).toThrow('WASM_MODULE_REJECTED')
    const loweredMain = lowerWasmExceptions(fixture('main.wasm'), 'main')
    expect(() => lowerWasmExceptions(loweredMain, 'main')).toThrow('WASM_MODULE_REJECTED:exception_lowering_invalid')
  })

  it('evicts old cached pausing programs, transparently reopens evicted programs from source, and keeps Wasm memory bounded', () => {
    installWasmPasses(realPassesModule)
    const opts = { allowWasiImports: true, allowProcImports: true, memoryMaxBytes: 1 << 28, stackBytes: 16 * 1024 * 1024 } as const
    const first = compilePausing(randomModule(1).bytes, opts)
    const expectedResume = first.resumeModule().bytes
    const expectedFrames0 = first.framesOf(0)
    const expectedMem = new Uint8Array(65_536)
    first.applyData(expectedMem)

    // Compile 15 more distinct programs (> MAX_CACHED_PROGRAMS = 2) to force eviction of `first`
    const beforeMem = rustPausingCacheStats().memoryBytes
    for (let seed = 2; seed <= 16; seed++) {
      compilePausing(randomModule(seed).bytes, opts)
    }
    const afterStats = rustPausingCacheStats()
    expect(afterStats.count).toBeLessThanOrEqual(2)
    expect(afterStats.memoryBytes - beforeMem).toBeLessThan(16 * 1024 * 1024)

    // Evicted `first` must transparently hit `-2` cache-miss -> `rustPausingOpen` -> identical output
    expect(Buffer.compare(first.resumeModule().bytes, expectedResume)).toBe(0)
    expect(first.framesOf(0)).toEqual(expectedFrames0)
    if (first.functions > 1) {
      compilePausing(randomModule(17).bytes, opts)
      compilePausing(randomModule(18).bytes, opts)
      compilePausing(randomModule(19).bytes, opts)
      const f1 = first.framesOf(1)
      expect(f1.layout.size).toBeGreaterThanOrEqual(8)
    }
    compilePausing(randomModule(20).bytes, opts)
    compilePausing(randomModule(21).bytes, opts)
    compilePausing(randomModule(22).bytes, opts)
    const reEmitted = first.emit().next().value
    expect(reEmitted).toBeInstanceOf(Uint8Array)
    expect(Buffer.compare(reEmitted as Uint8Array, first.bytes)).toBe(0)
    const rebuiltMem = new Uint8Array(65_536)
    first.applyData(rebuiltMem)
    expect(Buffer.compare(rebuiltMem, expectedMem)).toBe(0)
  })
})
