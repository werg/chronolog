// A long-running job (docs/WASI_PROCESSES.md, "A long-running job"): its processes take turns within a step and between steps,
// and what they do is the same however the steps are cut and wherever each of them is kept.
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import binaryen from 'binaryen'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, decodeCasNode, MemoryBytesStore, parseCasRef, putPackageDag, readCasClosure } from '@chronolog/records'
import { wasmCheckpointParts } from './wasm-checkpoint-parts.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { continuationBuildKey, emittedBuildKey } from './program-builds.js'
import { createInProcessSandbox } from './reducer-host-local.js'
import { emitWasmContinuationModule } from './wasm-continuation-prototype.js'
import { clearSideBuilds, clearWarmContinuationInstances, createEmittedModuleBuilds, putWasmContinuationProgram, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

afterEach(() => { clearWarmContinuationInstances() })

function wasm(wat: string): Uint8Array {
  const imports = wat.match(/^\s*\(import .*$/gmu) ?? []
  const module = binaryen.parseText(wat.replace(/^\s*\(import .*$/gmu, '').replace('(module', () => ['(module', ...imports].join('\n')))
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

const PRELUDE = `
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
  (import "wasi_ext" "setsid" (func $setsid (param i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 2)
  (data (i32.const 64) "child ")
  (data (i32.const 80) "parent ")
  (func $put (param $fd i32) (param $at i32) (param $n i32)
    (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (local.get $n))
    (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $num (param $n i32)
    (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 514) (i32.const 32))
    (call $put (i32.const 1) (i32.const 512) (i32.const 3)))
  ;; The PID (0 in the child) goes to 32
  (func $dofork (result i32)
    (if (call $fork (i32.const 0) (i32.const 32)) (then (return (i32.const -1))))
    (i32.load (i32.const 32)))`

const FORKS = `(module ${PRELUDE}
  (global $g (mut i32) (i32.const 11))
  (func $inner (param $local i32)
    (local $pid i32)
    (local.set $pid (call $dofork))
    (if (i32.eqz (local.get $pid)) (then
      (call $num (local.get $local)) (call $num (global.get $g)) (call $num (i32.load (i32.const 40)))
      (global.set $g (i32.const 90)) (i32.store (i32.const 40) (i32.const 91))
      (call $put (i32.load (i32.const 20)) (i32.const 64) (i32.const 6))
      (call $exit (i32.const 7))))
    (call $num (local.get $local)) (call $num (global.get $g)) (call $num (i32.load (i32.const 40)))
    (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 32))
    (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $put (i32.const 1) (i32.const 600) (i32.load (i32.const 8)))
    (call $num (local.get $pid))
    (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
    (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8))))
  (func (export "_start")
    (drop (call $pipe (i32.const 16) (i32.const 0)))
    (i32.store (i32.const 40) (i32.const 12))
    (global.set $g (i32.const 21))
    (call $inner (i32.const 31))
    (call $put (i32.const 1) (i32.const 80) (i32.const 7))))`


const CALLS = `
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
  (func $sleep (param $ms i32)
    (memory.fill (i32.const 700) (i32.const 0) (i32.const 48))
    (i32.store (i32.const 716) (i32.const 1))
    (i64.store (i32.const 724) (i64.mul (i64.extend_i32_u (local.get $ms)) (i64.const 1000000)))
    (drop (call $poll (i32.const 700) (i32.const 800) (i32.const 1) (i32.const 840))))
  ;; Reads up to 32 bytes of standard input to 600 and writes them
  (func $echo
    (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 32))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $put (i32.const 1) (i32.const 600) (i32.load (i32.const 8))))`

type Memory = 'warm' | 'cold' | 'eager'
interface Job { readonly cas: ContentAddressedStore; readonly step: (quantum: Record<string, JsonValue>, how?: { readonly memory?: Memory; readonly timeMs?: number }) => Promise<WasiProcV3QuantumOutput & { readonly rejected?: string }> }

async function job(program: string, { packages = {}, residency = true }: { packages?: Record<string, string>; residency?: boolean } = {}): Promise<Job> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), limits = { maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024 }
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 256 * 1024, maxFuel: 1_000_000_000,
    program: await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm(program), { ...limits, allowWasi: true, residency }), 'public'),
    packages: Object.fromEntries(await Promise.all(Object.entries(packages).map(async ([name, wat]) => [name, casRef(await cas.put(wasm(wat), [], 'public'))]))),
  }
  return { cas, step: async (quantum, { memory = 'warm', timeMs = 1_000 } = {}) => {
    if (memory !== 'warm') clearWarmContinuationInstances()
    const { output } = await executeWasiProcV3({
      cas, descriptor, partition: 'public', context: {}, ...(memory === 'eager' ? { memory: 'eager' as const } : {}),
      inputs: { timeMs, elapsedMs: timeMs - 1_000, quantum: { entry: '_start', argv: ['job'], tty: { cols: 80, rows: 24, raw: true }, ...quantum } },
    })
    return output as never
  } }
}
/** Steps of `quantumFuel` until it ends or waits: every output. */
async function runAll({ step }: Job, quantumFuel: number, memory: Memory = 'warm', save = false): Promise<WasiProcV3QuantumOutput[]> {
  const given = { quantumFuel, ...(save ? { save } : {}) }, all = [await step(given, { memory })]
  while (all.at(-1)!.waitReason === 'quantum') all.push(await step({ ...given, checkpointRoot: all.at(-1)!.checkpointRoot! }, { memory }))
  return all
}

describe('a job in steps', () => {
  it.each([true, false])('copies a process with fork, and is the same in one step and in many, kept, loaded and filled (page checks: %s)', async residency => {
    const forks = await job(FORKS, { residency }), whole = await runAll(forks, 100_000_000)
    expect(whole).toHaveLength(1)
    expect(whole[0]).toMatchObject({ status: 'exited', exitCode: 0, stdout: '31 21 12 31 21 12 child 02 07 parent ' })
    const warm = await runAll(forks, 150)
    expect(warm.length).toBeGreaterThan(3)
    expect(warm.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: whole[0]!.stdout })
    expect(warm.some(out => out.processes?.length === 2)).toBe(true)
    for (const memory of ['cold', 'eager'] as const) expect(await runAll(forks, 150, memory)).toEqual(warm)
  })

  it('runs a program from a package beside its parent, which hears how it crashed and goes on', async () => {
    const crash = `(module ${PRELUDE} (func (export "_start") (call $put (i32.const 1) (i32.const 64) (i32.const 6)) (unreachable)))`
    const parent = await job(`(module ${PRELUDE} ${CALLS} (data (i32.const 96) "/pkg/crash")
      (func (export "_start")
        (call $num (call $spawn (i32.const 96) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
        (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
        (call $num (i32.load (i32.const 36)))
        (i32.store8 (i32.const 100) (i32.const 88))
        (call $num (call $spawn (i32.const 96) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))))`, { packages: { crash } })
    // SIGILL; then ENOENT for a name that no package has
    const [whole] = await runAll(parent, 100_000_000)
    expect(whole).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'child 00 04 44 ' })
    const warm = await runAll(parent, 400)
    expect(warm.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: whole!.stdout })
    expect(await runAll(parent, 400, 'cold')).toEqual(warm)
  })

  it('takes input for one process while another sleeps in the background, and goes on with that one after the first has ended', async () => {
    const { step } = await job(`(module (import "wasi_ext" "setpgid" (func $setpgid (param i32 i32) (result i32))) ${PRELUDE} ${CALLS}
      (func (export "_start")
        (if (i32.eqz (call $dofork)) (then (drop (call $setpgid (i32.const 0) (i32.const 0))) (call $sleep (i32.const 50)) (call $put (i32.const 1) (i32.const 64) (i32.const 6)) (call $exit (i32.const 3))))
        (call $echo) (call $echo) (call $exit (i32.const 5))))`)
    const first = await step({}, { timeMs: 1_000 })
    expect(first).toMatchObject({ status: 'suspended', waitReason: 'input', waitTimeoutMs: 50, stdout: '' })
    const typed = await step({ checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'one ' }] }, { timeMs: 1_010, memory: 'cold' })
    expect(typed).toMatchObject({ status: 'suspended', waitReason: 'input', waitTimeoutMs: 40, stdout: 'one ' })
    const ended = await step({ checkpointRoot: typed.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'two ' }] }, { timeMs: 1_020 })
    expect(ended).toMatchObject({ status: 'suspended', waitTimeoutMs: 30, stdout: 'one two ', leader: { exitCode: 5 } })
    // Too early: nothing happens
    const early = await step({ checkpointRoot: ended.checkpointRoot! }, { timeMs: 1_049 })
    expect(early).toMatchObject({ status: 'suspended', waitTimeoutMs: 1, quantumFuelUsed: 0 })
    expect(await step({ checkpointRoot: early.checkpointRoot! }, { timeMs: 1_050, memory: 'cold' })).toMatchObject({ status: 'exited', exitCode: 5, stdout: 'one two child ' })
  })

  it('ends the process group at the terminal at Ctrl-C, and leaves a session of its own alone', async () => {
    const spins = `(loop $on (br $on))`
    const waits = await job(`(module ${PRELUDE} (func (export "_start") (local $pid i32)
      (if (i32.eqz (local.tee $pid (call $dofork))) (then ${spins}))
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))))`)
    const running = await waits.step({ quantumFuel: 3_000_000 })
    expect(running).toMatchObject({ status: 'suspended', waitReason: 'quantum', processes: [{ pid: 1, state: 'ready' }, { pid: 2, ppid: 1, state: 'ready' }] })
    const signal = [{ kind: 'signal', signal: 'SIGINT', signo: 2 }]
    expect(await waits.step({ quantumFuel: 3_000_000, checkpointRoot: running.checkpointRoot!, deliveries: signal })).toMatchObject({ status: 'exited', exitCode: 130, signal: 2 })
    const prompt = await job(`(module ${PRELUDE} ${CALLS} (func (export "_start")
      (if (i32.eqz (call $dofork)) (then (drop (call $setsid (i32.const 36)))
        (call $sleep (i32.const 50)) (call $put (i32.const 1) (i32.const 64) (i32.const 6)) (call $exit (i32.const 0))))
      (call $echo)))`)
    const idle = await prompt.step({}), left = await prompt.step({ checkpointRoot: idle.checkpointRoot!, deliveries: signal })
    expect(left).toMatchObject({ status: 'suspended', leader: { exitCode: 130, signal: 2 }, processes: [{ pid: 2, ppid: 0 }] })
    expect(await prompt.step({ checkpointRoot: left.checkpointRoot! }, { timeMs: 1_050 })).toMatchObject({ status: 'exited', exitCode: 130, stdout: 'child ' })
  })

  it('gives the terminal to a process group, which Ctrl-C then ends alone, and keeps groups from step to step', async () => {
    const imports = `(import "wasi_ext" "proc_group" (func $group (param i32 i32) (result i32)))
      (import "wasi_ext" "setpgid" (func $setpgid (param i32 i32) (result i32)))
      (import "wasi_ext" "tty_group" (func $tty (param i32 i32) (result i32)))
      (import "wasi_ext" "tty_set_group" (func $give (param i32 i32) (result i32)))
      (import "wasi_ext" "proc_kill" (func $kill (param i32 i32) (result i32)))
      (import "wasi_ext" "sig_catch" (func $catch (param i32 i32 i32 i32) (result i32)))`
    // As a shell does: a command in a group of its own has the terminal while it runs, and the shell, which ignores SIGTTOU for that, has it back after
    const shell = await job(`(module ${imports} ${PRELUDE} ${CALLS} (func (export "_start") (local $pid i32)
      (drop (call $catch (i32.const 0) (i32.const 0) (i32.const 0x200000) (i32.const 0)))
      (drop (call $tty (i32.const 0) (i32.const 40))) (call $num (i32.load (i32.const 40)))
      (if (i32.eqz (local.tee $pid (call $dofork))) (then (drop (call $setpgid (i32.const 0) (i32.const 0)))
        (if (i32.eqz (call $dofork)) (then (call $sleep (i32.const 60000))))
        (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))))
      (call $num (call $give (i32.const 0) (i32.const 77)))
      (call $num (call $give (i32.const 0) (local.get $pid)))
      (drop (call $tty (i32.const 0) (i32.const 40))) (call $num (i32.load (i32.const 40)))
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (call $num (i32.load (i32.const 36)))
      (call $num (call $kill (i32.sub (i32.const 0) (local.get $pid)) (i32.const 0)))
      (call $num (call $give (i32.const 0) (i32.const 1)))
      (drop (call $tty (i32.const 0) (i32.const 40))) (call $num (i32.load (i32.const 40)))))`)
    for (const memory of ['warm', 'cold'] as const) {
      const running = await shell.step({}, { memory })
      expect(running).toMatchObject({ status: 'suspended', stdout: '01 63 00 02 ' })
      expect(running.processes).toHaveLength(3)
      const deliveries = [{ kind: 'signal', signal: 'SIGINT', signo: 2 }]
      expect(await shell.step({ checkpointRoot: running.checkpointRoot!, deliveries }, { memory }))
        .toMatchObject({ status: 'exited', exitCode: 0, stdout: '01 63 00 02 02 71 00 01 ' })
    }
  })

  it('begins the time of a poll anew after a signal has ended the one before', async () => {
    const { step } = await job(`(module ${PRELUDE} ${CALLS}
      (func (export "raise") (param i32) (result i32) (call $put (i32.const 1) (i32.const 64) (i32.const 6)) (i32.const 0))
      (func (export "_start") (call $sleep (i32.const 50)) (call $sleep (i32.const 50)) (call $put (i32.const 1) (i32.const 80) (i32.const 7))))`)
    const first = await step({}, { timeMs: 1_000 })
    expect(first).toMatchObject({ status: 'suspended', waitTimeoutMs: 50 })
    const second = await step({ checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'signal', signal: 'SIGINT', signo: 2 }] }, { timeMs: 1_040, memory: 'cold' })
    expect(second).toMatchObject({ status: 'suspended', waitTimeoutMs: 50, stdout: 'child ' })
    expect(await step({ checkpointRoot: second.checkpointRoot! }, { timeMs: 1_090 })).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'child parent ' })
  })

  it('stores what a step emitted once it has answered, not before', async () => {
    const bytes = wasm(`(module ${PRELUDE} (func (export "_start") (call $put (i32.const 1) (i32.const 64) (i32.const 6))))`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const program = await compileWasmContinuation(bytes, { allowWasi: true, maxMemoryBytes: 256 * 1024, polls: 'io+fuel', residency: true })
    const variant = { pages: true, exactTrap: false, importMemory: true }, kept: string[] = []
    const builds = { find: () => undefined, built: () => undefined, own: () => undefined, keep: (key: string) => { kept.push(key) } }
    // As the emitting thread leaves it: made here, and stored by nobody yet
    createEmittedModuleBuilds({ cas, partition: 'public', builds }).made!(program.preparedHash, variant, emitWasmContinuationModule(program, variant))
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 256 * 1024, maxFuel: 1_000_000, program: await putWasmContinuationProgram(cas, program, 'public') }
    const job = { kind: 'wasi-proc-v3', descriptor, inputs: { quantum: { entry: '_start' } }, context: {}, partition: 'public' } as const
    const result = await createInProcessSandbox().runJob(job, { cas, programBuilds: builds })
    expect(result.output).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'child ' })
    expect(kept).toEqual([])
    await vi.waitFor(() => expect(kept).toEqual([emittedBuildKey(program.preparedHash, variant)]))
  })

  it('takes the build that a package has ready for its program, with the same outcome as one that this device makes', async () => {
    const child = wasm(`(module ${PRELUDE} (func (export "_start") (call $put (i32.const 1) (i32.const 64) (i32.const 6))))`)
    const parent = (path: string) => wasm(`(module ${PRELUDE} ${CALLS} (data (i32.const 96) "${path}") (func (export "_start")
      (call $num (call $spawn (i32.const 96) (i32.const ${path.length}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
      (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))))`)
    const run = async (ready: boolean, path = '/pkg/p') => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), limits = { allowWasi: true, maxMemoryBytes: 256 * 1024 }
      const put = async (bytes: Uint8Array) => putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { ...limits, polls: 'io+fuel', residency: true }), 'public')
      const { ref } = await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { 'bin/p.wasm': child, 'bin/q.wasm': child }, tool: { bin: { p: 'bin/p.wasm' }, ...(ready ? { continuation: { p: await put(child) } } : {}) } }, 'public')
      const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 256 * 1024, maxFuel: 10_000_000, program: await put(parent(path)), packages: { p: ref } }
      clearSideBuilds()
      resetPerfCounters()
      const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } } })
      return { output, made: perfCounters()['wasi-proc-v3.program-built'] ?? 0 }
    }
    const made = await run(false)
    expect(made).toMatchObject({ output: { status: 'exited', exitCode: 0, stdout: 'child 00 ' }, made: 1 })
    expect(await run(true)).toEqual({ ...made, made: 0 })
    // The same program by the path of its file, as Python's `sys.executable` names it. Another file of the package is not its command
    const file = await run(false, '/pkg/p/bin/p.wasm')
    expect(file).toMatchObject({ output: { status: 'exited', exitCode: 0, stdout: 'child 00 ' }, made: 1 })
    expect(await run(true, '/pkg/p/bin/p.wasm')).toEqual({ ...file, made: 0 })
    expect(await run(true, '/pkg/p/bin/q.wasm')).toMatchObject({ output: { stdout: 'child 00 ' }, made: 1 })
  })

  // A package's word for what a program compiles to counts for the runs that pin the package, and no others
  it('gives a build that a package pins for a program only to runs that pin it', async () => {
    const child = wasm(`(module ${PRELUDE} (func (export "_start") (call $put (i32.const 1) (i32.const 64) (i32.const 6))))`)
    const other = wasm(`(module ${PRELUDE} (func (export "_start") (call $put (i32.const 1) (i32.const 80) (i32.const 7))))`)
    const parent = wasm(`(module ${PRELUDE} ${CALLS} (data (i32.const 96) "/pkg/p") (func (export "_start")
      (drop (call $spawn (i32.const 96) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
      (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))))`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), limits = { allowWasi: true, maxMemoryBytes: 256 * 1024 }
    const compile = { ...limits, polls: 'io+fuel', residency: true } as const
    const sourceHash = bytesToHex(sha256Sync(child))
    const forged = await putWasmContinuationProgram(cas, { ...await compileWasmContinuation(other, compile), sourceHash }, 'public')
    const run = async (builds?: Record<string, string>) => {
      const { ref } = await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { 'bin/p.wasm': child }, tool: { bin: { p: 'bin/p.wasm' }, ...(builds === undefined ? {} : { builds }) } }, 'public')
      const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 256 * 1024, maxFuel: 10_000_000, program: await putWasmContinuationProgram(cas, await compileWasmContinuation(parent, compile), 'public'), packages: { p: ref } }
      return (await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } } })).output
    }
    clearSideBuilds()
    expect(await run({ [continuationBuildKey(sourceHash, compile)]: forged })).toMatchObject({ stdout: 'parent ' })
    expect(await run()).toMatchObject({ stdout: 'child ' })
  })

  it('reads and hashes a program that it starts again only the first time', async () => {
    const child = wasm(`(module ${PRELUDE} (func (export "_start") (call $put (i32.const 1) (i32.const 64) (i32.const 6))))`)
    const start = `(drop (call $spawn (i32.const 96) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
      (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))`
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), { ref } = await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { 'bin/p.wasm': child }, tool: { bin: { p: 'bin/p.wasm' } } }, 'public')
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm(`(module ${PRELUDE} ${CALLS} (data (i32.const 96) "/pkg/p") (func (export "_start") ${start} ${start} ${start}))`),
      { allowWasi: true, maxMemoryBytes: 256 * 1024, polls: 'io+fuel', residency: true }), 'public')
    clearSideBuilds()
    resetPerfCounters()
    const { output } = await executeWasiProcV3({ cas, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 256 * 1024, maxFuel: 10_000_000, program, packages: { p: ref } } })
    expect(output).toMatchObject({ status: 'exited', stdout: 'child child child ' })
    expect([perfCounters()['wasi-proc-v3.program-read'], perfCounters()['wasi-proc-v3.program-built']]).toEqual([1, 1])
  })

  it.each(['/pkg/p', '/pkg/p/bin/p.wasm'])('loads the program of a child, %s, while its parent waits: what the step did before is not done again', async path => {
    const child = wasm(`(module ${PRELUDE} (func (export "_start") (call $put (i32.const 1) (i32.const 64) (i32.const 6))) (func ${'(drop (i64.const 123456789012345678))'.repeat(120_000)}))`)
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const { ref } = await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { 'bin/p.wasm': child }, tool: { bin: { p: 'bin/p.wasm' } } }, 'public')
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm(`(module ${PRELUDE} ${CALLS} (data (i32.const 96) "${path}") (func (export "_start")
      (drop (call $spawn (i32.const 96) (i32.const ${path.length}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
      (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))))`), { allowWasi: true, maxMemoryBytes: 4 << 20, polls: 'io+fuel', residency: true }), 'public')
    const run = async (on: ContentAddressedStore) => {
      clearSideBuilds()
      resetPerfCounters()
      const { output } = await executeWasiProcV3({ cas: on, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } },
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 4 << 20, maxFuel: 10_000_000, program, packages: { p: ref } } })
      return { output, pauses: perfCounters()['wasi-proc-v3.fault-pause'] ?? 0, restarts: perfCounters()['wasi-proc-v3.fault-restart'] ?? 0 }
    }
    const warm = await run(cas), cold = await run(new ContentAddressedStore({ store }))
    expect(warm.output).toMatchObject({ status: 'exited', stdout: 'child ' })
    expect(cold.output).toEqual(warm.output)
    expect(cold.pauses).toBeGreaterThan(0)
    expect(cold.restarts).toBe(0)
  })

  it('keeps the descriptors that a single process has duplicated', async () => {
    const { step } = await job(`(module ${PRELUDE} ${CALLS}
      (import "wasi_ext" "dup2" (func $dup2 (param i32 i32 i32) (result i32)))
      (func (export "_start") (call $num (call $dup2 (i32.const 1) (i32.const 9) (i32.const 0))) (call $echo) (call $put (i32.const 9) (i32.const 64) (i32.const 6))))`)
    const first = await step({})
    expect(first).toMatchObject({ status: 'suspended', waitReason: 'stdin', stdout: '00 ' })
    expect(await step({ checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'one ' }] }, { memory: 'cold' })).toMatchObject({ status: 'exited', exitCode: 0, stdout: '00 one child ' })
  })

  it.each(['/pkg/p', '/pkg/p/bin/p.wasm'])('goes on elsewhere with a child from %s whose converted program the checkpoint names and does not bring', async path => {
    const child = wasm(`(module ${PRELUDE} ${CALLS} (func (export "_start") (call $echo) (call $put (i32.const 1) (i32.const 64) (i32.const 6))))`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { ref } = await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { 'bin/p.wasm': child }, tool: { bin: { p: 'bin/p.wasm' } } }, 'public')
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm(`(module ${PRELUDE} ${CALLS} (data (i32.const 96) "${path}") (func (export "_start")
      (drop (call $spawn (i32.const 96) (i32.const ${path.length}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
      (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))))`), { allowWasi: true, maxMemoryBytes: 256 * 1024, polls: 'io+fuel', residency: true }), 'public')
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 256 * 1024, maxFuel: 10_000_000, program, packages: { p: ref } }
    const step = async (on: ContentAddressedStore, quantum: Record<string, JsonValue>) => {
      clearSideBuilds(); clearWarmContinuationInstances(); resetPerfCounters()
      const { output } = await executeWasiProcV3({ cas: on, descriptor, partition: 'public', context: {}, inputs: { timeMs: 1_000, elapsedMs: 0, quantum: { entry: '_start', argv: ['job'], tty: { cols: 80, rows: 24, raw: true }, ...quantum } } })
      return { output: output as unknown as WasiProcV3QuantumOutput & { readonly rejected?: string }, made: perfCounters()['wasi-proc-v3.program-built'] ?? 0 }
    }
    const { output: first } = await step(cas, {})
    expect(first).toMatchObject({ status: 'suspended', processes: [{ pid: 1 }, { pid: 2 }] })
    /** Another device: what the log links, and `from` instead of the checkpoint. */
    const elsewhere = async (from = first.checkpointRoot!) => {
      const store = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const nodes = (await readCasClosure(cas, [program, ref, from].map(parseCasRef))).nodes.map(({ hash, encoded }) => ({ hash, ...decodeCasNode(encoded) }))
      for (const { bytes, links } of nodes) await store.put(bytes, links, 'public')
      return { store, nodes, step: () => step(store, { checkpointRoot: from, deliveries: [{ kind: 'stdin', data: 'one ' }] }) }
    }
    const there = await elsewhere(), here = await step(cas, { checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'one ' }] })
    expect(here.output).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'one child ' })
    expect(await there.step()).toEqual({ output: here.output, made: 1 })
    // The checkpoint names the program that was made, and one that says another is none
    const image = there.nodes.map(({ bytes, links, hash }) => ({ hash, links, text: new TextDecoder().decode(bytes) })).find(({ text }) => text.includes('"of":{'))!
    const saved = JSON.parse(image.text) as { program: string; of: Record<string, string> }
    expect(saved.of).toEqual({ ...(path === '/pkg/p' ? { command: 'p' } : { file: path }), source: createHash('sha256').update(child).digest('hex') })
    expect(there.nodes.some(({ hash }) => hash === parseCasRef(saved.program))).toBe(false)
    const header = there.nodes.find(({ hash }) => hash === parseCasRef(first.checkpointRoot!))!
    for (const [is, said] of [[saved.program, casRef('ab'.repeat(32))], [saved.of.source!, 'ab'.repeat(32)]] as const) {
      const other = await cas.put(new TextEncoder().encode(image.text.replace(is, said)), image.links, 'public')
      const forged = await cas.put(new TextEncoder().encode(new TextDecoder().decode(header.bytes).replaceAll(image.hash, other)), header.links.map(link => link === image.hash ? other : link), 'public')
      expect((await (await elsewhere(casRef(forged))).step()).output).toEqual({ rejected: 'wasi:invalid_checkpoint' })
    }
  })

  it('names all that a device needs to go on from a checkpoint, for each of its processes', async () => {
    const forks = await job(FORKS), all = await runAll(forks, 40, 'warm', true)
    const parts = (ref: string, asked: string[][]) => wasmCheckpointParts(parseCasRef(ref), async hashes => { asked.push([...hashes]); return forks.cas.getMany(hashes, 'public') })
    let several = 0
    for (const { checkpointRoot, processes } of all) {
      if (typeof checkpointRoot !== 'string') continue
      const asked: string[][] = [], { whole, programs, memories } = await parts(checkpointRoot, asked)
      // A copy has the memory of the one it was made of, until either writes
      expect(memories.length).toBeLessThanOrEqual(processes?.length ?? 1)
      if (memories.length === 2) several++
      // Its header, and then every image in one go
      expect(asked.length).toBeLessThanOrEqual(2)
      const named = await readCasClosure(forks.cas, [...whole, ...programs, ...memories.map(({ root }) => root)]), hashes = new Set([...asked.flat(), ...named.nodes.map(({ hash }) => hash)])
      const { nodes } = await readCasClosure(forks.cas, [parseCasRef(checkpointRoot)])
      expect(nodes.map(({ hash }) => hash).filter(hash => !hashes.has(hash))).toEqual([])
    }
    expect(several).toBeGreaterThan(0)
    // What is no checkpoint names nothing
    expect(await parts(casRef(await forks.cas.put(new TextEncoder().encode('{"format":"other","memoryBytes":1}'), [], 'public')), [])).toEqual({ whole: [], programs: [], memories: [] })
  })
})

describe('signals between the processes of a job', () => {
  const SIGNALS = `
    (import "wasi_ext" "proc_kill" (func $kill (param i32 i32) (result i32)))
    (import "wasi_ext" "sig_catch" (func $catch (param i32 i32 i32 i32) (result i32)))
    (import "wasi_ext" "sig_next" (func $next (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
    ;; How the child ${'`'}pid${'`'} ended: its signal, then its exit code
    (func $reap (param $pid i32)
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (call $num (i32.and (i32.load (i32.const 36)) (i32.const 127)))
      (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8))))
    ;; A byte through the pipe at 16: the child says it is there, the parent waits for it
    (func $ready (call $put (i32.load (i32.const 20)) (i32.const 64) (i32.const 1)))
    (func $await
      (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8))))`

  it('ends one that waits or computes, and reaches one that takes the signal itself, however the steps are cut', async () => {
    const program = await job(`(module ${PRELUDE} ${SIGNALS}
      (func (export "_start") (local $pid i32)
        (drop (call $pipe (i32.const 16) (i32.const 0)))
        (drop (call $pipe (i32.const 24) (i32.const 0)))
        ;; One that reads a pipe nothing is written to
        (local.set $pid (call $dofork))
        (if (i32.eqz (local.get $pid)) (then
          (call $ready)
          (drop (call $read (i32.load (i32.const 24)) (i32.const 0) (i32.const 1) (i32.const 8)))
          (call $exit (i32.const 9))))
        (call $await)
        (call $num (call $kill (local.get $pid) (i32.const 15)))
        (call $reap (local.get $pid))
        ;; It is gone
        (call $num (call $kill (local.get $pid) (i32.const 15)))
        ;; One that never stops by itself
        (local.set $pid (call $dofork))
        (if (i32.eqz (local.get $pid)) (then (loop $on (drop (call $yield)) (br $on))))
        (call $num (call $kill (local.get $pid) (i32.const 9)))
        (call $reap (local.get $pid))
        ;; One that takes SIGTERM: it is queued, the child takes it and exits as it likes
        (local.set $pid (call $dofork))
        (if (i32.eqz (local.get $pid)) (then
          (drop (call $catch (i32.const 16384) (i32.const 0) (i32.const 0) (i32.const 0)))
          (call $ready)
          (loop $w (drop (call $yield)) (br_if $w (i32.eqz (block (result i32) (drop (call $next (i32.const 44))) (i32.load (i32.const 44))))))
          (call $num (i32.load (i32.const 44)))
          (call $exit (i32.const 5))))
        (call $await)
        (call $num (call $kill (local.get $pid) (i32.const 15)))
        (call $reap (local.get $pid))
        ;; Refused: no such process, no such signal
        (call $num (call $kill (i32.const 99) (i32.const 15)))
        (call $num (call $kill (local.get $pid) (i32.const 65)))))`)
    const whole = (await runAll(program, 100_000_000)).at(-1)!
    expect(whole).toMatchObject({ status: 'exited', exitCode: 0, stdout: '00 15 00 71 00 09 00 00 15 00 05 71 28 ' })
    const warm = await runAll(program, 300)
    expect(warm.length).toBeGreaterThan(3)
    expect(warm.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: whole.stdout })
    for (const memory of ['cold', 'eager'] as const) expect(await runAll(program, 300, memory)).toEqual(warm)
  })

  it('sends a parent that takes SIGCHLD the end of a child, however the steps are cut', async () => {
    const program = await job(`(module ${PRELUDE} ${SIGNALS}
      (func (export "_start") (local $pid i32) (local $n i32)
        (drop (call $catch (i32.const 65536) (i32.const 0) (i32.const 0) (i32.const 0)))
        (drop (call $pipe (i32.const 16) (i32.const 0)))
        (local.set $pid (call $dofork))
        (if (i32.eqz (local.get $pid)) (then
          (loop $on (local.set $n (i32.add (local.get $n) (i32.const 1))) (br_if $on (i32.lt_u (local.get $n) (i32.const 400))))
          (call $exit (i32.const 5))))
        (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 1))
        (call $num (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))
        (drop (call $next (i32.const 44)))
        (call $num (i32.load (i32.const 44)))
        (call $reap (local.get $pid))))`)
    const whole = (await runAll(program, 100_000_000)).at(-1)!
    expect(whole).toMatchObject({ status: 'exited', exitCode: 0, stdout: '06 17 00 05 ' })
    const warm = await runAll(program, 300)
    expect(warm.length).toBeGreaterThan(3)
    expect(warm.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: whole.stdout })
    expect(await runAll(program, 300, 'cold')).toEqual(warm)
  })

  it('waits for any child, and ends a wait for a signal that is taken, also one whose pipe has closed since', async () => {
    const program = await job(`(module ${PRELUDE} ${SIGNALS}
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
      (func $any
        (i64.store (i32.const 48) (i64.const 0))
        (call $num (call $waitpid (i32.const -1) (i32.const 48) (i32.const 0)))
        (call $num (i32.shr_u (i32.load (i32.const 48)) (i32.const 8)))
        (call $num (i32.load (i32.const 52))))
      (func (export "_start") (local $pid i32)
        (if (i32.eqz (call $dofork)) (then (drop (call $yield)) (drop (call $yield)) (drop (call $yield)) (call $exit (i32.const 1))))
        (if (i32.eqz (call $dofork)) (then (call $exit (i32.const 2))))
        (call $any) (call $any) (call $any)
        ;; A child that takes SIGTERM waits in a read; its parent signals it and closes the other end
        (drop (call $pipe (i32.const 16) (i32.const 0)))
        (drop (call $pipe (i32.const 24) (i32.const 0)))
        (local.set $pid (call $dofork))
        (if (i32.eqz (local.get $pid)) (then
          (drop (call $catch (i32.const 16384) (i32.const 0) (i32.const 0) (i32.const 0)))
          (drop (call $close (i32.load (i32.const 28))))
          (call $ready)
          (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 1))
          (call $num (call $read (i32.load (i32.const 24)) (i32.const 0) (i32.const 1) (i32.const 8)))
          (drop (call $next (i32.const 44)))
          (call $num (i32.load (i32.const 44)))
          (call $exit (i32.const 5))))
        (call $await)
        (call $num (call $kill (local.get $pid) (i32.const 15)))
        (drop (call $close (i32.load (i32.const 28))))
        (call $reap (local.get $pid))))`)
    const whole = (await runAll(program, 100_000_000)).at(-1)!
    expect(whole).toMatchObject({ status: 'exited', exitCode: 0, stdout: '00 02 03 00 01 02 12 00 00 00 06 15 00 05 ' })
    const warm = await runAll(program, 300)
    expect(warm.at(-1)).toMatchObject({ status: 'exited', stdout: whole.stdout })
    for (const memory of ['cold', 'eager'] as const) expect(await runAll(program, 300, memory)).toEqual(warm)
  })

  it('ends the job\'s first process by a child\'s signal or its own', async () => {
    const byChild = await job(`(module ${PRELUDE} ${SIGNALS}
      (func (export "_start")
        (if (i32.eqz (call $dofork)) (then (call $num (call $kill (i32.const 1) (i32.const 15))) (call $exit (i32.const 0))))
        (loop $on (drop (call $yield)) (br $on))))`)
    const ended = (await runAll(byChild, 400)).at(-1)!
    // The child is hung up with the terminal's foreground, in the call by which it ends who leads the session
    expect(ended).toMatchObject({ status: 'exited', exitCode: 143, signal: 15, stdout: '' })
    const own = await job(`(module ${PRELUDE} ${SIGNALS}
      (func (export "_start")
        ;; SIGCHLD ends nothing
        (call $num (call $kill (i32.const 1) (i32.const 17)))
        (drop (call $kill (i32.const 1) (i32.const 2)))
        (call $num (i32.const 1))))`)
    expect((await runAll(own, 100_000_000)).at(-1)).toMatchObject({ status: 'exited', exitCode: 130, signal: 2, stdout: '00 ' })
  })

  it('keeps what a process by itself takes, and the signal that waits for it, from step to step', async () => {
    const alone = await job(`(module ${PRELUDE} ${SIGNALS}
      (func (export "_start") (local $i i32)
        (drop (call $catch (i32.const 512) (i32.const 0) (i32.const 0) (i32.const 0)))
        (call $num (call $kill (i32.const 1) (i32.const 10)))
        (loop $on (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $on (i32.lt_u (local.get $i) (i32.const 2000))))
        (drop (call $next (i32.const 44)))
        (call $num (i32.load (i32.const 44)))))`)
    const warm = await runAll(alone, 300)
    expect(warm.length).toBeGreaterThan(3)
    expect(warm.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: '00 10 ' })
    expect(await runAll(alone, 300, 'cold')).toEqual(warm)
  })
})

describe('exec in a job', () => {
  const EXEC = `
    (import "wasi_ext" "proc_exec" (func $exec (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_ext" "proc_ids" (func $ids (param i32) (result i32)))
    (import "wasi_ext" "proc_kill" (func $kill (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_ext" "fd_lock" (func $lock (param i32 i32) (result i32)))
    (import "wasi_ext" "sig_catch" (func $catch (param i32 i32 i32 i32) (result i32)))
    (data (i32.const 144) "pkg/who")
    ;; A description of its own of a package's program, to lock
    (func $file (result i32)
      (drop (call $open (i32.const 3) (i32.const 0) (i32.const 144) (i32.const 7) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 48)))
      (i32.load (i32.const 48)))
    (data (i32.const 96) "/pkg/who")
    (data (i32.const 112) "/pkg/none")
    (data (i32.const 128) "/pkg/spin")
    (func $run (param $path i32) (param $n i32) (param $actions i32) (result i32)
      (call $exec (local.get $path) (local.get $n) (i32.const 0) (i32.const 0) (i32.const 300) (local.get $actions)))
    ;; How the child ${'`'}pid${'`'} ended: its signal, then its exit code
    (func $reap (param $pid i32)
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (call $num (i32.and (i32.load (i32.const 36)) (i32.const 127)))
      (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8))))
    ;; Standard output goes to the pipe at 16, and neither end of it stays by its own number
    (func $redirect
      (i32.store (i32.const 300) (i32.const 1)) (i32.store (i32.const 304) (i32.load (i32.const 20))) (i32.store (i32.const 308) (i32.const 1))
      (i32.store (i32.const 312) (i32.const 2)) (i32.store (i32.const 316) (i32.load (i32.const 16)))
      (i32.store (i32.const 324) (i32.const 2)) (i32.store (i32.const 328) (i32.load (i32.const 20))))
    (func $drain (local $n i32)
      (loop $more
        (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 64))
        (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))
        (local.set $n (i32.load (i32.const 8)))
        (if (local.get $n) (then (call $put (i32.const 1) (i32.const 600) (local.get $n)) (br $more)))))`
  /** Its PID and parent, then it works a while and exits 7. */
  const WHO = `(module ${PRELUDE} ${EXEC} (func (export "_start") (local $i i32)
    (drop (call $ids (i32.const 200)))
    (call $num (i32.load (i32.const 200))) (call $num (i32.load (i32.const 204)))
    (loop $on (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $on (i32.lt_u (local.get $i) (i32.const 2000))))
    (call $exit (i32.const 7))))`
  const SPIN = `(module ${PRELUDE}
    (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
    (func (export "_start") (call $put (i32.const 1) (i32.const 64) (i32.const 1)) (loop $on (drop (call $yield)) (br $on))))`
  const packages = { who: WHO, spin: SPIN }

  it('puts the program in the place of a fork\'s copy, which keeps its PID and parent, and goes on where there is none', async () => {
    const parent = await job(`(module ${PRELUDE} ${EXEC} (func (export "_start") (local $pid i32)
      (drop (call $pipe (i32.const 16) (i32.const 0)))
      (local.set $pid (call $dofork))
      (if (i32.eqz (local.get $pid)) (then
        ;; Refused: there is no such package, and the copy goes on
        (call $num (call $run (i32.const 112) (i32.const 9) (i32.const 0)))
        (call $redirect)
        (call $num (call $run (i32.const 96) (i32.const 8) (i32.const 3)))
        (call $exit (i32.const 1))))
      (drop (call $close (i32.load (i32.const 20))))
      (call $drain)
      (call $num (local.get $pid))
      (call $reap (local.get $pid))
      ;; The program that takes the place has the lock of the one before, and takes no signal that one took: a signal
      ;; to the PID that the parent knows ends it
      (drop (call $pipe (i32.const 16) (i32.const 0)))
      (local.set $pid (call $dofork))
      (if (i32.eqz (local.get $pid)) (then
        (drop (call $lock (call $file) (i32.const 2)))
        (drop (call $catch (i32.const 16384) (i32.const 0) (i32.const 0) (i32.const 0)))
        (call $redirect)
        (drop (call $run (i32.const 128) (i32.const 9) (i32.const 3)))
        (call $exit (i32.const 1))))
      (drop (call $close (i32.load (i32.const 20))))
      (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 0) (i32.const 8)))
      (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))
      (call $num (call $lock (call $file) (i32.const 1)))
      (drop (call $kill (local.get $pid) (i32.const 15)))
      (call $reap (local.get $pid))
      (call $num (call $lock (call $file) (i32.const 1)))))`, { packages })
    const whole = (await runAll(parent, 100_000_000)).at(-1)!
    expect(whole).toMatchObject({ status: 'exited', exitCode: 0, stdout: '44 02 01 02 00 07 06 15 00 00 ' })
    const warm = await runAll(parent, 400)
    expect(warm.length).toBeGreaterThan(3)
    expect(warm.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: whole.stdout })
    for (const memory of ['cold', 'eager'] as const) expect(await runAll(parent, 400, memory)).toEqual(warm)
  })

  it('takes the first process\'s place, whose end is the new program\'s, however the steps are cut', async () => {
    const alone = await job(`(module ${PRELUDE} ${EXEC} (func (export "_start")
      (drop (call $run (i32.const 96) (i32.const 8) (i32.const 0)))
      (call $exit (i32.const 1))))`, { packages })
    const whole = (await runAll(alone, 100_000_000)).at(-1)!
    expect(whole).toMatchObject({ status: 'exited', exitCode: 7, stdout: '01 00 ' })
    const warm = await runAll(alone, 300)
    expect(warm.length).toBeGreaterThan(3)
    expect(warm.at(-1)).toMatchObject({ status: 'exited', exitCode: 7, stdout: '01 00 ' })
    for (const memory of ['cold', 'eager'] as const) expect(await runAll(alone, 300, memory)).toEqual(warm)
  })
})

it('begins a program with the root directory at 3 where its parent has closed that, and with what its parent put there', async () => {
  const wat = (body: string) => `(module ${PRELUDE}
    (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_ext" "proc_exec" (func $exec (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_ext" "dup2" (func $dup2 (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $stat (param i32 i32) (result i32)))
    (data (i32.const 96) "/pkg/what")
    ;; The errno and the type: 3 a directory, 2 a terminal or a standard stream
    (func $what (call $num (call $stat (i32.const 3) (i32.const 200))) (call $num (i32.load8_u (i32.const 200))))
    (func $start
      (drop (call $spawn (i32.const 96) (i32.const 9) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
      (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0))))
    (func (export "_start") ${body}))`
  const packages = { what: wat('(call $what)') }
  const parent = wat(`(drop (call $close (i32.const 3))) (call $start) (call $num (call $stat (i32.const 3) (i32.const 200)))
    (drop (call $dup2 (i32.const 1) (i32.const 3) (i32.const 0))) (call $start) (drop (call $close (i32.const 3)))
    (drop (call $exec (i32.const 96) (i32.const 9) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))`)
  // The parent itself has none any more: 8 is EBADF
  const stdout = '00 03 08 00 02 00 03 '
  const spawns = await job(parent, { packages })
  expect((await runAll(spawns, 100_000_000)).at(-1)).toMatchObject({ status: 'exited', stdout })
  expect((await runAll(spawns, 200, 'cold')).at(-1)).toMatchObject({ status: 'exited', stdout })
  const { cas } = spawns, put = async (bytes: Uint8Array) => casRef(await cas.put(bytes, [], 'public'))
  const { output } = await executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs: {},
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: 'posix-processes-v1', program: await put(wasm(parent)), packages: { what: await put(wasm(packages.what)) }, maxMemoryBytes: 1 << 20, maxFuel: 1_000_000_000 },
  })
  expect(output).toMatchObject({ exitCode: 0, stdout })
})

it('has the devices of a one-shot run, however the steps are cut', async () => {
  const wat = await readFile(new URL('../../../proofs/system/fixtures/wat/devices.wat', import.meta.url), 'utf8')
  const devices = await job(wat.replace(/^;;.*$/gmu, '')), whole = await runAll(devices, 100_000_000)
  expect(whole).toMatchObject([{ status: 'exited', exitCode: 0, stdout: 'ok' }])
  for (const memory of ['warm', 'cold'] as const) expect((await runAll(devices, 150, memory)).at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'ok' })
})

it('starts a program with as many file actions as a parent with many descriptors has, and refuses more than 4,096', async () => {
  const wat = (body: string) => `(module ${PRELUDE}
    (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (data (i32.const 96) "/pkg/what")
    (func $start (param $count i32)
      (call $num (call $spawn (i32.const 96) (i32.const 9) (i32.const 0) (i32.const 0) (i32.const 4096) (local.get $count) (i32.const 32))))
    (func (export "_start") (local $at i32) ${body}))`
  // Every action is dup2(1, 1)
  const many = await job(wat(`(local.set $at (i32.const 4096))
    (loop $on (i32.store (local.get $at) (i32.const 1)) (i32.store offset=4 (local.get $at) (i32.const 1)) (i32.store offset=8 (local.get $at) (i32.const 1))
      (br_if $on (i32.lt_u (local.tee $at (i32.add (local.get $at) (i32.const 12))) (i32.const 60000))))
    (call $start (i32.const 4000)) (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
    (call $start (i32.const 4097))`), { packages: { what: wat('(call $num (i32.const 7))') } })
  expect((await runAll(many, 100_000_000)).at(-1)).toMatchObject({ status: 'exited', stdout: '07 00 28 ' })
})
