// What a process has of its own (docs/WASI_PROCESSES.md, "What a process has of its own"): its directory, umask, signals and marks for close-on-exec, and what `#!` starts.
// `guests/process-state` is the same source here and on Linux, whose output lies beside it. What each call answers and refuses is in the shared cases (`calls-*`).
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import binaryen from 'binaryen'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { scriptLine } from './script-line.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, putWasiProcV3Descriptor, type WasiProcV3Output, wasiRunCommand } from './wasi-proc-v3.js'
import { runWasiProcessForProof } from './wasi-process-run.js'
import { adoptWasiProcessProof, putWasiProcessProof } from './wasi-process-proof.js'
import { type Case, CASES, FIXTURES, restated, type Scenario, scenarioStore } from './wasi-process-proof-fixture.js'
import { standInProof } from '../../peer-session/src/sealed-stand-in.js'

vi.mock('./process-proof-verifier.js', async real => (await import('../../peer-session/src/sealed-stand-in.js')).standInVerifier(await real()))
afterEach(() => { clearWarmContinuationInstances() })

const own = (file: string): Buffer => readFileSync(resolve(FIXTURES, '../../system/fixtures', file))
const scenario = (name: string): Scenario => (JSON.parse(readFileSync(CASES, 'utf8')) as Case[]).find(c => c.name === name)!.scenario
const linux = (): string => own('process-state.txt').toString()

describe('the state of a process', () => {
  it('is on Linux what it is here', async () => {
    const { cas, descriptor, inputs, context } = await scenarioStore(scenario('process-state'))
    const { output } = await executeWasiProcV3({ cas, descriptor, inputs, context, partition: 'public' })
    expect((output as unknown as WasiProcV3Output).stdout).toBe(linux())
    expect(output).toMatchObject({ exitCode: 0 })
  }, 120_000)

  it('goes with a job that stops anywhere, and is there again wherever it goes on', async () => {
    const s = scenario('process-state'), { cas, descriptor, inputs } = await scenarioStore(s)
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(new Uint8Array(own('process-state.wasm')), { maxMemoryBytes: s.maxMemoryBytes, stackMemoryBytes: 1 << 20, allowWasi: true, residency: true }), 'public')
    const step = async (quantum: Record<string, JsonValue>, timeMs: number): Promise<WasiProcV3QuantumOutput> => (await executeWasiProcV3({
      cas, partition: 'public', context: {}, descriptor: { ...descriptor, program, maxFuel: 1_000_000_000 },
      inputs: { timeMs, quantum: { entry: '_start', argv: [...s.args], env: inputs.env!, ...quantum } },
    })).output as never
    const job = async (quantumFuel: number, cold: boolean): Promise<WasiProcV3QuantumOutput[]> => {
      const all = [await step({ quantumFuel }, 1_000)]
      while (all.at(-1)!.status !== 'exited') {
        expect(all.length).toBeLessThan(5_000)
        if (cold) clearWarmContinuationInstances()
        all.push(await step({ quantumFuel, checkpointRoot: all.at(-1)!.checkpointRoot! }, 1_000 + all.length))
      }
      return all
    }
    const whole = await job(500_000_000, false)
    expect(whole).toHaveLength(1)
    expect(whole[0]).toMatchObject({ status: 'exited', exitCode: 0, stdout: linux() })
    const kept = await job(2_000, false)
    expect(kept.length).toBeGreaterThan(20)
    expect(kept.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: linux() })
    clearWarmContinuationInstances()
    expect(await job(2_000, true)).toEqual(kept)
  }, 600_000)
})

describe('a copy of a job that may use less', () => {
  /** Goes to `/mnt/a`, waits for a byte, opens `f` from there and says how that went, and where it is. */
  const GOES = `(module
    (import "wasi_ext" "proc_chdir" (func $chdir (param i32 i32 i32) (result i32)))
    (import "wasi_ext" "proc_getcwd" (func $getcwd (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1) (data (i32.const 100) "/mnt/af")
    (func (export "_start") (local $rc i32)
      (if (call $chdir (i32.const -100) (i32.const 100) (i32.const 6)) (then (unreachable)))
      (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (local.set $rc (call $open (i32.const -100) (i32.const 0) (i32.const 106) (i32.const 1) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 12)))
      (i32.store8 (i32.const 300) (i32.add (i32.const 48) (i32.div_u (local.get $rc) (i32.const 10))))
      (i32.store8 (i32.const 301) (i32.add (i32.const 48) (i32.rem_u (local.get $rc) (i32.const 10))))
      (i32.store8 (i32.const 302) (i32.const 32))
      (if (call $getcwd (i32.const 303) (i32.const 64) (i32.const 16)) (then (unreachable)))
      (i32.store (i32.const 0) (i32.const 300)) (i32.store (i32.const 4) (i32.add (i32.const 3) (i32.load (i32.const 16))))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`

  it('is in the same directory, and finds nothing there that it may not see', async () => {
    const module = binaryen.parseText(GOES), limits = { maxMemoryBytes: 1 << 20, stackMemoryBytes: 1 << 16 }
    const { cas, descriptor, context } = await scenarioStore({ ...scenario('calls-directory'), drive: { files: { '/a/f': 'here', '/b/f': 'there' } } })
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(module.emitBinary(), { ...limits, allowWasi: true, residency: true }), 'public')
    module.dispose()
    const step = async (quantum: Record<string, JsonValue>): Promise<WasiProcV3QuantumOutput> => (await executeWasiProcV3({
      cas, partition: 'public', context, descriptor: { ...descriptor, program, maxMemoryBytes: 1 << 20 }, inputs: { timeMs: 1_000, quantum: { entry: '_start', argv: ['goes'], tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 1_000_000, ...quantum } },
    })).output as never
    const first = await step({ vfsAllow: ['/mnt'] }), goesOn = { checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'x' }] }
    expect(first).toMatchObject({ status: 'suspended', stdout: '' })
    clearWarmContinuationInstances()
    expect(await step({ ...goesOn, vfsAllow: ['/mnt'] })).toMatchObject({ status: 'exited', stdout: '00 /mnt/a' })
    // 76 is ENOTCAPABLE
    expect(await step({ ...goesOn, vfsAllow: ['/mnt/b'] })).toMatchObject({ status: 'exited', stdout: '76 /mnt/a' })
  })
})

describe('an ELF file', () => {
  /** What the job and the one-shot run of a scenario print, which is the same. */
  const said = async (name: string): Promise<string[]> => {
    const s = scenario(name), { cas, descriptor, inputs, context } = await scenarioStore(s)
    const { output } = await executeWasiProcV3({ cas, descriptor, inputs, context, partition: 'public' }), { stdout } = output as unknown as WasiProcV3Output
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(new Uint8Array(own('process-calls.wasm')), { maxMemoryBytes: s.maxMemoryBytes, stackMemoryBytes: 1 << 20, allowWasi: true, residency: true }), 'public')
    const job = (await executeWasiProcV3({
      cas, partition: 'public', context, descriptor: { ...descriptor, program, maxFuel: 1_000_000_000 },
      inputs: { ...inputs, timeMs: 1_000, quantum: { entry: '_start', argv: [...s.args], env: inputs.env ?? {}, quantumFuel: 500_000_000 } },
    })).output as unknown as WasiProcV3QuantumOutput
    expect(job).toMatchObject({ status: 'exited', exitCode: 0, stdout })
    return stdout.trimEnd().split('\n')
  }

  it('starts `ld.so`, told what it was called, and where it is, and with what', async () => {
    const loaded = (...args: string[]): string[] => ['--argv0', ...args].map(arg => `told '${arg}'`), lines = await said('calls-elf')
    expect(lines.slice(0, 24)).toEqual([
      ...['/bin/greet', '/pkg/greet', '/usr/bin/greet'].flatMap(path => [...loaded('called', path === '/pkg/greet' ? '/bin/greet' : path, 'with', 'two words'), `start ${path}: 0, 0`]),
      // As the interpreter of a script it is called by its own name
      ...loaded('/usr/bin/greet', '/usr/bin/greet', '/bin/of-greet', 'with', 'two words').slice(0, 6),
    ])
    expect(lines).toEqual(expect.arrayContaining([...loaded('called', '/mnt/run', 'x'), 'start /mnt/run: 0, 0', 'start no-right: 2, 0', 'start s4: 0, 0', 'start s5: 32, 0', 'start bare: 45, 0']))
  }, 60_000)

  it('is one for another machine without that command', async () => {
    expect(await said('calls-elf-without-loader')).toEqual(expect.arrayContaining(['start /bin/greet: 45, 0', 'start /bin/of-greet: 45, 0', 'start run: 45, 0', 'start no-right: 2, 0', 'start s4: 45, 0']))
  }, 60_000)
})

describe('a script', () => {
  it('has a first line that says what it says on Linux', () => {
    const lines = JSON.parse(own('script-lines.json').toString()) as { file: string; interpreter?: string; argument?: string }[]
    expect(lines.length).toBeGreaterThan(20)
    for (const { file, ...said } of lines) expect(scriptLine(Buffer.from(file, 'hex').subarray(0, 256)) ?? {}, file).toEqual(said)
  })

  it('that a run names is a run of its interpreter: the statement names that one', async () => {
    const st = await scenarioStore(scenario('calls-scripts')), { cas, context } = st
    const descriptor = { ...st.descriptor, program: st.descriptor.packages!.greet! }, inputs = { ...st.inputs, args: ['greet', 'more'] }
    await putWasiProcV3Descriptor(cas, descriptor, 'public')
    const interpreter = st.descriptor.packages!['process-calls']!
    expect(await wasiRunCommand(cas, descriptor, inputs, 'public')).toEqual({ ref: interpreter, bin: 'process-calls', args: ['/bin/process-calls', 'told by a package', '/bin/greet', 'more'] })
    // The same command by an interpreter that is no script is itself
    expect(await wasiRunCommand(cas, st.descriptor, st.inputs, 'public')).toEqual({ ref: st.descriptor.program, bin: 'process-calls', args: st.inputs.args })
    const run = await runWasiProcessForProof({ cas, descriptor, inputs, context, partition: 'public' })
    expect((run.output as unknown as WasiProcV3Output).stdout).toContain("told 'told by a package'")
    const direct = await runWasiProcessForProof({ cas, context, partition: 'public', descriptor: { ...descriptor, program: interpreter }, inputs: { ...inputs, args: ['/bin/process-calls', 'told by a package', '/bin/greet', 'more'] } })
    // A run that is asked for directly looks its program up by its first argument, here a path, and `grants` says so. All else is the same
    const grants = Buffer.from(Buffer.from(direct.fields.grants).toString().replace('"bin":"/bin/process-calls"', '"bin":"process-calls"'))
    expect(Buffer.from(run.fields.grants).toString()).toBe(grants.toString())
    expect(run.stated.run).toEqual(restated(direct, { grants: new Uint8Array(grants) }).stated.run)
    const proof = await putWasiProcessProof(cas, { proof: standInProof(run.stated.run), run })
    await expect(adoptWasiProcessProof(cas, 'public', descriptor, inputs, proof)).resolves.toMatchObject({ output: { exitCode: 0 } })
    // A relative name counts from `/`, where every run begins
    const s = scenario('calls-scripts'), near = await scenarioStore({ ...s, packages: { ...s.packages, near: { files: { main: '#!bin/process-calls near\n' }, bin: { near: 'main' } } } })
    expect(await wasiRunCommand(near.cas, { ...near.descriptor, program: near.descriptor.packages!.near! }, { ...near.inputs, args: ['near'] }, 'public')).toEqual({ ref: interpreter, bin: 'process-calls', args: ['bin/process-calls', 'near', '/bin/near'] })
    // Another script by that name is another question
    const other = { ...descriptor, program: st.descriptor.packages!['of-greet']! }
    await expect(adoptWasiProcessProof(cas, 'public', other, inputs, proof)).rejects.toThrow()
  }, 120_000)
})
