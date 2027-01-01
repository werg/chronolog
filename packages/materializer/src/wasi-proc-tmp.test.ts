import { describe, expect, it } from 'vitest'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'
import { mayAll } from './who-may.fixture.js'
import { normalizeWasiProcessInvocation } from './wasi-process-statement.js'
import { putWasmContinuationProgram, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import {
  executeWasiProcV3,
  WASI_PROC_V3_DESCRIPTOR_FORMAT,
  WASI_PROC_V3_PROCESSES_V1,
  WASI_PROC_V3_PROFILE,
  type WasiProcV3Descriptor,
  type WasiProcV3Output,
} from './wasi-proc-v3.js'
import { wat } from './wasi-proc-v3-test-fixture.js'

const WRITER_WAT = `(module
  (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 16) "tmp/sub")
  (data (i32.const 32) "tmp/sub/hello.txt")
  (data (i32.const 64) "persisted-tmp-ok")
  (func (export "_start")
    (drop (call $mkdir (i32.const 3) (i32.const 16) (i32.const 7)))
    ;; open tmp/sub/hello.txt with O_CREAT|O_TRUNC (1|8 = 9)
    (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 17) (i32.const 9) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 100)) (i32.const 0))
      (then (call $exit (i32.const 11))))
    (i32.store (i32.const 112) (i32.const 64))
    (i32.store (i32.const 116) (i32.const 16))
    (drop (call $write (i32.load (i32.const 100)) (i32.const 112) (i32.const 1) (i32.const 120)))
    (drop (call $close (i32.load (i32.const 100))))
    (call $exit (i32.const 0))
  )
)`

const READER_WAT = `(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_remove_directory" (func $rmdir (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 16) "tmp/sub")
  (data (i32.const 32) "tmp/sub/hello.txt")
  (func (export "_start")
    (local $fd i32)
    (local $n i32)
    (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 17) (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 100)) (i32.const 0))
      (then (call $exit (i32.const 21))))
    (local.set $fd (i32.load (i32.const 100)))
    (i32.store (i32.const 112) (i32.const 200))
    (i32.store (i32.const 116) (i32.const 64))
    (drop (call $read (local.get $fd) (i32.const 112) (i32.const 1) (i32.const 120)))
    (local.set $n (i32.load (i32.const 120)))
    (drop (call $close (local.get $fd)))
    (i32.store (i32.const 112) (i32.const 200))
    (i32.store (i32.const 116) (local.get $n))
    (drop (call $write (i32.const 1) (i32.const 112) (i32.const 1) (i32.const 124)))
    (drop (call $unlink (i32.const 3) (i32.const 32) (i32.const 17)))
    (drop (call $rmdir (i32.const 3) (i32.const 16) (i32.const 7)))
    (call $exit (i32.const 0))
  )
)`

describe('wasi-proc-v3 persistent /tmp snapshots', () => {
  it('takes again whatever a run could leave there: a name with a backslash, and a time before 1970', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const odd = (source: string): string => source.replaceAll('hello.txt', 'he\\5clo.txt')
    const early = WRITER_WAT.replace('(memory (export', '(import "wasi_snapshot_preview1" "path_filestat_set_times" (func $times (param i32 i32 i32 i32 i64 i64 i32) (result i32)))\n  (memory (export')
      .replace('    (call $exit (i32.const 0))', `    (if (call $times (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 17) (i64.const 0) (i64.const -1000000000) (i32.const 4)) (then (call $exit (i32.const 12))))
    (call $exit (i32.const 0))`)
    const run = async (source: string, inputs: Record<string, string | boolean>): Promise<WasiProcV3Output> => (await executeWasiProcV3({
      cas, partition: 'public', context: null, inputs: { args: ['odd'], timeMs: 1_700_000_000_000, ...inputs },
      descriptor: {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: WASI_PROC_V3_PROCESSES_V1,
        program: casRef((await putBlobDag(cas, wat(odd(source)), 'public')).hash), maxMemoryBytes: 8 * 1024 * 1024, maxFuel: 50_000_000,
      },
    })).output as unknown as WasiProcV3Output
    const written = await run(early, { persistTmp: true })
    expect(written.exitCode).toBe(0)
    expect(await run(READER_WAT, { tmpRoot: written.tmpRoot! })).toMatchObject({ exitCode: 0, stdout: 'persisted-tmp-ok' })
  })

  it('persists /tmp across one-shot runs via chronolog-proc-tmp/v4 and omits tmpRoot once empty', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const writerRef = casRef((await putBlobDag(cas, wat(WRITER_WAT), 'public')).hash)
    const readerRef = casRef((await putBlobDag(cas, wat(READER_WAT), 'public')).hash)
    const baseDescriptor = (program: string): WasiProcV3Descriptor => ({
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      processes: WASI_PROC_V3_PROCESSES_V1,
      program,
      maxMemoryBytes: 8 * 1024 * 1024,
      maxFuel: 50_000_000,
    })

    // Without persistTmp, tmpRoot is omitted (default ephemeral behavior)
    const ephem = await executeWasiProcV3({
      cas, partition: 'public', descriptor: baseDescriptor(writerRef),
      inputs: { args: ['writer'], timeMs: 1_700_000_000_000 }, context: null,
    })
    expect((ephem.output as unknown as WasiProcV3Output).exitCode).toBe(0)
    expect((ephem.output as unknown as WasiProcV3Output).tmpRoot).toBeUndefined()

    // With persistTmp: true, /tmp/sub/hello.txt is persisted into tmpRoot
    const written = await executeWasiProcV3({
      cas, partition: 'public', descriptor: baseDescriptor(writerRef),
      inputs: { args: ['writer'], timeMs: 1_700_000_000_000, persistTmp: true }, context: null,
    })
    const writeOut = written.output as unknown as WasiProcV3Output
    expect(writeOut.exitCode).toBe(0)
    expect(writeOut.tmpRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)

    // Second run hydrates /tmp from tmpRoot, reads the file, removes it, and returns no tmpRoot
    const read = await executeWasiProcV3({
      cas, partition: 'public', descriptor: baseDescriptor(readerRef),
      inputs: { args: ['reader'], timeMs: 1_700_000_001_000, tmpRoot: writeOut.tmpRoot! }, context: null,
    })
    const readOut = read.output as unknown as WasiProcV3Output
    expect(readOut.exitCode).toBe(0)
    expect(readOut.stdout).toBe('persisted-tmp-ok')
    expect(readOut.tmpRoot).toBeUndefined()

    // Invalid tmpRoot input is rejected deterministically
    const bad = await executeWasiProcV3({
      cas, partition: 'public', descriptor: baseDescriptor(readerRef),
      inputs: { args: ['reader'], tmpRoot: 'not-a-ref' }, context: null,
    })
    expect(bad.output).toEqual({ rejected: 'wasi:invalid_input' })
  })

  it('shares persisted /tmp across one-shot runs and multi-step quantum jobs', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const oneShotWriterRef = casRef((await putBlobDag(cas, wat(WRITER_WAT), 'public')).hash)
    const oneShotReaderRef = casRef((await putBlobDag(cas, wat(READER_WAT), 'public')).hash)

    // Quantum program: reads /tmp/sub/hello.txt, awaits input, writes /tmp/sub/from-job.txt, exits.
    const JOB_WAT = `(module
      (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 32) "tmp/sub/hello.txt")
      (data (i32.const 64) "from-quantum-job")
      (func (export "_start")
        (local $fd i32)
        (local $n i32)
        (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 17) (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 100)) (i32.const 0))
          (then (call $exit (i32.const 31))))
        (local.set $fd (i32.load (i32.const 100)))
        (i32.store (i32.const 112) (i32.const 200))
        (i32.store (i32.const 116) (i32.const 64))
        (drop (call $read (local.get $fd) (i32.const 112) (i32.const 1) (i32.const 120)))
        (local.set $n (i32.load (i32.const 120)))
        (drop (call $close (local.get $fd)))
        (i32.store (i32.const 112) (i32.const 200))
        (i32.store (i32.const 116) (local.get $n))
        (drop (call $write (i32.const 1) (i32.const 112) (i32.const 1) (i32.const 124)))
        ;; Pause across a checkpoint before overwriting /tmp/sub/hello.txt
        (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
        (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 17) (i32.const 9) (i64.const 64) (i64.const 64) (i32.const 0) (i32.const 100)) (i32.const 0))
          (then (call $exit (i32.const 32))))
        (i32.store (i32.const 112) (i32.const 64))
        (i32.store (i32.const 116) (i32.const 16))
        (drop (call $write (i32.load (i32.const 100)) (i32.const 112) (i32.const 1) (i32.const 120)))
        (drop (call $close (i32.load (i32.const 100))))
        (call $exit (i32.const 0))
      )
    )`
    const compiledJob = await compileWasmContinuation(wat(JOB_WAT), { allowWasi: true, maxMemoryBytes: 8 * 1024 * 1024 })
    const jobProgramRef = await putWasmContinuationProgram(cas, compiledJob, 'public')
    const baseDescriptor = (program: string): WasiProcV3Descriptor => ({
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      processes: WASI_PROC_V3_PROCESSES_V1,
      program,
      maxMemoryBytes: 8 * 1024 * 1024,
      maxFuel: 50_000_000,
    })

    // 1) One-shot writes /tmp/sub/hello.txt = "persisted-tmp-ok"
    const written = await executeWasiProcV3({
      cas, partition: 'public', descriptor: baseDescriptor(oneShotWriterRef),
      inputs: { args: ['writer'], timeMs: 1_700_000_000_000, persistTmp: true }, context: null,
    })
    const initialTmpRoot = (written.output as unknown as WasiProcV3Output).tmpRoot
    expect(initialTmpRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)

    // 2) Quantum job step 1 hydrates /tmp from one-shot tmpRoot, prints it, and suspends
    const step1 = await executeWasiProcV3({
      cas, partition: 'public', descriptor: baseDescriptor(jobProgramRef),
      inputs: {
        quantum: { wasi: true, entry: '_start', argv: ['job'], fuelPolicy: 'lifetime', maxFuel: 50_000_000, quantumFuel: 5_000_000, tmpRoot: initialTmpRoot!, persistTmp: true },
        timeMs: 1_700_000_001_000,
      },
      context: null,
    })
    const out1 = step1.output as unknown as WasiProcV3QuantumOutput
    expect(out1.status).toBe('suspended')
    expect(out1.stdout).toBe('persisted-tmp-ok')
    expect(out1.checkpointRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)

    // 3) Quantum job step 2 resumes from checkpoint, overwrites /tmp/sub/hello.txt, exits with tmpRoot
    const step2 = await executeWasiProcV3({
      cas, partition: 'public', descriptor: baseDescriptor(jobProgramRef),
      inputs: {
        quantum: {
          wasi: true, entry: '_start', argv: ['job'], fuelPolicy: 'lifetime', maxFuel: 50_000_000, quantumFuel: 5_000_000,
          checkpointRoot: out1.checkpointRoot!, persistTmp: true,
          deliveries: [{ kind: 'message', data: 'go' }],
        },
        timeMs: 1_700_000_002_000,
      },
      context: null,
    })
    const out2 = step2.output as unknown as WasiProcV3QuantumOutput
    expect(out2.status).toBe('exited')
    expect(out2.exitCode).toBe(0)
    expect(out2.tmpRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    expect(out2.tmpRoot).not.toBe(initialTmpRoot)

    // 4) Subsequent one-shot reads the updated file written by the quantum job
    const read = await executeWasiProcV3({
      cas, partition: 'public', descriptor: baseDescriptor(oneShotReaderRef),
      inputs: { args: ['reader'], timeMs: 1_700_000_003_000, tmpRoot: out2.tmpRoot! }, context: null,
    })
    const readOut = read.output as unknown as WasiProcV3Output
    expect(readOut.exitCode).toBe(0)
    expect(readOut.stdout).toBe('from-quantum-job')
    expect(readOut.tmpRoot).toBeUndefined()

    // 5) Invalid quantum tmpRoot / persistTmp rejected deterministically
    const badQuantum = await executeWasiProcV3({
      cas, partition: 'public', descriptor: baseDescriptor(jobProgramRef),
      inputs: { quantum: { wasi: true, entry: '_start', argv: ['job'], tmpRoot: 'not-a-cas-ref' } }, context: null,
    })
    expect(badQuantum.output).toEqual({ rejected: 'wasi:invalid_input' })

    // 6) proc-tree reducer threads tmpRoot/persistTmp on spawn and stores tmpRoot on exit
    const sandbox = new QuickJsSandbox()
    try {
      const imports = await seedStandardModules(cas)
      const descRef = 'cas:sha256-' + '1'.repeat(64)
      const logId = 'a'.repeat(64)
      const author = 'b'.repeat(64)
      let treeState: JsonValue = null
      let opSeq = 0
      const askedQuantums: Record<string, JsonValue>[] = []
      const runTree = async (command: string, args: Record<string, JsonValue>, nextOut: Record<string, JsonValue> = {}) => {
        opSeq++
        const opId = opSeq.toString(16).padStart(64, '0')
        const res = await sandbox.invoke({
          imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'chronolog/proc-tree', exportName: 'default',
          method: 'reduce', state: treeState, logId, topics: {}, cas, casPartition: 'public',
          config: { derive: { descriptors: [descRef] } },
          tx: { logId, author, authorTimestampMs: opSeq * 1000, clockMs: opSeq * 1000, opId, operationId: opId },
          topic: 'procs', whoMay: mayAll({ [author]: ['write'] }),
          payload: { command, arguments: args }, maxFuel: 1_000_000, maxMemoryBytes: 16 * 1024 * 1024, readOnly: false,
          derive: {
            answer(asked: { readonly inputs: JsonValue }) {
              askedQuantums.push((asked.inputs as { quantum: Record<string, JsonValue> }).quantum)
              return { output: { status: 'exited', exitCode: 0, cumulativeFuelUsed: '10', quantumFuelUsed: 10, ...nextOut } }
            },
            resolve: () => Promise.reject(new Error('unexpected pending derivation')),
          },
        })
        if (!res.ok) throw new Error(res.code)
        const val = res.value as { ok: boolean; code?: string; state: JsonValue; events?: readonly { type: string; payload: Record<string, JsonValue> }[] }
        if (val.ok) treeState = val.state
        return val
      }
      expect(await runTree('spawn', { pid: 'bad1', tmpRoot: 'bad' })).toEqual({ ok: false, code: 'proc:invalid_initial_root' })
      expect(await runTree('spawn', { pid: 'bad2', persistTmp: 'yes' })).toEqual({ ok: false, code: 'proc:invalid_initial_root' })

      const ckpt = 'cas:sha256-' + '2'.repeat(64)
      const spawned = await runTree('spawn', { pid: 'job1', tmpRoot: initialTmpRoot!, persistTmp: true }, { status: 'suspended', checkpointRoot: ckpt, waitReason: 'quantum' })
      expect(spawned.ok).toBe(true)
      expect(askedQuantums[0]).toMatchObject({ tmpRoot: initialTmpRoot, persistTmp: true })

      const finished = await runTree('step', { pid: 'job1' }, { status: 'exited', exitCode: 0, tmpRoot: out2.tmpRoot! })
      expect(finished.ok).toBe(true)
      expect(askedQuantums[1]).not.toHaveProperty('tmpRoot')
      expect(askedQuantums[1]).toMatchObject({ checkpointRoot: ckpt, persistTmp: true })
      const exitedProc = (treeState as unknown as { procs: Record<string, { tmpRoot: string | null }> }).procs.job1
      expect(exitedProc?.tmpRoot).toBe(out2.tmpRoot)
      expect(finished.events?.find(e => e.type === 'proc.exited')?.payload.tmpRoot).toBe(out2.tmpRoot)

      // Historical fork of an exited process resets tmpRoot to null on the yielded child
      const forked = await runTree('fork', { pid: 'job1', childPid: 'job1-fork', fromCheckpointRoot: ckpt })
      expect(forked.ok).toBe(true)
      const childProc = (treeState as unknown as { procs: Record<string, { tmpRoot: string | null; status: string }> }).procs['job1-fork']
      expect(childProc?.status).toBe('yielded')
      expect(childProc?.tmpRoot).toBeNull()
    } finally {
      sandbox.dispose()
    }

    // 7) Process proof normalization refuses unmodeled tmpRoot / persistTmp inputs
    expect(() => normalizeWasiProcessInvocation(
      baseDescriptor(oneShotReaderRef),
      { args: ['reader'], tmpRoot: initialTmpRoot! },
      new Uint8Array(0),
    )).toThrow('WASI_PROCESS_NOT_PROVABLE:tmp')
    expect(() => normalizeWasiProcessInvocation(
      baseDescriptor(oneShotReaderRef),
      { args: ['reader'], persistTmp: true },
      new Uint8Array(0),
    )).toThrow('WASI_PROCESS_NOT_PROVABLE:tmp')

    // 8) Global public pureMemoCache never returns a hit when inputs.tmpRoot is absent from caller's CAS
    const drvHash = 'c'.repeat(64)
    const memoRun = await executeWasiProcV3({
      cas, partition: 'public', descriptor: baseDescriptor(oneShotReaderRef), drvHash,
      inputs: { args: ['reader'], timeMs: 1_700_000_004_000, tmpRoot: initialTmpRoot! }, context: null,
    })
    expect((memoRun.output as unknown as WasiProcV3Output).exitCode).toBe(0)
    const emptyCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await putBlobDag(emptyCas, wat(READER_WAT), 'public')
    await expect(executeWasiProcV3({
      cas: emptyCas, partition: 'public', descriptor: baseDescriptor(oneShotReaderRef), drvHash,
      inputs: { args: ['reader'], timeMs: 1_700_000_004_000, tmpRoot: initialTmpRoot! }, context: null,
    })).rejects.toThrow(MissingDependencyError)
  })
})
