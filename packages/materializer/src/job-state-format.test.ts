/**
 * Cross-language byte-for-byte parity tests for the fixed binary ProcessState format (docs/WASM_NATIVE_NEXT.md, Part 3.1):
 * - Compares TypeScript `encodeCheckpointProcessState` directly against Rust `ProcessState::decode` -> `encode` -> `name`
 *   via `wasm-passes.wasm` on real runtime job checkpoints (including files, `/tmp`, cwd, umask, open fds, locks, signals,
 *   terminal state, and dynamically linked libraries).
 * - Verifies that every unsupported or unknown checkpoint field is refused by exact field name.
 */
import { execFile, execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { promisify } from 'node:util'
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { bytesToHex, encodeCanonicalCbor, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, putTreeDag } from '@chronolog/records'
import { decodeHostProcessState, encodeCheckpointProcessState } from './job-state-format.js'
import { jobSlice, putJobState, readJobState, type SlicedJob } from './job-slices.js'
import { rustCheckProcessState } from './wasm-passes.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { encodeLinkRow } from './wasm-continuation-prototype.js'
import { putWasmContinuationProgram, type StoredMerkleCheckpoint } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

/** For what takes long: whoever waits for a child without giving way for a minute can't answer the test runner, which then calls the whole run failed. */
const execFileAsync = promisify(execFile)
const LOOP_WITH_RNG_WAT = `(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "random_get" (func $rng (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 2)
  (data (i32.const 64) "hello\\n")
  (func (export "_start")
    (local $i i32)
    (drop (call $rng (i32.const 128) (i32.const 16)))
    (i32.store (i32.const 0) (i32.const 64))
    (i32.store (i32.const 4) (i32.const 6))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    (loop $L
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $L (i32.lt_u (local.get $i) (i32.const 20000)))
    )
    (call $exit (i32.const 0))
  )
)`

async function runFirstStep() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const wasm = binaryen.parseText(LOOP_WITH_RNG_WAT).emitBinary()
  const compiled = await compileWasmContinuation(wasm, { maxMemoryBytes: 1 << 20, allowWasi: true, polls: 'io+fuel', residency: true })
  const program = await putWasmContinuationProgram(cas, compiled, 'public')
  const ran = await executeWasiProcV3({
    cas,
    partition: 'public',
    context: {},
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program,
      maxFuel: 500_000,
      maxMemoryBytes: 1 << 20,
    },
    inputs: { quantum: { entry: '_start', quantumFuel: 5000, save: true, argv: ['prog'], env: { FOO: 'bar' }, stdin: 'unread-tail' } },
  })
  const output = ran.output as { status?: string; checkpointRoot?: string }
  expect(output.status).toBe('suspended')
  expect(output.checkpointRoot).toBeDefined()
  return { cas, checkpointRef: output.checkpointRoot! }
}

describe('fixed binary ProcessState format (TS <-> Rust parity & strict refusals)', () => {
  it('matches Rust ProcessState::decode/encode/name byte-for-byte on real runtime job checkpoints', async () => {
    const { cas, checkpointRef } = await runFirstStep()
    const encoded = await encodeCheckpointProcessState(cas, checkpointRef)
    const rustName = rustCheckProcessState(encoded.stateBytes)
    expect(bytesToHex(rustName)).toBe(bytesToHex(encoded.stateName))
    expect(encoded.stateBytes.byteLength).toBeGreaterThan(64)

    // Tampering a single bit in the encoded binary changes the name or fails Rust decoding
    const tampered = encoded.stateBytes.slice()
    tampered[tampered.length - 1] = (tampered[tampered.length - 1] ?? 0) ^ 1
    let rustTampered: Uint8Array | null = null
    try { rustTampered = rustCheckProcessState(tampered) } catch { /* decode error expected */ }
    if (rustTampered !== null) {
      expect(bytesToHex(rustTampered)).not.toBe(bytesToHex(encoded.stateName))
    }
  })

  it('encodes rich checkpoints with files, /tmp, terminal, signals, locks, mappings, and libraries identically in TS and Rust', async () => {
    const { cas, checkpointRef } = await runFirstStep()
    const baseCp = JSON.parse(new TextDecoder().decode((await cas.get(parseCasRef(checkpointRef), 'public'))!.bytes)) as StoredMerkleCheckpoint
    const blobRef = casRef(await cas.put(utf8('file-data'), [], 'public'))
    const tmpRef = casRef(await cas.put(utf8('{"format":"chronolog-proc-tmp/v4","nextIno":2,"dirs":[],"files":[],"symlinks":[]}'), [], 'public'))
    const sideProgramRef = casRef(await cas.put(utf8('side-program-placeholder'), [], 'public'))
    const linkRow = encodeLinkRow(
      {
        tableSize: 64,
        errorBuffer: 65500,
        error: 'dlopen error',
        modules: [{
          path: '/lib/a.so',
          hash: 'aa'.repeat(32),
          global: true,
          refs: 1,
          memoryBase: 65536,
          tableBase: 32,
          needed: [],
          // An older checkpoint has the calls that the runtime gives here as well
          bindings: [['env.foo', -1], ['env.dlopen', -2], ['GOT.mem.x', 65600]],
        }],
        slots: [[63, 0, 'bar']],
      },
      ['cc'.repeat(32)],
      [new Uint8Array([1, 2, 3, 4])],
    )
    const linkRoot = casRef(await cas.put(encodeCanonicalCbor([linkRow, [sideProgramRef]]), [parseCasRef(sideProgramRef)], 'public'))

    const richCp: StoredMerkleCheckpoint = {
      ...baseCp,
      tmpRoot: tmpRef,
      linkRoot,
      wasiState: {
        ...baseCp.wasiState!,
        stdinNonblock: true,
        rngCounter: 42,
        changedNs: '1700000000000000000',
        pollSince: 123,
        aliases: [[6, 5]],
        locks: [[5, true]],
        overlayFiles: { '/work/out.txt': { ref: blobRef, size: 9, stored: 9 } },
        deletedPaths: ['/work/old.txt'],
        overlayDirs: ['/work', '/😀', '/\uFFFD'],
        flushedPaths: ['/work/out.txt'],
        modes: { '/work/out.txt': 0o600 },
        times: { '/work/out.txt': '1700000000000000000' },
        symlinks: { '/work/link': '/work/out.txt' },
        openFds: [{
          fd: 5,
          path: '/mnt/work/out.txt',
          offset: 4,
          writable: true,
          append: false,
          dirty: true,
          content: { ref: blobRef, size: 9, stored: 9 },
        }],
        terminal: {
          termios: { iflag: 0x500, oflag: 5, cflag: 0xbf, lflag: 0x8a3b, cc: Array.from({ length: 32 }, (_, i) => i) },
          lineBase64: Buffer.from('partial').toString('base64'),
          eofs: [2],
          breaks: [7],
          literals: [1],
          lineLiterals: [0],
          next: true,
          group: 1,
          session: 1,
        },
        ext: {
          handles: [],
          cwd: '/mnt/work',
          cwdName: '/mnt/work',
          umask: 0o077,
          nonblock: [5],
          cloexec: [5],
          signals: { caught: '4', ignored: '2', blocked: [[1, '1']], pending: [2] },
          mappings: [{ addr: 65536, len: 4096, prot: 3, offset: 0, shared: 5, region: 1, behind: [0, 4096] }],
        },
      },
    }
    const richRef = casRef(await cas.put(utf8(JSON.stringify(richCp)), [], 'public'))
    const encoded = await encodeCheckpointProcessState(cas, richRef)
    const rustName = rustCheckProcessState(encoded.stateBytes)
    expect(bytesToHex(rustName)).toBe(bytesToHex(encoded.stateName))
    const decodedRich = decodeHostProcessState(encoded.hostBytes)
    expect(decodedRich.link?.state.modules.length).toBe(1)
    expect(decodedRich.link?.state.modules[0]!.bindings).toEqual([['env.foo', -1], ['GOT.mem.x', 65600]])
    // In the order of their UTF-8, as Rust has them
    expect(decodedRich.overlayDirs).toEqual(['/work', '/\uFFFD', '/😀'])
    expect(decodedRich.link?.state.errorBuffer).toBe(65500)
    expect(decodedRich.terminal).toBeDefined()
    expect(decodedRich.signals).toBeDefined()
    expect(decodedRich.locks.length).toBe(1)
    expect(decodedRich.mappings.length).toBe(1)
  })

  it('round-trips a REAL runtime dynamic-linking checkpoint (CBOR linkRoot + errorBuffer + side modules) byte-for-byte', async () => {
    const fixture = (name: string): Uint8Array =>
      new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const mainBytes = fixture('main.wasm')
    const libs = Object.fromEntries(['liba.so', 'libb.so', 'libthrow.so', 'libunresolved.so', 'libloader.so'].map(n => [n, fixture(n)]))
    const libPkg = (await putTreeDag(cas, libs, 'public')).ref
    const compiled = await compileWasmContinuation(mainBytes, { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024, allowWasi: true })
    const program = await putWasmContinuationProgram(cas, compiled, 'public')
    const ran = await executeWasiProcV3({
      cas, partition: 'public', context: {},
      descriptor: {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
        packages: { lib: libPkg }, program, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 20_000_000,
      },
      // Small quantumFuel suspends right after loading liba.so/libb.so with a real CBOR linkRoot
      inputs: { quantum: { entry: '_start', quantumFuel: 8_000, save: true, env: { LD_LIBRARY_PATH: '/pkg/lib' }, stdin: 'abXtsq' } },
    })
    const out = ran.output as { status?: string; checkpointRoot?: string }
    expect(out.status).toBe('suspended')
    const cpRef = out.checkpointRoot!
    const cp = JSON.parse(new TextDecoder().decode((await cas.get(parseCasRef(cpRef), 'public'))!.bytes)) as StoredMerkleCheckpoint
    expect(cp.linkRoot).toBeDefined()

    // 1. Encode the REAL runtime CBOR linkRoot checkpoint into canonical binary ProcessState and verify in Rust
    const encoded = await encodeCheckpointProcessState(cas, cpRef)
    const decodedHost = decodeHostProcessState(encoded.hostBytes)
    expect(decodedHost.link?.state.modules.length).toBeGreaterThanOrEqual(1)
    expect(bytesToHex(rustCheckProcessState(encoded.stateBytes))).toBe(bytesToHex(encoded.stateName))

    // 2. Read back with readJobState and reconstruct via putJobState — the DEVICE itself compiles every
    // loaded library from verified raw bytes (sha256 === mod.hash) without taking compiled code or commitments
    // from the prover, and MUST reproduce the EXACT checkpoint CAS ref!
    const job: SlicedJob = {
      module: casRef((await putBlobDag(cas, mainBytes, 'public')).hash),
      commitment: cp.commitment!,
      program,
      of: {
        args: cp.wasiState!.args, env: cp.wasiState!.env, stdin: utf8('abXtsq'),
        maxFuel: cp.maxFuel!, maxMemoryBytes: 4 * 1024 * 1024, salt: new Uint8Array(32),
        packageInodes: false, queriesLog: false, packages: { lib: libPkg }, executables: [], writes: [],
      },
    }
    const readBack = await readJobState(cas, job, cpRef, 'public')
    expect(readBack).not.toBeNull()
    const rebuiltRef = await putJobState(cas, job, readBack!, cp.quantumFuel!, 'public')
    expect(rebuiltRef).toBe(cpRef)

    // 3. Adversarial check: if the package contains tampered library bytes whose sha256 does not match the
    // proved mod.hash inside HostProcessState, putJobState MUST refuse instead of running attacker code!
    const badLibs = { ...libs, 'liba.so': new Uint8Array([...libs['liba.so']!, 0]) }
    const badPkg = (await putTreeDag(cas, badLibs, 'public')).ref
    const badJob: SlicedJob = { ...job, of: { ...job.of, packages: { lib: badPkg } } }
    await expect(putJobState(cas, badJob, readBack!, cp.quantumFuel!, 'public')).rejects.toThrow('JOB_SLICE_LIBRARY_HASH_MISMATCH')

    // 4. Library stored in `/tmp` (`chronolog-proc-tmp/v4` manifest array format):
    // Copy liba.so into a real `chronolog-proc-tmp/v4` manifest under `/tmp/liba.so` in a fresh CAS that has
    // NO packages and NO direct sha256 blob at `mod.hash` (only the blob DAG ref inside `/tmp`), and verify
    // `putJobState` locates `/tmp/liba.so`, verifies its hash, and compiles it on the device.
    const tmpCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const tmpMainBlob = casRef((await putBlobDag(tmpCas, mainBytes, 'public')).hash)
    const tmpProgram = await putWasmContinuationProgram(tmpCas, compiled, 'public')
    const tmpLibBlobRef = casRef((await putBlobDag(tmpCas, libs['liba.so']!, 'public')).hash)
    const tmpManifestObj = {
      dirs: [],
      files: [['/liba.so', 1 << 30, tmpLibBlobRef, libs['liba.so']!.byteLength, libs['liba.so']!.byteLength, null, '0']],
      format: 'chronolog-proc-tmp/v4',
      nextIno: (1 << 30) + 1,
      symlinks: [],
    }
    const tmpRootRef = casRef(await tmpCas.put(utf8(JSON.stringify(tmpManifestObj)), [parseCasRef(tmpLibBlobRef)], 'public'))
    const tmpCp: StoredMerkleCheckpoint = {
      ...cp,
      tmpRoot: tmpRootRef,
      linkRoot: await (async () => {
        const mod = decodedHost.link!.state.modules[0]!
        const patchedState = { ...decodedHost.link!.state, modules: [{ ...mod, path: '/tmp/liba.so' }] }
        const row = encodeLinkRow(patchedState, ['00'.repeat(32)], decodedHost.link!.moduleGlobals)
        return casRef(await tmpCas.put(encodeCanonicalCbor([row, ['cas:sha256-' + '00'.repeat(32)]]), [], 'public'))
      })(),
    }
    // Copy stack & memory manifest nodes so encodeCheckpointProcessState / putJobState can read them
    for (const ref of [cp.memoryRoot!, cp.stackRoot!]) {
      const node = (await cas.get(parseCasRef(ref), 'public'))!
      await tmpCas.put(node.bytes, [...node.links], 'public')
    }
    const tmpCpRef = casRef(await tmpCas.put(utf8(JSON.stringify(tmpCp)), [], 'public'))
    const tmpEncoded = await encodeCheckpointProcessState(tmpCas, tmpCpRef, new Uint8Array(32), 'public')
    const tmpJob: SlicedJob = {
      module: tmpMainBlob,
      commitment: cp.commitment!,
      program: tmpProgram,
      of: { ...job.of, packages: {} },
    }
    const tmpState = { ...readBack!, hostState: tmpEncoded.hostBytes }
    const tmpRebuiltRef = await putJobState(tmpCas, tmpJob, tmpState, cp.quantumFuel!, 'public')
    expect(tmpRebuiltRef).toMatch(/^cas:sha256-/)
    expect(await readJobState(tmpCas, tmpJob, tmpRebuiltRef, 'public')).not.toBeNull()
    // Verify tampered `/tmp/liba.so` is rejected with JOB_SLICE_LIBRARY_HASH_MISMATCH
    const badTmpBlobRef = casRef((await putBlobDag(tmpCas, badLibs['liba.so'], 'public')).hash)
    const badTmpManifest = {
      ...tmpManifestObj,
      files: [['/liba.so', 1 << 30, badTmpBlobRef, badLibs['liba.so'].byteLength, badLibs['liba.so'].byteLength, null, '0']],
    }
    const badTmpRootRef = casRef(await tmpCas.put(utf8(JSON.stringify(badTmpManifest)), [parseCasRef(badTmpBlobRef)], 'public'))
    const badTmpCpRef = casRef(await tmpCas.put(utf8(JSON.stringify({ ...tmpCp, tmpRoot: badTmpRootRef })), [], 'public'))
    const badTmpEncoded = await encodeCheckpointProcessState(tmpCas, badTmpCpRef, new Uint8Array(32), 'public')
    await expect(putJobState(tmpCas, tmpJob, { ...readBack!, hostState: badTmpEncoded.hostBytes }, cp.quantumFuel!, 'public')).rejects.toThrow('JOB_SLICE_LIBRARY_HASH_MISMATCH')

    // 4. Verify `putJobState` WITHOUT `job.program` on a dynamic-linked main module compiles the main
    //    program on device and matches `job.commitment` — testing BOTH custom compile options AND the
    //    default runtime sliced-job profile (`polls: 'io+fuel', residency: true`, default stack)!
    const jobWithoutProgram: SlicedJob = {
      module: job.module,
      commitment: job.commitment,
      compile: { stackMemoryBytes: 64 * 1024 },
      of: job.of,
    }
    const rebuiltWithoutProgram = await putJobState(cas, jobWithoutProgram, readBack!, cp.quantumFuel!, 'public')
    expect(rebuiltWithoutProgram).toBe(cpRef)
    // Also verify default runtime profile (polls: 'io+fuel', residency: true) without `job.program` or `job.compile`:
    const defCompiled = await compileWasmContinuation(mainBytes, { maxMemoryBytes: 4 * 1024 * 1024, allowWasi: true, polls: 'io+fuel', residency: true })
    const defProgram = await putWasmContinuationProgram(cas, defCompiled, 'public')
    const defRan = await executeWasiProcV3({
      cas, partition: 'public', context: {},
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib: libPkg }, program: defProgram, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 20_000_000 },
      inputs: { quantum: { entry: '_start', quantumFuel: 8_000, save: true, env: { LD_LIBRARY_PATH: '/pkg/lib' }, stdin: 'abXtsq' } },
    })
    const defCpRef = (defRan.output as { checkpointRoot: string }).checkpointRoot
    const defCp = JSON.parse(new TextDecoder().decode((await cas.get(parseCasRef(defCpRef), 'public'))!.bytes)) as StoredMerkleCheckpoint
    const defJob: SlicedJob = { module: job.module, commitment: defCp.commitment!, of: job.of }
    const defRead = await readJobState(cas, defJob, defCpRef, 'public')
    expect(await putJobState(cas, defJob, defRead!, defCp.quantumFuel!, 'public')).toBe(defCpRef)

    // 5. Verify duplicated `unread` / `stdout` / `stderr` fields between `JobState` and `hostState` are enforced
    await expect(
      putJobState(cas, job, { ...readBack!, unread: utf8('mismatch-unread') }, cp.quantumFuel!, 'public'),
    ).rejects.toThrow('JOB_SLICE_HOST_STATE_UNREAD_MISMATCH')
    await expect(
      putJobState(cas, job, { ...readBack!, stdout: { bytes: utf8('extra-stdout'), dropped: 0 } }, cp.quantumFuel!, 'public'),
    ).rejects.toThrow('JOB_SLICE_HOST_STATE_STDOUT_MISMATCH')
    await expect(
      putJobState(cas, job, { ...readBack!, stderr: { bytes: utf8('extra-stderr'), dropped: 0 } }, cp.quantumFuel!, 'public'),
    ).rejects.toThrow('JOB_SLICE_HOST_STATE_STDERR_MISMATCH')
    expect(() =>
      jobSlice(job, null, {
        quantumFuel: cp.quantumFuel!,
        at: { timeMs: 0, elapsedMs: 0, intentId: 'dl-rt' },
        fuel: readBack!.fuel,
        instructions: 1,
        stdout: utf8('different-stdout'),
        stderr: new Uint8Array(0),
        end: 'suspended',
        state: {
          unread: readBack!.unread.length,
          salt: readBack!.salt,
          memory: readBack!.memory,
          frames: readBack!.frames,
          globals: readBack!.globals,
          hostState: readBack!.hostState!,
        },
      }),
    ).toThrow('JOB_SLICE_HOST_STATE_STDOUT_MISMATCH')
  })

  // The release's Windows runners have no Rust; the Linux ones compare the two
  it.skipIf(process.platform === 'win32')('produces byte-for-byte identical HostProcessState and tmpRoot across TS executeWasiProcV3 and Rust reference::run_slices', async () => {
    // Always run incremental `cargo build` so the test never runs against a stale binary. The build is most of the time limit.
    await execFileAsync('cargo', ['build', '--quiet', '--manifest-path', 'proofs/system/Cargo.toml', '-p', 'chronolog-wasi-proof-core', '--features', 'reference', '--example', 'slice_state_dump'], {
      cwd: new URL('../../..', import.meta.url).pathname,
    })
    const dumpBin = new URL('../../../proofs/system/target/debug/examples/slice_state_dump', import.meta.url).pathname
    const wat = `(module
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
      (import "wasi_snapshot_preview1" "random_get" (func $rng (param i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 2)
      (data (i32.const 100) "mnt/a.txt")
      (data (i32.const 120) "tmp/sub")
      (data (i32.const 140) "tmp/sub/b.txt")
      (data (i32.const 160) "hello-mnt!")
      (data (i32.const 180) "hello-tmp!")
      (data (i32.const 200) "out\\n")
      (func (export "_start")
        (local $fd i32) (local $i i32)
        (i32.store (i32.const 0) (i32.const 300)) (i32.store (i32.const 4) (i32.const 3))
        (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
        (drop (call $rng (i32.const 320) (i32.const 8)))
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 9) (i32.const 9) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 16)))
        (local.set $fd (i32.load (i32.const 16)))
        (i32.store (i32.const 0) (i32.const 160)) (i32.store (i32.const 4) (i32.const 10))
        (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
        (drop (call $mkdir (i32.const 3) (i32.const 120) (i32.const 7)))
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 140) (i32.const 13) (i32.const 9) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 20)))
        (i32.store (i32.const 0) (i32.const 180)) (i32.store (i32.const 4) (i32.const 10))
        (drop (call $write (i32.load (i32.const 20)) (i32.const 0) (i32.const 1) (i32.const 8)))
        (drop (call $close (i32.load (i32.const 20))))
        (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (i32.const 4))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
        (loop $L
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $L (i32.lt_u (local.get $i) (i32.const 3000)))
        )
        (drop (call $close (local.get $fd)))
        (call $exit (i32.const 0))
      )
    )`
    const m = binaryen.parseText(wat)
    const wasm = m.emitBinary()
    m.dispose()
    const quantum = 6000, maxFuel = 1_000_000, maxMem = 1 << 20, stdin = 'abcdefghij'

    // 1. Run in Rust reference::run_slices
    const rustJson = execFileSync(dumpBin, [String(quantum), String(maxFuel), String(maxMem), stdin], { input: Buffer.from(wasm) }).toString()
    const rustSlices = JSON.parse(rustJson) as { index: number; fuel: number; suspended: boolean; exitCode: number | null; stdoutHex: string; hostHex: string | null; tmpRoot: string | null }[]

    // 2. Run in TypeScript executeWasiProcV3
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const compiled = await compileWasmContinuation(wasm, { maxMemoryBytes: maxMem, allowWasi: true, polls: 'io+fuel', residency: true })
    const program = await putWasmContinuationProgram(cas, compiled, 'public')
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel, maxMemoryBytes: maxMem }
    const tsSlices: { index: number; fuel: number; suspended: boolean; exitCode: number | null; hostHex: string | null; tmpRoot: string | null }[] = []
    for (let at: string | undefined, idx = 0; ; idx++) {
      const out = (await executeWasiProcV3({
        cas, descriptor, partition: 'public', context: {},
        inputs: { quantum: { entry: '_start', quantumFuel: quantum, save: true, ...(at ? { checkpointRoot: at } : { argv: ['prog'], stdin }) } },
      })).output as { status?: string; exitCode?: number; checkpointRoot?: string; quantumFuelUsed: number }
      at = out.checkpointRoot
      if (at === undefined) {
        tsSlices.push({ index: idx + 1, fuel: out.quantumFuelUsed, suspended: false, exitCode: out.exitCode ?? null, hostHex: null, tmpRoot: null })
        break
      }
      const enc = await encodeCheckpointProcessState(cas, at)
      const dec = decodeHostProcessState(enc.hostBytes)
      tsSlices.push({ index: idx + 1, fuel: out.quantumFuelUsed, suspended: true, exitCode: null, hostHex: bytesToHex(enc.hostBytes), tmpRoot: dec.tmpRoot?.replace(/^cas:sha256-/, '') ?? null })
    }

    expect(tsSlices.length).toBeGreaterThanOrEqual(2)
    expect(rustSlices.length).toBe(tsSlices.length)
    for (let i = 0; i < rustSlices.length; i++) {
      const r = rustSlices[i]!, t = tsSlices[i]!
      expect(r.suspended, `slice ${i + 1} suspended`).toBe(t.suspended)
      expect(r.exitCode, `slice ${i + 1} exitCode`).toBe(t.exitCode)
      expect(r.fuel, `slice ${i + 1} fuel`).toBe(t.fuel)
      expect(r.tmpRoot, `slice ${i + 1} tmpRoot`).toBe(t.tmpRoot)
      if (r.hostHex !== t.hostHex && r.hostHex !== null && t.hostHex !== null) {
        const ser = (h: string) => JSON.stringify(decodeHostProcessState(Buffer.from(h, 'hex')), (_, v) => typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v, 2)
        expect(ser(r.hostHex), `slice ${i + 1} decoded HostProcessState`).toBe(ser(t.hostHex))
      }
      expect(r.hostHex, `slice ${i + 1} canonical HostProcessState bytes`).toBe(t.hostHex)
    }
  }, 300_000)

  // The release's Windows runners have no Rust; the Linux ones compare the two
  it.skipIf(process.platform === 'win32')('produces byte-for-byte identical HostProcessState across TS and Rust with mmap, signals, chmod, symlink, unlink, umask, and dynamic libraries', async () => {
    await execFileAsync('cargo', ['build', '--quiet', '--manifest-path', 'proofs/system/Cargo.toml', '-p', 'chronolog-wasi-proof-core', '--features', 'reference', '--example', 'slice_state_dump'], {
      cwd: new URL('../../..', import.meta.url).pathname,
    })
    const dumpBin = new URL('../../../proofs/system/target/debug/examples/slice_state_dump', import.meta.url).pathname

    // Part A: POSIX host state — umask, chmod, symlink, unlink, shared mmap (+ close after mmap -> negative backing fd), sig_action, sig_mask
    const posixWat = `(module
      (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_symlink" (func $symlink (param i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (import "wasi_ext" "proc_umask" (func $umask (param i32 i32) (result i32)))
      (import "wasi_ext" "path_chmod" (func $chmod (param i32 i32 i32 i32) (result i32)))
      (import "wasi_ext" "map_shared" (func $mmap (param i32 i32 i32 i32 i64) (result i32)))
      (import "wasi_ext" "sig_mask" (func $sigmask (param i32 i32 i32 i32) (result i32)))
      (import "wasi_ext" "sig_catch" (func $sigcatch (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 4)
      (data (i32.const 100) "mnt/map.bin")
      (data (i32.const 120) "mnt/dead.txt")
      (data (i32.const 140) "mnt/link.txt")
      (data (i32.const 160) "target.txt")
      (data (i32.const 180) "mapped-payload!")
      (data (i32.const 200) "pkg/ro/info.txt")
      (func (export "_start")
        (local $fd i32) (local $rofd i32) (local $i i32)
        (drop (call $umask (i32.const 63) (i32.const 28))) ;; 0o077
        ;; Keep a read-only /pkg/ro/info.txt file open across the slice boundary!
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 200) (i32.const 15) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 24)))
        (local.set $rofd (i32.load (i32.const 24)))
        ;; Create mnt/map.bin, write 15 bytes, map_shared at 0x10000, then close backing fd
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 11) (i32.const 9) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 16)))
        (local.set $fd (i32.load (i32.const 16)))
        (i32.store (i32.const 0) (i32.const 180)) (i32.store (i32.const 4) (i32.const 15))
        (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
        (drop (call $chmod (i32.const 3) (i32.const 100) (i32.const 11) (i32.const 493))) ;; 0o755
        ;; map_shared(addr=65536, len=4096, prot=3, fd=$fd, off=0)
        (drop (call $mmap (i32.const 65536) (i32.const 4096) (i32.const 3) (local.get $fd) (i64.const 0)))
        (drop (call $close (local.get $fd)))
        ;; Create & unlink mnt/dead.txt + create symlink mnt/link.txt -> target.txt
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 120) (i32.const 12) (i32.const 9) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 20)))
        (drop (call $close (i32.load (i32.const 20))))
        (drop (call $unlink (i32.const 3) (i32.const 120) (i32.const 12)))
        (drop (call $symlink (i32.const 160) (i32.const 10) (i32.const 3) (i32.const 140) (i32.const 12)))
        ;; Signal mask (block bit 9 = SIGUSR1) & sig_catch (ignore bit 10)
        (drop (call $sigmask (i32.const 0) (i32.const 512) (i32.const 0) (i32.const 32)))
        (drop (call $sigcatch (i32.const 0) (i32.const 0) (i32.const 1024) (i32.const 0)))
        (loop $L
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $L (i32.lt_u (local.get $i) (i32.const 1500)))
        )
        (drop (call $close (local.get $rofd)))
        (call $exit (i32.const 0))
      )
    )`
    const pm = binaryen.parseText(posixWat)
    const posixWasm = pm.emitBinary()
    pm.dispose()
    const fixtureUrl0 = (name: string): string => new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url).pathname
    const roBytes = new Uint8Array(readFileSync(fixtureUrl0('chronolog-dl.syms')))
    const rustPosix = JSON.parse(execFileSync(dumpBin, ['6000', '1000000', '1048576', '', '--posix', '--pkg-file', `ro:info.txt=${fixtureUrl0('chronolog-dl.syms')}`], { input: Buffer.from(posixWasm) }).toString()) as {
      index: number; fuel: number; suspended: boolean; exitCode: number | null; hostHex: string | null; tmpRoot: string | null
    }[]
    const casP = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const roPkg = (await putTreeDag(casP, { 'info.txt': roBytes }, 'public')).ref
    const compiledP = await compileWasmContinuation(posixWasm, { maxMemoryBytes: 1 << 20, allowWasi: true, polls: 'io+fuel', residency: true })
    const progP = await putWasmContinuationProgram(casP, compiledP, 'public')
    const descP = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: 'posix-processes-v1' as const, packages: { ro: roPkg }, program: progP, maxFuel: 1_000_000, maxMemoryBytes: 1 << 20 }
    const tsPosix: typeof rustPosix = []
    for (let at: string | undefined, idx = 0; ; idx++) {
      const out = (await executeWasiProcV3({
        cas: casP, descriptor: descP, partition: 'public', context: {},
        inputs: { quantum: { entry: '_start', quantumFuel: 6000, save: true, ...(at ? { checkpointRoot: at } : { argv: ['prog'] }) } },
      })).output as { exitCode?: number; checkpointRoot?: string; quantumFuelUsed: number }
      at = out.checkpointRoot
      if (at === undefined) {
        tsPosix.push({ index: idx + 1, fuel: out.quantumFuelUsed, suspended: false, exitCode: out.exitCode ?? null, hostHex: null, tmpRoot: null })
        break
      }
      const enc = await encodeCheckpointProcessState(casP, at)
      const dec = decodeHostProcessState(enc.hostBytes)
      tsPosix.push({ index: idx + 1, fuel: out.quantumFuelUsed, suspended: true, exitCode: null, hostHex: bytesToHex(enc.hostBytes), tmpRoot: dec.tmpRoot?.replace(/^cas:sha256-/, '') ?? null })
    }
    expect(tsPosix.length).toBeGreaterThanOrEqual(2)
    expect(rustPosix.length).toBe(tsPosix.length)
    for (let i = 0; i < rustPosix.length; i++) {
      const r = rustPosix[i]!, t = tsPosix[i]!
      expect(r.suspended, `posix slice ${i + 1} suspended`).toBe(t.suspended)
      expect(r.exitCode, `posix slice ${i + 1} exitCode`).toBe(t.exitCode)
      expect(r.fuel, `posix slice ${i + 1} fuel`).toBe(t.fuel)
      if (r.hostHex !== t.hostHex && r.hostHex !== null && t.hostHex !== null) {
        const ser = (h: string) => JSON.stringify(decodeHostProcessState(Buffer.from(h, 'hex')), (_, v) => typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v, 2)
        expect(ser(r.hostHex), `posix slice ${i + 1} decoded HostProcessState`).toBe(ser(t.hostHex))
      }
      expect(r.hostHex, `posix slice ${i + 1} canonical HostProcessState bytes`).toBe(t.hostHex)
    }

    // Part B: Real dynamic linking (main.wasm + liba.so/libb.so) byte-for-byte parity on suspended slices
    const fixtureUrl = (name: string): string => new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url).pathname
    const mainBytes = new Uint8Array(readFileSync(fixtureUrl('main.wasm')))
    const libNames = ['liba.so', 'libb.so', 'libthrow.so', 'libunresolved.so', 'libloader.so']
    const pkgArgs = libNames.flatMap(n => ['--pkg-file', `lib:${n}=${fixtureUrl(n)}`])
    const rustDl = JSON.parse(execFileSync(dumpBin, ['8000', '20000000', String(4 * 1024 * 1024), 'abXtsq', '--env', 'LD_LIBRARY_PATH=/pkg/lib', ...pkgArgs], { input: Buffer.from(mainBytes) }).toString()) as {
      index: number; fuel: number; suspended: boolean; exitCode: number | null; hostHex: string | null; tmpRoot: string | null
    }[]
    const casD = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const libPkg = (await putTreeDag(casD, Object.fromEntries(libNames.map(n => [n, new Uint8Array(readFileSync(fixtureUrl(n)))])), 'public')).ref
    const compiledD = await compileWasmContinuation(mainBytes, { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024, allowWasi: true, polls: 'io+fuel', residency: true })
    const progD = await putWasmContinuationProgram(casD, compiledD, 'public')
    const descD = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib: libPkg }, program: progD, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 20_000_000 }
    const tsDl: typeof rustDl = []
    for (let at: string | undefined, idx = 0; ; idx++) {
      const out = (await executeWasiProcV3({
        cas: casD, descriptor: descD, partition: 'public', context: {},
        inputs: { quantum: { entry: '_start', quantumFuel: 8000, save: true, ...(at ? { checkpointRoot: at } : { argv: ['prog'], env: { LD_LIBRARY_PATH: '/pkg/lib' }, stdin: 'abXtsq' }) } },
      })).output as { exitCode?: number; checkpointRoot?: string; quantumFuelUsed: number }
      at = out.checkpointRoot
      if (at === undefined) {
        tsDl.push({ index: idx + 1, fuel: out.quantumFuelUsed, suspended: false, exitCode: out.exitCode ?? null, hostHex: null, tmpRoot: null })
        break
      }
      const enc = await encodeCheckpointProcessState(casD, at)
      tsDl.push({ index: idx + 1, fuel: out.quantumFuelUsed, suspended: true, exitCode: null, hostHex: bytesToHex(enc.hostBytes), tmpRoot: null })
    }
    expect(tsDl.length).toBeGreaterThanOrEqual(2)
    expect(rustDl.length).toBe(tsDl.length)
    for (let i = 0; i < rustDl.length; i++) {
      const r = rustDl[i]!, t = tsDl[i]!
      expect(r.suspended, `dl slice ${i + 1} suspended`).toBe(t.suspended)
      expect(r.exitCode, `dl slice ${i + 1} exitCode`).toBe(t.exitCode)
      expect(r.fuel, `dl slice ${i + 1} fuel`).toBe(t.fuel)
      if (r.hostHex !== t.hostHex && r.hostHex !== null && t.hostHex !== null) {
        const ser = (h: string) => JSON.stringify(decodeHostProcessState(Buffer.from(h, 'hex')), (_, v) => typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v, 2)
        expect(ser(r.hostHex), `dl slice ${i + 1} decoded HostProcessState`).toBe(ser(t.hostHex))
      }
      expect(r.hostHex, `dl slice ${i + 1} canonical HostProcessState bytes`).toBe(t.hostHex)
    }
  })

  it('refuses every unsupported or unknown checkpoint field by exact field name', async () => {
    const { cas, checkpointRef } = await runFirstStep()
    const baseCp = JSON.parse(new TextDecoder().decode((await cas.get(parseCasRef(checkpointRef), 'public'))!.bytes)) as Record<string, unknown>

    const cases: [string, (cp: Record<string, unknown>) => Record<string, unknown>][] = [
      ['checkpoint.futureField', cp => ({ ...cp, futureField: 1 })],
      ['checkpoint.threads', cp => ({ ...cp, threads: [] })],
      ['wasiState.job', cp => ({ ...cp, wasiState: { ...(cp.wasiState as Record<string, unknown>), job: {} } })],
      ['wasiState.endpoints', cp => ({ ...cp, wasiState: { ...(cp.wasiState as Record<string, unknown>), endpoints: {} } })],
      ['wasiState.exchanges', cp => ({ ...cp, wasiState: { ...(cp.wasiState as Record<string, unknown>), exchanges: {} } })],
      ['wasiState.watches', cp => ({ ...cp, wasiState: { ...(cp.wasiState as Record<string, unknown>), watches: {} } })],
      ['wasiState.src', cp => ({ ...cp, wasiState: { ...(cp.wasiState as Record<string, unknown>), src: {} } })],
      ['wasiState.tty', cp => ({ ...cp, wasiState: { ...(cp.wasiState as Record<string, unknown>), tty: { raw: true } } })],
      ['wasiState.inbox', cp => ({ ...cp, wasiState: { ...(cp.wasiState as Record<string, unknown>), inbox: [{ kind: 'stdin', data: 'x' }] } })],
      ['wasiState.ext.handles', cp => ({ ...cp, wasiState: { ...(cp.wasiState as Record<string, unknown>), ext: { handles: [[3, 1]], mappings: [] } } })],
      ['wasiState.ext.newExtField', cp => ({ ...cp, wasiState: { ...(cp.wasiState as Record<string, unknown>), ext: { handles: [], mappings: [], newExtField: true } } })],
      ['wasiState.openFds[].mystery', cp => ({ ...cp, wasiState: { ...(cp.wasiState as Record<string, unknown>), openFds: [{ fd: 5, path: '/a', offset: 0, writable: false, append: false, dirty: false, mystery: 1 }] } })],
    ]
    for (const [expectedName, mutate] of cases) {
      const ref = casRef(await cas.put(utf8(JSON.stringify(mutate(baseCp))), [], 'public'))
      await expect(encodeCheckpointProcessState(cas, ref), expectedName).rejects.toThrow(`JOB_SLICE_UNSUPPORTED_FIELD:${expectedName}`)
    }
  })
})
