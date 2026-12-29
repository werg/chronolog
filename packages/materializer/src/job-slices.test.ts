/**
 * What a device makes of the slices of a job without running them (docs/WASM_NATIVE_JOBS.md), beside a device that runs them: after each slice both have the same checkpoint, to the byte. That a proof
 * holds is stood in for here by the names of the slices that were really run.
 */
import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import { bytesToBase64, bytesToHex, decodeUtf8, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, putPackageDag } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { CONTINUATION_DEFINITION_FORMAT, CONTINUATION_SEED_FORMAT, ContinuationChain, putContinuationDefinition, putContinuationSeed } from './continuation-chain.js'
import { DerivationTable } from './derivation-table.js'
import { decodeHostProcessState } from './job-state-format.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { driveOf, MOUNTED_FILES, stepAt } from './job-slices-drive.fixture.js'
import { stableJson } from './wasi-process-statement.js'
import { jobContent } from './wasi-process-run.js'
import { followJobSlices, jobSlice, type JobState, jobStateName, putJobState, putSlicedJob, readJobState, type SlicedJob, type ToldSlice } from './job-slices.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

const MEMORY = 1 << 20, MAX_FUEL = 1 << 24, QUANTUM = 3000
/** Reads its input a few bytes at a time and writes each piece `times` times, to both outputs in turn. Its memory grows, and it keeps a global. */
const program = (times: number) => binaryen.parseText(`(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (global $sum (mut i64) (i64.const 1))
  (func $put (param $n i32) (param $times i32)
    (loop $l
      (global.set $sum (i64.mul (i64.add (global.get $sum) (i64.extend_i32_u (local.get $times))) (i64.const 31)))
      (i64.store (i32.const 65528) (global.get $sum))
      (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (local.get $n))
      (drop (call $write (i32.add (i32.const 1) (i32.eqz (i32.rem_u (local.get $times) (i32.const 5)))) (i32.const 0) (i32.const 1) (i32.const 8)))
      (br_if $l (local.tee $times (i32.sub (local.get $times) (i32.const 1))))))
  (func (export "_start") (local $n i32)
    (drop (memory.grow (i32.const 1)))
    (loop $l
      (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 7))
      (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (if (local.tee $n (i32.load (i32.const 8))) (then (call $put (local.get $n) (i32.const ${times})) (br $l))))
    (call $exit (i32.const 3))))`).emitBinary()

/** Makes files on the drive and writes the inodes that it sees at them, between waits that last some slices (the Rust comparison runs it too). */
const driven = () => binaryen.parseText(readFileSync(new URL('../../../proofs/wasm-native/tests/driven.wat', import.meta.url), 'utf8')).emitBinary()

/** The job of `tests/mounted.wat`, which reads and changes a drive that it has mounted. */
const mounted = () => binaryen.parseText(readFileSync(new URL('../../../proofs/wasm-native/tests/mounted.wat', import.meta.url), 'utf8')).emitBinary()

interface Output { readonly commands?: readonly JsonValue[]; readonly status?: string; readonly exitCode?: number; readonly checkpointRoot?: string; readonly stdoutDelta?: string; readonly stdout?: string; readonly stderr?: string; readonly quantumFuelUsed: number }
/** Runs a job on the runtime. What it says of each slice is read from the checkpoints, as whoever proves a slice has it. */
async function ran(times: number, stdin: string, bytes = program(times), on?: Awaited<ReturnType<typeof driveOf>>, cas = new ContentAddressedStore({ store: new MemoryBytesStore() })) {
  const compiled = await compileWasmContinuation(bytes, { maxMemoryBytes: MEMORY, allowWasi: true, polls: 'io+fuel', residency: true })
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MEMORY, maxFuel: MAX_FUEL, program: await putWasmContinuationProgram(cas, compiled, 'public') }
  const json = async (ref: string) => JSON.parse(decodeUtf8((await cas.get(parseCasRef(ref), 'public'))!.bytes)) as { commitment: string }
  let job: SlicedJob | undefined, before: JobState | null = null
  const told: ToldSlice[] = [], checkpoints: string[] = [], roots: string[] = []
  for (let at: string | undefined; ;) {
    const quantum = { entry: '_start', quantumFuel: QUANTUM, save: true, ...(at === undefined ? { argv: ['job', 'x'], stdin } : { checkpointRoot: at }) }
    const now = stepAt(told.length)
    const step = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: on?.context() ?? {}, inputs: { quantum, ...now } })
    const out = step.output as unknown as Output
    // What a proof states of a step on a mounted drive: what it read there, and what it wrote
    const { pure: _pure, ...read } = step.reads, said = on === undefined ? {} : {
      reads: utf8(stableJson({ ...read, mountedDrive: true })),
      ...((out.commands?.length ?? 0) > 0 ? { effects: utf8(stableJson({ commands: out.commands as JsonValue[] })) } : {}),
    }
    await on?.wrote(out.commands ?? [])
    if (on !== undefined) roots.push(on.root())
    at = out.checkpointRoot
    job ??= {
      module: casRef((await putBlobDag(cas, bytes, 'public')).hash), commitment: (await json(at ?? '')).commitment,
      of: { args: ['job', 'x'], env: {}, stdin: utf8(stdin), maxFuel: MAX_FUEL, maxMemoryBytes: MEMORY, salt: new Uint8Array(32), packageInodes: false, queriesLog: false, packages: {}, executables: [], writes: [] },
    }
    const after: JobState | null = at === undefined ? null : await readJobState(cas, job, at)
    const wrote = (name: 'stdout' | 'stderr'): Uint8Array => {
      const all = after === null ? { bytes: utf8(out[name] ?? ''), dropped: 0 } : after[name], had = before === null ? 0 : before[name].bytes.length + before[name].dropped
      return all.bytes.slice(had - all.dropped)
    }
    told.push({
      ...said, quantumFuel: QUANTUM, at: now, end: after === null ? 'exit' : 'suspended', ...(after === null ? { code: out.exitCode! } : {}), fuel: out.quantumFuelUsed, instructions: out.quantumFuelUsed, stdout: wrote('stdout'), stderr: wrote('stderr'),
      ...(after === null ? {} : { state: { memory: after.memory, frames: after.frames, globals: after.globals, unread: after.unread.length, ...(after.hostState === undefined ? {} : { hostState: after.hostState }) } }),
    })
    if (at === undefined || after === null) { expect(at, 'a state that is read is one that is written').toBeUndefined(); return { cas, descriptor, job, told, checkpoints, roots, out } }
    checkpoints.push(at)
    before = after
  }
}

/** A chain of the job's steps on a device with this store, which runs nothing. */
async function openChain(cas: ContentAddressedStore, job: SlicedJob, at: { readonly sequence: number; readonly stateRef: string }, inputs?: { name: string; ref: string }[], quantumWork = QUANTUM) {
  const node = async (text: string) => casRef(await cas.put(utf8(text), [], 'public'))
  const definition = {
    format: CONTINUATION_DEFINITION_FORMAT, logId: 'a'.repeat(64), topic: 'jobs/one', incarnation: 'b'.repeat(64), revision: await node('{}'), fn: job.module,
    inputs: inputs ?? [{ name: 'job', ref: await putSlicedJob(cas, job) }], quantumWork, clock: { epochNanoseconds: '0', nanosecondsPerWorkUnit: '1' },
  } as const
  const seedRef = await putContinuationSeed(cas, { format: CONTINUATION_SEED_FORMAT, definition: await putContinuationDefinition(cas, definition), ...at, status: 'runnable', authorityRef: await node('[]') })
  const table = new DerivationTable({ cas, allowed: new Set([job.module]), policy: { mode: 'execute' }, claims: () => [], sandbox: { invoke: () => { throw new Error('it ran something') }, runJob: () => { throw new Error('it ran something') } } })
  return ContinuationChain.open({ cas, table, definition, seedRef, acceptSeed: () => Promise.resolve(true) })
}

it('a device that runs nothing has the checkpoints of one that runs every slice, and goes on from them', async () => {
  // The second writes more than a checkpoint keeps of an output
  for (const [times, stdin] of [[200, 'some input for it'], [4000, 'thirty bytes of input for this']] as const) {
    const { cas, descriptor, job, told, checkpoints, out } = await ran(times, stdin)
    expect(checkpoints.length).toBeGreaterThan(3)
    const other = new ContentAddressedStore({ store: new MemoryBytesStore() }), proved = new Set<string>()
    let state: JobState | null = null
    for (const [i, checkpoint] of checkpoints.entries()) {
      state = await followJobSlices(job, state, [told[i]!], run => { proved.add(bytesToHex(run)); return Promise.resolve() })
      expect(await putJobState(other, job, state!, QUANTUM), `slice ${i}`).toBe(checkpoint)
    }
    expect(state!.stdout.dropped > 0).toBe(times === 4000)
    expect(await followJobSlices(job, state, [told.at(-1)!], () => Promise.resolve())).toBeNull()
    expect(told.at(-1)).toMatchObject({ end: 'exit', code: 3 })
    expect(proved.size).toBe(checkpoints.length)
    // All at once, and from a checkpoint in the middle that a device already has
    expect(await followJobSlices(job, null, told, () => Promise.resolve())).toBeNull()
    const from = (await readJobState(cas, job, checkpoints[1]!))!
    expect(jobStateName(from)).toEqual(jobStateName((await followJobSlices(job, null, told.slice(0, 2), () => Promise.resolve()))!))
    // The runtime goes on from what was written here
    const at = await putJobState(cas, job, (await followJobSlices(job, from, told.slice(2, checkpoints.length), () => Promise.resolve()))!, QUANTUM)
    const last = (await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', quantumFuel: QUANTUM, save: true, checkpointRoot: at } } })).output
    expect(last).toMatchObject({ status: 'exited', exitCode: 3, quantumFuelUsed: out.quantumFuelUsed })
  }
}, 120_000)

it('no other slice has the name of one that was proved, and nothing is taken that a state has no place for', async () => {
  const { cas, job, told, checkpoints } = await ran(200, 'some input for it')
  const proved = new Set<string>()
  await followJobSlices(job, null, told, run => { proved.add(bytesToHex(run)); return Promise.resolve() })
  const follow = (slices: readonly ToldSlice[], from: JobState | null = null, of = job) => followJobSlices(of, from, slices, run => proved.has(bytesToHex(run)) ? Promise.resolve() : Promise.reject(new Error('no proof')))
  await expect(follow(told)).resolves.toBeNull()
  const [first, second] = [told[0]!, told[1]!], state = second.state!, changed = (bytes: Uint8Array) => bytes.with(0, bytes[0]! ^ 1)
  for (const slices of [
    [second], [first, first], [first, told[2]!], told.toSpliced(1, 1), [told.at(-1)!],
    [first, { ...second, fuel: second.fuel - 1 }], [first, { ...second, instructions: 1 }], [first, { ...second, quantumFuel: QUANTUM + 1 }],
    [first, { ...second, stdout: utf8('a lie') }], [first, { ...second, stderr: utf8('a lie') }],
    [first, { ...second, state: { ...state, memory: first.state!.memory } }], [first, { ...second, state: { ...state, frames: changed(state.frames) } }],
    [first, { ...second, state: { ...state, globals: changed(state.globals) } }], [{ ...first, state: { ...first.state!, unread: first.state!.unread - 1 } }],
    [first, { ...second, state: { ...state, salt: new Uint8Array(32).fill(1) } }],
    [...told.slice(0, -1), { ...told.at(-1)!, code: 0 }], [...told.slice(0, -1), { ...told.at(-1)!, end: 'trapped' as const }],
  ]) await expect(follow(slices)).rejects.toThrow('no proof')
  // Nor the slices of a job that was asked something else
  await expect(follow(told, null, { ...job, of: { ...job.of, stdin: utf8('other input for it') } })).rejects.toThrow('no proof')
  await expect(follow(told, null, { ...job, of: { ...job.of, args: ['job'] } })).rejects.toThrow('no proof')
  // A memory is as long as its root says: what is told is what the root is the hash of, and nothing else in its place
  const text = decodeUtf8(state.memory), longer = text.replace('"byteLength":131072', '"byteLength":131073')
  expect(longer).not.toBe(text)
  await expect(follow([first, { ...second, state: { ...state, memory: utf8(longer) } }])).rejects.toThrow('no proof')
  await expect(follow([first, { ...second, state: { ...state, memory: utf8('{}') } }])).rejects.toThrow('JOB_SLICE_MEMORY')
  await expect(follow([...told, first])).rejects.toThrow('JOB_SLICE_AFTER_THE_END')
  await expect(follow([{ ...first, end: 'exit' }])).rejects.toThrow('JOB_SLICE_END')
  for (const unread of [99, -1, 0.5]) await expect(follow([{ ...first, state: { ...first.state!, unread } }])).rejects.toThrow('JOB_SLICE_INPUT')
  expect(() => jobSlice(job, null, { ...first, fuel: -1 })).toThrow()

  // A checkpoint with something more, or of another job, is no such state
  const node = JSON.parse(decodeUtf8((await cas.get(parseCasRef(checkpoints[0]!), 'public'))!.bytes)) as Record<string, unknown> & { wasiState: object }
  for (const other of [{ ...node, childFuel: '1' }, { ...node, wasiState: { ...node.wasiState, rngCounter: 1 } }, { ...node, maxFuel: 5 }]) {
    expect(await readJobState(cas, job, casRef(await cas.put(utf8(JSON.stringify(other)), [], 'public')))).toBeNull()
  }
  expect(await readJobState(cas, { ...job, commitment: 'f'.repeat(64) }, checkpoints[0]!)).toBeNull()
  expect(await readJobState(cas, job, checkpoints[0]!)).not.toBeNull()
}, 120_000)

it('a chain goes on by proved slices without running anything, all of them or none', async () => {
  const { cas, job, told, checkpoints, out } = await ran(200, 'some input for it')
  const proved = new Set<string>()
  await followJobSlices(job, null, told, run => { proved.add(bytesToHex(run)); return Promise.resolve() })
  const holds = (run: Uint8Array) => proved.has(bytesToHex(run)) ? Promise.resolve() : Promise.reject(new Error('no proof'))
  const asked = await putSlicedJob(cas, job)
  const opened = (at: { readonly sequence: number; readonly stateRef: string }, inputs?: { name: string; ref: string }[], quantumWork?: number) => openChain(cas, job, at, inputs, quantumWork)
  const chain = await opened({ sequence: 0, stateRef: asked }), begun = chain.frontier
  await expect(chain.advanceFromSlices(job, [told[0]!, { ...told[1]!, stdout: utf8('a lie') }], holds)).rejects.toThrow('no proof')
  await expect(chain.advanceFromSlices({ ...job, of: { ...job.of, stdin: utf8('other') } }, told, holds)).rejects.toThrow('CONTINUATION_JOB_BINDING')
  expect(chain.frontier).toEqual(begun)
  expect(await chain.advanceFromSlices(job, told.slice(0, 2), holds)).toMatchObject({ sequence: 2, stateRef: checkpoints[1], status: 'runnable' })
  await expect(chain.advanceFromSlices(job, told.slice(1), holds)).rejects.toThrow('no proof')
  const end = await chain.advanceFromSlices(job, told.slice(2), holds)
  expect(end).toMatchObject({ sequence: told.length, status: 'terminated' })
  expect(JSON.parse(decodeUtf8((await cas.get(parseCasRef(end.stateRef), 'public'))!.bytes))).toMatchObject({
    job: asked, end: 'exit', code: 3, slices: told.length, stdout: { base64: bytesToBase64(utf8(out.stdout!)), dropped: 0 },
  })
  await expect(chain.advanceFromSlices(job, [told[0]!], holds)).rejects.toThrow('CONTINUATION_JOB_STATE')

  // From a checkpoint that is accepted, the same steps; not from one with another number, nor for other work
  const later = await opened({ sequence: 2, stateRef: checkpoints[1]! })
  expect(await later.advanceFromSlices(job, told.slice(2), holds)).toMatchObject({ sequence: told.length, stateRef: end.stateRef })
  for (const [at, why] of [[{ sequence: 1, stateRef: checkpoints[1]! }, 'JOB_STATE'], [{ sequence: 2, stateRef: asked }, 'JOB_STATE']] as const) {
    await expect((await opened(at)).advanceFromSlices(job, told.slice(2), holds)).rejects.toThrow(`CONTINUATION_${why}`)
  }
  await expect((await opened({ sequence: 0, stateRef: asked }, [])).advanceFromSlices(job, told, holds)).rejects.toThrow('CONTINUATION_JOB_BINDING')
  await expect((await opened({ sequence: 0, stateRef: asked }, undefined, QUANTUM + 1)).advanceFromSlices(job, told, holds)).rejects.toThrow('CONTINUATION_QUANTUM')
}, 120_000)

it('a job that made files on the drive has its states, with the inodes that it saw', async () => {
  const { cas, descriptor, job, told, checkpoints, out } = await ran(1, '', driven())
  expect(out).toMatchObject({ exitCode: 3 })
  expect(checkpoints.length).toBeGreaterThan(2)
  const other = new ContentAddressedStore({ store: new MemoryBytesStore() })
  let state: JobState | null = null
  for (const [i, checkpoint] of checkpoints.entries()) {
    state = await followJobSlices(job, state, [told[i]!], () => Promise.resolve())
    expect(await putJobState(other, job, state!, QUANTUM), `slice ${i}`).toBe(checkpoint)
    expect(jobStateName((await readJobState(cas, job, checkpoint))!)).toEqual(jobStateName(state!))
  }
  // Those of the files that are there are part of the last state
  expect(Object.keys(decodeHostProcessState(state!.hostState!).inodes).sort()).toEqual(['/new', '/two'])
  const said = told.map(t => decodeUtf8(t.stdout)).join('').trim().split(' ')
  expect(said.slice(0, 3), 'a file keeps its inode from slice to slice').toEqual([said[0], said[0], said[0]])
  // The second file's inode is chosen in a later slice than the first's, under the job's one intent
  expect(said[3], 'two files made in different slices are two files').not.toBe(said[0])
  // How many were chosen is a count, and the runtime goes on from no checkpoint that has something else there
  const saved = (await cas.get(parseCasRef(checkpoints.at(-1)!), 'public'))!, node = JSON.parse(decodeUtf8(saved.bytes)) as Record<string, unknown> & { wasiState: { inodesChosen: number } }
  expect(node.wasiState.inodesChosen).toBeGreaterThan(1)
  const resumed = async (inodesChosen: unknown) => {
    const at = casRef(await cas.put(utf8(JSON.stringify({ ...node, wasiState: { ...node.wasiState, inodesChosen } })), saved.links, 'public'))
    return (await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', quantumFuel: QUANTUM, save: true, checkpointRoot: at } } })).output
  }
  expect(await resumed(node.wasiState.inodesChosen)).not.toHaveProperty('rejected')
  for (const bad of [-1, 0.5, '2']) expect(await resumed(bad)).toMatchObject({ rejected: 'wasi:invalid_checkpoint' })
}, 120_000)

it('a job on a mounted drive is followed step by step, with the checkpoint and the drive of a device that runs it', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), ranOn = await driveOf(cas, MOUNTED_FILES)
  const { job, told, checkpoints, roots, out } = await ran(1, '', mounted(), ranOn, cas)
  expect(out).toMatchObject({ exitCode: 3 })
  expect(checkpoints.length).toBeGreaterThan(3)
  expect(told.map(t => decodeUtf8(t.stdout)).join('')).toContain('from the drive\nmade by the job\nadded later\nmade by the job\nfirst\nmade by the job\nadded later\nrenamed\n')
  const followed = await driveOf(cas, MOUNTED_FILES), holds = () => Promise.resolve()
  const on = { cas, context: () => followed.context(), wrote: (_index: number, commands: readonly JsonValue[]) => followed.wrote(commands) }
  let state: JobState | null = null
  for (const [i, one] of told.entries()) {
    state = await followJobSlices(job, state, [one], holds, on)
    if (i < checkpoints.length) expect(await putJobState(cas, job, state!, QUANTUM), `step ${i}`).toBe(checkpoints[i])
    else expect(state).toBeNull()
    expect(followed.root(), `the drive after step ${i}`).toBe(roots[i])
  }
  // A device whose drive has something else where the step read is not moved, nor one that has none
  const other = await driveOf(cas, { ...MOUNTED_FILES, '/in': 'something else\n' })
  await expect(followJobSlices(job, null, [told[0]!], holds, { ...on, context: () => other.context() })).rejects.toThrow('JOB_SLICE_DRIVE')
  await expect(followJobSlices(job, null, [told[0]!], holds)).rejects.toThrow('JOB_SLICE_DRIVE')
  // Nor is a step that says nothing of the drive taken by a device that has one
  const { reads: _reads, ...silent } = told[0]!
  await expect(followJobSlices(job, null, [silent], holds, on)).rejects.toThrow('JOB_SLICE_DRIVE')
}, 120_000)

it('a job that asks where it is, moves and closes an output has its states, which say of its descriptors only what differs from how it began', async () => {
  const moved = binaryen.parseText(readFileSync(new URL('../../../proofs/wasm-native/tests/moved.wat', import.meta.url), 'utf8')).emitBinary()
  const { cas, descriptor, job, told, checkpoints, out } = await ran(1, '', moved)
  expect(out).toMatchObject({ exitCode: 3 })
  expect(checkpoints.length).toBeGreaterThan(3)
  const other = new ContentAddressedStore({ store: new MemoryBytesStore() })
  let state: JobState | null = null
  const shapes: string[] = []
  for (const [i, checkpoint] of checkpoints.entries()) {
    state = await followJobSlices(job, state, [told[i]!], () => Promise.resolve())
    expect(await putJobState(other, job, state!, QUANTUM), `slice ${i}`).toBe(checkpoint)
    const { wasiState } = JSON.parse(decodeUtf8((await cas.get(parseCasRef(checkpoint), 'public'))!.bytes)) as { wasiState: { ext?: { cwd?: string }; openFds?: { fd: number }[] } }
    const shape = wasiState.ext === undefined ? 'as begun' : `${wasiState.ext.cwd ?? '/'} ${(wasiState.openFds ?? []).map(f => f.fd).join(',')}`
    if (shapes.at(-1) !== shape) shapes.push(shape)
    const last = (await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', quantumFuel: MAX_FUEL, save: true, checkpointRoot: checkpoint } } })).output
    expect(last, `from slice ${i}`).toMatchObject({ status: 'exited', exitCode: 3, stdout: out.stdout! })
  }
  // The calls of a C program's beginning change nothing that a state says, nor does a move that was undone. A closed output does
  expect(shapes).toEqual(['as begun', '/mnt/d 0,1,2,3', 'as begun', '/ 0,1,3'])
}, 120_000)

/** A device that has what it was asked to run and nothing else. What it lacks it asks of `from`, which stands for the log, by name. */
async function secondDevice(from: ContentAddressedStore, times: number, bytes = program(times)) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), compiled = await compileWasmContinuation(bytes, { maxMemoryBytes: MEMORY, allowWasi: true, polls: 'io+fuel', residency: true })
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MEMORY, maxFuel: MAX_FUEL, program: await putWasmContinuationProgram(cas, compiled, 'public') }
  await putBlobDag(cas, bytes, 'public')
  const fetched = new Set<string>()
  const fetch = async (hashes: readonly string[]) => {
    for (const hash of hashes) {
      const node = await from.get(hash, 'public')
      if (node === null) throw new Error(`nobody has ${hash}`)
      fetched.add(hash)
      await cas.put(node.bytes, node.links, 'public')
    }
  }
  /** One step on the runtime, from a checkpoint that this device has. */
  const step = async (checkpointRoot: string, n: number, fetches = true): Promise<Output> => {
    for (;;) {
      try {
        return (await executeWasiProcV3({
          cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', quantumFuel: QUANTUM, save: true, checkpointRoot }, ...stepAt(n) },
          ...(fetches ? { fetchNodes: fetch, fetchMissing: missing => fetch('nodes' in missing ? missing.nodes : [missing.tree]) } : {}),
        })).output as unknown as Output
      } catch (error) {
        if (!fetches || !(error instanceof MissingDependencyError) || fetched.has(error.hash)) throw error
        await fetch([error.hash])
      }
    }
  }
  return { cas, fetch, fetched, step }
}

it('a second device with nothing of the first\'s goes on from a proved state to the same end', async () => {
  for (const [times, stdin, bytes] of [[200, 'some input for it', program(200)], [1, '', driven()]] as const) {
    const { cas, job, told, checkpoints, out } = await ran(times, stdin, bytes)
    const other = await secondDevice(cas, times, bytes)
    // Both are in this one process: what it keeps of the first device's runs, their pages and their outcomes, is forgotten
    clearWarmContinuationInstances()
    clearPureWasiProcV3Memo()
    // Nothing runs up to here: the state is what the proofs show, and of its memory there is only the name
    const chain = await openChain(other.cas, job, { sequence: 0, stateRef: await putSlicedJob(other.cas, job) })
    const { stateRef: at } = await chain.advanceFromSlices(job, told.slice(0, 2), () => Promise.resolve())
    expect(at).toBe(checkpoints[1])
    const [pages] = (await other.cas.get(parseCasRef((JSON.parse(decodeUtf8((await other.cas.get(parseCasRef(at), 'public'))!.bytes)) as { memoryRoot: string }).memoryRoot), 'public'))!.links
    expect(await other.cas.get(pages!, 'public'), 'of its memory it has only the name').toBeNull()
    // The first program reads its memory in its next step, and so doesn't go on without it. The other only counts there
    if (times === 200) await expect(other.step(at, 2, false), 'its pages are not here').rejects.toThrow('MISSING_DEPENDENCY')
    // From there it runs: each step leaves what the first device's did
    let last = await other.step(at, 2), n = 2
    for (; last.checkpointRoot !== undefined; n++) {
      expect(last.checkpointRoot, `step ${n}`).toBe(checkpoints[n])
      last = await other.step(last.checkpointRoot, n + 1)
    }
    expect(n).toBe(checkpoints.length)
    expect(other.fetched, 'the pages were fetched').toContain(pages)
    expect(last).toMatchObject({ status: 'exited', exitCode: out.exitCode, quantumFuelUsed: out.quantumFuelUsed, stdout: out.stdout!, stderr: out.stderr! })
  }
}, 240_000)

it('records what a job read of its packages, for the prover', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), content = jobContent(cas)
  const bytes = binaryen.parseText(readFileSync(new URL('../../../proofs/wasm-native/tests/packaged.wat', import.meta.url), 'utf8')).emitBinary()
  const compiled = await compileWasmContinuation(bytes, { maxMemoryBytes: MEMORY, allowWasi: true, polls: 'io+fuel', residency: true })
  const note = utf8('longer than what a step reads of it\n'), other = utf8('nobody opens this one\n')
  const packages = { data: (await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { note, other } })).ref }
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MEMORY, maxFuel: MAX_FUEL, program: await putWasmContinuationProgram(cas, compiled, 'public'), packages }
  let written = ''
  for (let at: string | undefined; ;) {
    const quantum = { entry: '_start', quantumFuel: QUANTUM, save: true, ...(at === undefined ? { argv: ['job'], stdin: '' } : { checkpointRoot: at }) }
    const out = (await executeWasiProcV3({ cas: content.cas, descriptor, partition: 'public', context: {}, inputs: { quantum } })).output as unknown as Output
    at = out.checkpointRoot
    written += out.stdoutDelta ?? out.stdout ?? ''
    if (at === undefined) break
  }
  expect(written).toContain(decodeUtf8(note).slice(-8))
  const read = content.nodes(packages).map(n => n.bytesBase64)
  expect(read).toContain(bytesToBase64(note))
  expect(read).not.toContain(bytesToBase64(other))
  expect(content.nodes({}), 'nothing but what the packages reach').toEqual([])
})

