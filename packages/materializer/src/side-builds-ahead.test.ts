// A step that puts libraries on its drive (pip installing a wheel) is followed by one that loads
// them. The device that ran it builds them on workers nobody waits on, so the `dlopen` finds the
// build, or waits for the one being made. A build it cannot make ahead is made in the `dlopen`.
import { readFileSync } from 'node:fs'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag, putTreeDag } from '@chronolog/records'
import { beforeEach, expect, it } from 'vitest'
import { runDerivationJob, type DerivationJob, type DerivationJobEnv, type DerivationJobResult } from './derivation-job.js'
import { DerivationTable } from './derivation-table.js'
import { WASM_CONTINUATION_BUILD_FORMAT, sideBuildKey, type ProgramBuilds } from './program-builds.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor } from './wasi-proc-v3.js'
import { clearSideBuilds, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { compileWasmContinuation, compileWasmContinuationSide } from './wasm-continuation-compiler.js'

const fixture = (name: string): Uint8Array => new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))
const LIBS = ['liba.so', 'libb.so']
const sideBuildsMade = () => perfCounters()['wasm-continuation.side-build'] ?? 0

beforeEach(() => { clearSideBuilds(); clearPureWasiProcV3Memo(); resetPerfCounters() })

async function device() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const main = await compileWasmContinuation(fixture('main.wasm'), { maxMemoryBytes: 4 << 20, stackMemoryBytes: 64 << 10, allowWasi: true })
  const descriptor: WasiProcV3Descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 4 << 20, maxFuel: 20_000_000,
    program: await putWasmContinuationProgram(cas, main, 'public'),
    packages: { lib: (await putTreeDag(cas, Object.fromEntries(LIBS.map(name => [name, fixture(name)])), 'public')).ref },
  }
  const fn = await putWasiProcV3Descriptor(cas, descriptor)
  const files = await Promise.all(LIBS.map(async name => casRef((await putBlobDag(cas, fixture(name))).hash)))
  const keys = LIBS.map(name => sideBuildKey(main, compileWasmContinuationSide(main, fixture(name)).sourceHash)).sort()
  const kept = new Map<string, string>()
  const builds: ProgramBuilds = {
    find: key => kept.get(key)?.slice('cas:sha256-'.length),
    built: (key, programRef, format) => { expect(format).toBe(WASM_CONTINUATION_BUILD_FORMAT); kept.set(key, programRef) },
    claims: () => [],
  }
  const quantum = (stdin: string): JsonValue => ({ quantum: { entry: '_start', tty: { raw: true }, env: { LD_LIBRARY_PATH: '/pkg/lib' }, stdin } })
  /** A table over a pool of `runs` background workers. A step with stdin `install` stands for one that put the libraries on its drive. */
  const table = (runs: number, onBuild: (env: DerivationJobEnv) => Promise<void> = async () => {}) => {
    const jobs: string[] = [], ahead: Promise<unknown>[] = []
    const runJob = async (job: DerivationJob, env: DerivationJobEnv): Promise<DerivationJobResult> => {
      jobs.push(job.kind)
      if (job.kind === 'side-build') {
        expect(env.background).toBe(true)
        const run = onBuild(env).then(() => runDerivationJob(job, env))
        ahead.push(run.catch(() => {}))
        return run
      }
      if (job.kind === 'wasi-proc-v3' && JSON.stringify(job.inputs).includes('install')) {
        return { output: { status: 'suspended' }, reads: { entries: {}, dirs: {}, log: [], pure: true }, libraries: files }
      }
      return runDerivationJob(job, env)
    }
    const t = new DerivationTable({
      cas, allowed: new Set([fn]), policy: { mode: 'execute' }, builds, claims: () => [],
      sandbox: { invoke: async () => { throw new Error('no reducer here') }, runJob, backgroundRuns: runs },
    })
    return { jobs, ahead, step: async (stdin: string, context: JsonValue = {}) => {
      await t.resolve({ fn, inputs: quantum(stdin), context })
      return (t.known({ fn, inputs: quantum(stdin), context })!.output as { stdout?: string }).stdout
    } }
  }
  const alone = async () => (await executeWasiProcV3({ cas, descriptor, inputs: quantum('abXtsq'), context: {}, partition: 'public' })).output as { stdout: string }
  return { table, kept, keys, alone }
}

it('builds the libraries a step installed on workers, once, and the step that loads them compiles none', async () => {
  const { table, kept, keys, alone } = await device()
  const { stdout } = await alone()
  expect(stdout).toMatch(/^start\na: liba count=1007/u)
  clearSideBuilds(); clearPureWasiProcV3Memo()

  const { step, jobs, ahead } = table(1)
  resetPerfCounters()
  // The preview and the commit of a step both name them
  await step('install', { at: 1 })
  await step('install', { at: 2 })
  // Loaded at once: each build is there, being made, or still queued, and nothing is made twice
  expect(await step('abXtsq')).toBe(stdout)
  while (ahead.length < 2) await new Promise(resolve => setTimeout(resolve, 5))
  await Promise.all(ahead)
  expect([...kept.keys()].sort()).toEqual(keys)
  expect(sideBuildsMade() + (perfCounters()['side-build.ahead'] ?? 0)).toBe(2)
  expect(jobs.filter(kind => kind === 'side-build').length).toBe(2)
})

it('without a worker to spare, or when a build ahead fails, the step that loads the libraries builds them', async () => {
  const { table, kept, keys, alone } = await device()
  const { stdout } = await alone()
  for (const [runs, asked] of [[0, 0], [2, 2]] as const) {
    clearSideBuilds(); clearPureWasiProcV3Memo(); kept.clear(); resetPerfCounters()
    const { step, jobs, ahead } = table(runs, async () => { throw new Error('the worker stopped') })
    await step('install')
    await new Promise(resolve => setTimeout(resolve, 20))
    await Promise.all(ahead)
    expect(jobs.filter(kind => kind === 'side-build').length).toBe(asked)
    expect(await step('abXtsq')).toBe(stdout)
    expect(sideBuildsMade()).toBe(2)
    expect([...kept.keys()].sort()).toEqual(keys)
  }
})
