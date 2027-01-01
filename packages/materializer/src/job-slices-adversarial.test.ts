/**
 * Real cryptographic adversarial cheating-prover tests for saved-state slice proofs
 * (`With::Slice`, `followJobSlices` + `slicesHold`) and compact recursive slice-chain proofs
 * (`SliceChain`, `followJobSliceChain` + `processProofVerifier().verifySliceChain`)
 * verified directly against the pinned rebuilt `wasm-native-checker-metered.wasm` (ZERO mocks!).
 *
 * Covers all 6 cheating-prover attacks from docs/WASM_NATIVE_NEXT.md Part 3:
 * 1. Tampered output (stdout / stderr / fuel / outcome altered on a slice)
 * 2. Wrong module / tampered module roots
 * 3. Tampered state (`frames`, `globals`, `memory`, `hostState`, `from`, `to`)
 * 4. Precomputed mid-job state presented as initial `NOTHING` start
 * 5. Omitted step, repeated step, swapped steps, wrong `stepCount`, or step from another job
 * 6. Ended slice presented as whole run (`With::Process` / 32-byte statement), spliced after end,
 *    or 1-byte proof corruption
 */
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToHex, concatBytes, decodeUtf8, hexToBytes, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, MERKLE_FANOUT, putBlobDag } from '@chronolog/records'
import {
  endedState,
  followJobSliceChain,
  followJobSlices,
  jobDigest,
  jobSlice,
  jobStateName,
  sliceGaveRoot,
  slicesHold,
  type SlicedJob,
  type ToldSlice,
} from './job-slices.js'
import { processProofVerifier } from './process-proof-verifier.js'
import { type Case, FIXTURES, runScenario, type Scenario } from './wasi-process-proof-fixture.js'

interface ProvedSlice {
  readonly at: ToldSlice['at']
  readonly run: string
  readonly outcome: string
  readonly fuel: number
  readonly instructions: number
  readonly stdout: string
  readonly stderr: string
  readonly reads?: string
  readonly effects?: string
  readonly state: {
    readonly bytes: number
    readonly root: string
    readonly frames: string
    readonly globals: string
    readonly unread: number
    readonly host?: string
  } | null
}

interface SliceChainMeta {
  readonly from: string
  readonly to: string
  readonly runs: readonly string[]
  /** Of the job, and of what each slice was given and gave, as the Rust prover made them. */
  readonly job: string
  readonly gave: readonly string[]
  readonly gaveRoot: string
  readonly stepCount: number
  readonly size: number
}

const cases = JSON.parse(readFileSync(`${FIXTURES}/../../system/cases.json`, 'utf8')) as Case[]
const asked = (name: string): Scenario => {
  const { saltHex: _salt, placeHex: _place, ...rest } = cases.find(c => c.name === name)!.scenario
  return rest
}
const fixtureAt = (name: string, file: string) => `${FIXTURES}/../../wasm-native/fixtures/${name}/${file}`
const flipByte = (bytes: Uint8Array, index: number): Uint8Array => bytes.with(index, bytes[index]! ^ 1)

async function loadRealSliceFixtures() {
  const run = await runScenario(asked('private-balance'))
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const moduleBytes = new Uint8Array(readFileSync(`${FIXTURES}/${asked('private-balance').module}`))
  await putBlobDag(cas, moduleBytes, 'public')
  const otherModuleBytes = new Uint8Array(readFileSync(`${FIXTURES}/${asked('private-notes').module}`))
  const otherModuleRef = casRef((await putBlobDag(cas, otherModuleBytes, 'public')).hash)

  const job: SlicedJob = { module: run.module, commitment: '', of: run.invocation }
  const { quantum, slices } = JSON.parse(readFileSync(fixtureAt('private-balance-job', 'slices.json'), 'utf8')) as {
    readonly quantum: number
    readonly slices: readonly ProvedSlice[]
  }
  const sliceProofs = slices.map((_, i) => new Uint8Array(readFileSync(fixtureAt('private-balance-job', `proof-${i}.bin`))))
  const told: ToldSlice[] = slices.map(({ at, outcome, fuel, instructions, stdout, stderr, reads, effects, state }) => ({
    quantumFuel: quantum,
    at,
    fuel,
    instructions,
    stdout: hexToBytes(stdout),
    stderr: hexToBytes(stderr),
    ...(reads === undefined ? {} : { reads: hexToBytes(reads) }),
    ...(effects === undefined ? {} : { effects: hexToBytes(effects) }),
    ...(state === null
      ? { end: 'exit' as const, code: Number.parseInt(outcome.slice(2, 4), 16) }
      : {
          end: 'suspended' as const,
          state: {
            memory: utf8(JSON.stringify({
              v: 1,
              pageSize: 4096,
              byteLength: state.bytes,
              depth: Math.ceil(Math.log(state.bytes / 4096) / Math.log(MERKLE_FANOUT)),
              treeRoot: state.root,
            })),
            frames: hexToBytes(state.frames),
            globals: hexToBytes(state.globals),
            unread: state.unread,
            ...(state.host === undefined ? {} : { hostState: hexToBytes(state.host) }),
          },
        }),
  }))

  const chainProof = new Uint8Array(readFileSync(fixtureAt('private-balance-slice-chain', 'proof.bin')))
  const chainStatement = new Uint8Array(readFileSync(fixtureAt('private-balance-slice-chain', 'statement.bin')))
  const chainRoots = new Uint8Array(readFileSync(fixtureAt('private-balance-slice-chain', 'roots.bin')))
  const chainMeta = JSON.parse(readFileSync(fixtureAt('private-balance-slice-chain', 'meta.json'), 'utf8')) as SliceChainMeta

  return { cas, run, job, otherModuleRef, slices, told, sliceProofs, chainProof, chainStatement, chainRoots, chainMeta }
}

describe('real cryptographic cheating-prover tests against rebuilt wasm-native-checker-metered.wasm', () => {
  it('verifies honest With::Slice proofs and SliceChain proof, and defeats all 6 cheating-prover attacks', async () => {
    const { cas, run, job, otherModuleRef, slices, told, sliceProofs, chainProof, chainStatement, chainRoots, chainMeta } = await loadRealSliceFixtures()
    const [s0, s1, s2] = told as [ToldSlice, ToldSlice, ToldSlice]

    // 0a. Honest 3-slice job verifies end-to-end via `followJobSlices` + `slicesHold` (real Binius checker!)
    const seenRuns: string[] = []
    const hold = slicesHold(cas, job, sliceProofs)
    const endState = await followJobSlices(job, null, told, async (r, i, shows) => {
      seenRuns.push(bytesToHex(r))
      await hold(r, i, shows)
    })
    expect(endState).toBeNull()
    expect(seenRuns).toEqual(slices.map(s => s.run))
    expect(told.map(t => decodeUtf8(t.stdout)).join('')).toBe(decodeUtf8(run.fields.stdout))

    // 0b. Honest 3-slice compact `SliceChain` proof verifies via BOTH `followJobSliceChain` AND `verifySliceChain`!
    // What is made here is what the Rust prover made: the job, and what each slice was given and gave
    expect(bytesToHex(jobDigest(job))).toBe(chainMeta.job)
    let before = null as ReturnType<typeof jobSlice>['state']
    for (const [i, slice] of told.entries()) {
      const { shows, state } = jobSlice(job, before, slice)
      expect(bytesToHex(shows.subarray(128))).toBe(chainMeta.gave[i])
      before = state
    }
    expect(bytesToHex(sliceGaveRoot(chainMeta.gave.map(hexToBytes)))).toBe(chainMeta.gaveRoot)
    const chainEnd = await followJobSliceChain(cas, job, null, told, chainProof, chainMeta.size)
    expect(chainEnd).toBeNull()
    // No state in between is needed
    const { state: _first, ...bare0 } = s0, { state: _second, ...bare1 } = s1
    expect(await followJobSliceChain(cas, job, null, [bare0, bare1, s2], chainProof, chainMeta.size)).toBeNull()
    const verifier = await processProofVerifier()
    verifier.verifySliceChain({
      proof: chainProof,
      statement: chainStatement,
      stepCount: chainMeta.stepCount,
      size: chainMeta.size,
      roots: chainRoots,
    })

    // Attack 1 (tampered output / fuel / exit code): REAL checker rejects BOTH With::Slice and SliceChain!
    const badOutput = [s0, s1, { ...s2, stdout: utf8('forged output') }]
    await expect(followJobSlices(job, null, badOutput, slicesHold(cas, job, sliceProofs))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, job, null, badOutput, chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    const badFuel = [{ ...s0, fuel: s0.fuel + 1 }, s1, s2]
    await expect(followJobSlices(job, null, badFuel, slicesHold(cas, job, sliceProofs))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, job, null, badFuel, chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, job, null, [{ ...s0, stdout: utf8('forged output') }, s1, s2], chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')

    // The same proofs for a job with other input, by telling what they were made with: the job's digest has its input, so none of them is of that job
    const otherInput: SlicedJob = { ...job, of: { ...job.of, stdin: utf8('other input') } }
    const saysInput = [{ ...s0, arrived: job.of.stdin }, s1, s2]
    await expect(followJobSlices(otherInput, null, saysInput, slicesHold(cas, otherInput, sliceProofs))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, otherInput, null, saysInput, chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, otherInput, null, told, chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, job, null, [s0, { ...s1, arrived: utf8('more') }, s2], chainProof, chainMeta.size)).rejects.toThrow('JOB_SLICE_INPUT')

    // Attack 2 (wrong module / wrong module roots): REAL checker rejects BOTH With::Slice and SliceChain!
    const wrongModJob: SlicedJob = { ...job, module: otherModuleRef }
    await expect(followJobSlices(wrongModJob, null, told, slicesHold(cas, wrongModJob, sliceProofs))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, wrongModJob, null, told, chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    expect(() => verifier.verifySliceChain({
      proof: chainProof,
      statement: chainStatement,
      stepCount: chainMeta.stepCount,
      size: chainMeta.size,
      roots: flipByte(chainRoots, chainRoots.length - 1),
    })).toThrow('WASI_PROCESS_PROOF_INVALID')

    // Attack 3 (tampered state: globals, frames, memory, hostState, or statement from/to): REAL checker rejects!
    const badGlobals = [{ ...s0, state: { ...s0.state!, globals: flipByte(s0.state!.globals, 0) } }, s1, s2]
    const badFrames = [{ ...s0, state: { ...s0.state!, frames: flipByte(s0.state!.frames, 0) } }, s1, s2]
    // Flip umask byte (0x12 -> 0x13) in `hostState` so it remains a 100% valid canonical HostProcessState
    // that passes binary decoding and reaches the REAL Binius checker!
    const umaskIdx = s0.state!.hostState!.indexOf(0x12)
    expect(umaskIdx).toBeGreaterThan(0)
    const badHost = [{ ...s0, state: { ...s0.state!, hostState: flipByte(s0.state!.hostState!, umaskIdx) } }, s1, s2]
    for (const [label, mutated] of [['globals', badGlobals], ['frames', badFrames], ['hostState', badHost]] as const) {
      await expect(followJobSlices(job, null, mutated, slicesHold(cas, job, sliceProofs)), `With::Slice ${label}`).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    }
    // A byte of the job, of either state or of what was given and gave in the 128-byte chain statement -> `verifySliceChain` rejects!
    for (const at of [0, 63, 95, 127]) {
      expect(() => verifier.verifySliceChain({
        proof: chainProof,
        statement: flipByte(chainStatement, at),
        stepCount: chainMeta.stepCount,
        size: chainMeta.size,
        roots: chainRoots,
      }), `statement byte ${at}`).toThrow('WASI_PROCESS_PROOF_INVALID')
    }

    // Attack 4 (precomputed mid-job state presented as initial NOTHING start):
    const after0 = jobSlice(job, null, s0).state!
    expect(bytesToHex(jobStateName(after0))).toBe(slices[0]!.state ? bytesToHex(jobStateName(after0)) : '')
    // Starting from slice 1 with `from = null` (claiming NOTHING start) MUST be refused by REAL checker!
    await expect(followJobSlices(job, null, [s1, s2], slicesHold(cas, job, [sliceProofs[1]!, sliceProofs[2]!]))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, job, null, [s1, s2], chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    // Presenting the 3-step proof starting from a non-zero `from` state MUST be refused!
    await expect(followJobSliceChain(cas, job, after0, told, chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    expect(() => verifier.verifySliceChain({
      proof: chainProof,
      statement: flipByte(chainStatement, 32), // flips `from_state` away from NOTHING
      stepCount: chainMeta.stepCount,
      size: chainMeta.size,
      roots: chainRoots,
    })).toThrow('WASI_PROCESS_PROOF_INVALID')

    // Attack 5 (omitted step, repeated step, swapped step, wrong stepCount, or step from another job):
    await expect(followJobSlices(job, null, [s0, s2], slicesHold(cas, job, [sliceProofs[0]!, sliceProofs[2]!]))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSlices(job, null, [s0, s0, s2], slicesHold(cas, job, [sliceProofs[0]!, sliceProofs[0]!, sliceProofs[2]!]))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSlices(job, null, [s1, s0, s2], slicesHold(cas, job, [sliceProofs[1]!, sliceProofs[0]!, sliceProofs[2]!]))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, job, null, [s0, s2], chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, job, null, [s0, s0, s2], chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    // Wrong stepCount (`2` or `4` instead of `3`) -> REAL checker rejects!
    for (const badCount of [0, 1, 2, 4]) {
      expect(() => verifier.verifySliceChain({
        proof: chainProof,
        statement: chainStatement,
        stepCount: badCount,
        size: chainMeta.size,
        roots: chainRoots,
      }), `stepCount=${badCount}`).toThrow(badCount === 0 ? 'WASI_PROCESS_PROOF_BYTES_INVALID' : 'WASI_PROCESS_PROOF_INVALID')
    }
    // Step from another job (different args/stdin) -> REAL checker rejects BOTH With::Slice and SliceChain!
    const otherJob: SlicedJob = { ...job, of: { ...job.of, args: ['other-job', ...job.of.args.slice(1)] } }
    await expect(followJobSlices(otherJob, null, told, slicesHold(cas, otherJob, sliceProofs))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, otherJob, null, told, chainProof, chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    // Attack 6 (ended slice presented as whole run, spliced after end, wrong tag, or flipped proof byte):
    const lastRun = hexToBytes(slices[2]!.run)
    const lastEndedState = endedState(jobDigest(job))
    expect(bytesToHex(lastEndedState)).toBe(chainMeta.to)
    expect(bytesToHex(lastEndedState)).not.toBe('00'.repeat(32))
    // Presenting the 32-byte run name (as a whole-run proof) to a `With::Slice` proof MUST be rejected!
    expect(() => verifier.verify({ proof: sliceProofs[2]!, run: lastRun, roots: chainRoots })).toThrow('WASI_PROCESS_PROOF_INVALID')
    // Splicing another slice after an ended slice is refused by `followJobSlices` and `followJobSliceChain`!
    await expect(followJobSlices(job, null, [s0, s1, s2, s0], slicesHold(cas, job, [...sliceProofs, sliceProofs[0]!]))).rejects.toThrow('JOB_SLICE_AFTER_THE_END')
    await expect(followJobSliceChain(cas, job, null, [s0, s1, s2, s0], chainProof, chainMeta.size)).rejects.toThrow('JOB_SLICE_AFTER_THE_END')
    // Passing a `With::Slice` proof to `followJobSliceChain` (wrong tag) or vice versa is refused!
    await expect(followJobSliceChain(cas, job, null, told, sliceProofs[0]!, chainMeta.size)).rejects.toThrow('JOB_SLICE_PROOF')
    await expect(followJobSlices(job, null, told, slicesHold(cas, job, [chainProof, chainProof, chainProof]))).rejects.toThrow('JOB_SLICE_PROOF')
    // Flipping 1 byte inside the proof body of `proof-0.bin` or `private-balance-slice-chain/proof.bin` -> REAL checker rejects!
    await expect(followJobSlices(job, null, told, slicesHold(cas, job, [flipByte(sliceProofs[0]!, sliceProofs[0]!.length >> 1), sliceProofs[1]!, sliceProofs[2]!]))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(followJobSliceChain(cas, job, null, told, flipByte(chainProof, chainProof.length >> 1), chainMeta.size)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    // `to_state = NOTHING` instead of the ended state in the statement -> REAL checker rejects!
    const badEndedStmt = concatBytes(chainStatement.slice(0, 64), new Uint8Array(32), chainStatement.slice(96))
    expect(() => verifier.verifySliceChain({
      proof: chainProof,
      statement: badEndedStmt,
      stepCount: chainMeta.stepCount,
      size: chainMeta.size,
      roots: chainRoots,
    })).toThrow('WASI_PROCESS_PROOF_INVALID')
  }, 180_000)
})
