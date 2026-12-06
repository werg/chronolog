import type { SigningPrivateKey } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { decodeRecord, encodeRecord } from '@chronolog/authority'
import { claimId, DEFAULT_GENESIS_LIMITS, DEFAULT_RUNTIME_MANIFEST, encodeLogGenesis, generateSigningKeyPair, genesisLogId, operationIdDigest, signClaim, signOperationCore, type ComputationResult, type JsonValue, type LogGenesis, type OperationCore, type SignedClaim, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, casRef, parseCasRef, type BytesStore } from '@chronolog/records'
import { computeStateRoot, TopicKernel, type KernelOperationInput } from './kernel.js'
import { seedStandardModules } from './std-modules.js'
import { putReplayHistory } from './history.js'
import { createReplayCheckpoint, putReplayState, readReplayState } from './replay-derivation.js'
import {
  createReplaySteps, findFirstDivergence, readReplaySteps, replayStepProof, stepsMerkleRoot, verifyReplayStep,
  REPLAY_STEP_FORMAT, REPLAY_STEPS_FORMAT, type ReplayStepLeaf,
} from './replay-steps.js'

async function fixture(store: BytesStore = new MemoryBytesStore()) {
  const cas = new ContentAddressedStore({ store })
  const source = await cas.put(utf8(`export default { reduce(state, tx) { return {ok:true,state:state+tx.payload}; } };`), [], 'public')
  const genesis: LogGenesis = {
    version: 1, privateLog: false, salt: new Uint8Array(16).fill(5),
    limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 500000, maxTopicStateBytes: 262144, maxUpdatesPerOp: 32 },
    initialTopics: {
      $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { counter: casRef(source) }, topics: { counter: { module: 'counter' } } },
      counter: 0,
    },
  }
  const key = await generateSigningKeyPair()
  const signed = new Map<string, SignedOperation>()
  async function op(n: number): Promise<KernelOperationInput> {
    const core: OperationCore = {
      version: 1, logId: genesisLogId(genesis), author: key.publicKeyBytes, operationId: `increment-${n}`, authorTimestampMs: BigInt(n),
      nonce: new Uint8Array(16).fill(n), visibility: 'public', updates: [{ topic: 'counter', input: n }],
    }
    const opId = operationIdDigest(core)
    signed.set(bytesToHex(opId), await signOperationCore(core, key.privateKey))
    return { core, opId }
  }
  const ops: KernelOperationInput[] = []
  for (let n = 1; n <= 7; n++) ops.push(await op(n))
  const checkpoint = await createReplayCheckpoint({ genesis, cas, inputs: ops, signedOperation: async id => signed.get(id) ?? null })
  return { cas, genesis, ops, signed, checkpoint, derivation: checkpoint.derivation }
}

type Fixture = Awaited<ReturnType<typeof fixture>>

/**
 * A dishonest claimer: the state after step `bad` gets +100 on the counter, and every later step
 * follows honestly from that forged state, so only step `bad` is inconsistent.
 */
async function forgedSteps(f: Fixture, every: number, bad: number, omit?: number): Promise<{ readonly stepsRef: string; readonly claim: ComputationResult }> {
  const honest = await createReplaySteps({ cas: f.cas, derivation: f.derivation, every })
  const leaves: string[] = []
  const read = async (ref: string) => decodeRecord<ReplayStepLeaf>((await f.cas.get(parseCasRef(ref)))!.bytes)
  let state = await readReplayState(f.cas, (await read(honest.leaves[0]!)).state)
  leaves.push(honest.leaves[0]!)
  const sorted = [...f.ops]
  let count = 0
  for (let i = 1; i < honest.leaves.length; i++) {
    let chunk = sorted.slice((i - 1) * every, i * every)
    if (omit !== undefined && i === bad) chunk = chunk.filter((_, k) => k !== omit)
    state = await TopicKernel.evaluateTransition({ genesis: f.genesis, cas: f.cas }, state, chunk)
    if (omit === undefined && i === bad) {
      const topics = { ...state.topics, counter: (state.topics.counter as number) + 100 }
      state = { ...state, topics, stateRoot: computeStateRoot(topics, false, state.executionState) }
    }
    count += chunk.length
    const last = chunk[chunk.length - 1]!
    const leaf = {
      format: REPLAY_STEP_FORMAT, index: i, count, last: [last.core.authorTimestampMs.toString(), bytesToHex(last.core.author), bytesToHex(last.opId)],
      stateRoot: state.stateRoot, state: await putReplayState(f.cas, f.genesis, state, 'log', 'public'),
      chunk: await putReplayHistory(f.cas, chunk.map(entry => ({ signed: f.signed.get(bytesToHex(entry.opId))! })), 'public'),
    }
    leaves.push(casRef(await f.cas.put(encodeRecord(leaf), [parseCasRef(leaf.state), parseCasRef(leaf.chunk)], 'public')))
  }
  // The forged output names the forged final cut.
  const finalCut = (await read(leaves[leaves.length - 1]!)).state
  const output = decodeRecord<Record<string, unknown>>((await f.cas.get(parseCasRef(f.derivation.outputRef)))!.bytes)
  const outputRef = casRef(await f.cas.put(encodeRecord({ ...output, state: finalCut }), [parseCasRef(finalCut)], 'public'))
  const hashes = leaves.map(ref => parseCasRef(ref))
  const list = casRef(await f.cas.put(encodeRecord({ format: 'chronolog-replay-step-list/v1', leaves }), hashes, 'public'))
  const stepsRef = casRef(await f.cas.put(encodeRecord({
    format: REPLAY_STEPS_FORMAT, drvRef: f.derivation.drvRef, outputRef, every, n: leaves.length, root: stepsMerkleRoot(hashes), leaves: list,
  }), [parseCasRef(f.derivation.drvRef), parseCasRef(list)], 'public'))
  return { stepsRef, claim: { ...f.derivation, outputRef } }
}

describe('replay step commitments and one-step proofs', () => {
  it('commits to every step of an honest replay, and each step verifies', async () => {
    const f = await fixture()
    const { stepsRef, leaves } = await createReplaySteps({ cas: f.cas, derivation: f.derivation, every: 2 })
    const record = await readReplaySteps(f.cas, stepsRef)
    expect(record).toMatchObject({ n: 5, every: 2, drvRef: f.derivation.drvRef, outputRef: f.derivation.outputRef })
    expect(leaves).toHaveLength(5) // pre-state + ceil(7 / 2) chunks
    for (let i = 1; i < record.n; i++) {
      const verdict = await verifyReplayStep({ cas: f.cas, derivation: f.derivation, proof: await replayStepProof(f.cas, stepsRef, i) })
      expect(verdict.status).toBe('step-valid')
    }
    // The same derivation committed twice gives the same steps.
    expect((await createReplaySteps({ cas: f.cas, derivation: f.derivation, every: 2 })).stepsRef).toBe(stepsRef)
  })

  it('refuses history-admission bindings even when the replay context has no external evidence', async () => {
    const f = await fixture()
    const genesis: LogGenesis = { ...f.genesis, initialTopics: { ...f.genesis.initialTopics, $admission: { schedule: [] } } }
    const checkpoint = await createReplayCheckpoint({ genesis, cas: f.cas, inputs: [], signedOperation: async () => null })
    await expect(createReplaySteps({ cas: f.cas, derivation: checkpoint.derivation })).rejects.toThrow('REPLAY_STEPS_CONTEXT_UNSUPPORTED')
  })

  it('proves a dishonest claim wrong at its first divergent step, without interaction', async () => {
    const f = await fixture()
    const forged = await forgedSteps(f, 2, 2)
    const own = await createReplaySteps({ cas: f.cas, derivation: f.derivation, every: 2 })
    const index = await findFirstDivergence(f.cas, forged.stepsRef, own.stepsRef)
    expect(index).toBe(2)
    const verdict = await verifyReplayStep({ cas: f.cas, derivation: forged.claim, proof: await replayStepProof(f.cas, forged.stepsRef, index!) })
    expect(verdict).toMatchObject({ status: 'step-invalid', reason: 'state_root_mismatch' })
    // The claimer's other steps are internally consistent: proving them refutes nothing.
    for (const i of [1, 3, 4]) {
      expect((await verifyReplayStep({ cas: f.cas, derivation: forged.claim, proof: await replayStepProof(f.cas, forged.stepsRef, i) })).status).toBe('step-valid')
    }
    // A proof against another claim's commitment, or with a forged path, proves nothing.
    const proof = await replayStepProof(f.cas, forged.stepsRef, 2)
    expect(await verifyReplayStep({ cas: f.cas, derivation: f.derivation, proof })).toMatchObject({ status: 'proof-invalid', reason: 'steps_not_for_claim' })
    expect(await verifyReplayStep({ cas: f.cas, derivation: forged.claim, proof: { ...proof, cur: { ...proof.cur, path: proof.prev.path } } }))
      .toMatchObject({ status: 'proof-invalid', reason: 'merkle_path_invalid' })
  })

  it('proves a skipped op inside a step range', async () => {
    const f = await fixture()
    // Step 2 covers ops 3 and 4 but leaves op 3 out; its state follows from what it lists.
    const forged = await forgedSteps(f, 2, 2, 0)
    const proof = await replayStepProof(f.cas, forged.stepsRef, 2)
    const skipped = bytesToHex(f.ops[2]!.opId)
    expect(await verifyReplayStep({ cas: f.cas, derivation: forged.claim, proof: { ...proof, omitted: skipped } })).toMatchObject({ status: 'step-invalid', reason: 'chunk_omits_op' })
    // Naming an op that is present, or outside the range, proves nothing.
    expect(await verifyReplayStep({ cas: f.cas, derivation: forged.claim, proof: { ...proof, omitted: bytesToHex(f.ops[3]!.opId) } })).toMatchObject({ status: 'proof-invalid' })
    expect(await verifyReplayStep({ cas: f.cas, derivation: forged.claim, proof: { ...proof, omitted: bytesToHex(f.ops[6]!.opId) } })).toMatchObject({ status: 'proof-invalid', reason: 'omitted_out_of_range' })
  })

  it('a verifier reads only the one-step inputs: no other step\'s ops or states', async () => {
    const backing = new MemoryBytesStore()
    const f = await fixture(backing)
    const forged = await forgedSteps(f, 2, 2)
    const proof = await replayStepProof(f.cas, forged.stepsRef, 2)
    const steps = await readReplaySteps(f.cas, forged.stepsRef)
    const list = decodeRecord<{ leaves: string[] }>((await f.cas.get(parseCasRef(steps.leaves)))!.bytes).leaves
    const otherStates = await Promise.all(list.filter((_, i) => i !== 1 && i !== 2).map(async ref => parseCasRef(decodeRecord<ReplayStepLeaf>((await f.cas.get(parseCasRef(ref)))!.bytes).state)))
    // A fresh verifier over the same bytes, recording every node it reads.
    const reads: Uint8Array[] = []
    const keys: string[] = []
    const recording: BytesStore = new Proxy(backing, {
      get(target, prop, receiver) {
        if (prop === 'get') return async (key: string) => { const bytes = await target.get(key); keys.push(key); if (bytes !== null) reads.push(bytes); return bytes }
        if (prop === 'getMany') return async (list: readonly string[]) => Promise.all(list.map(async key => { const bytes = await target.get(key); keys.push(key); if (bytes !== null) reads.push(bytes); return bytes }))
        const value: unknown = Reflect.get(target, prop, receiver)
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    })
    const verifier = new ContentAddressedStore({ store: recording })
    expect(await verifyReplayStep({ cas: verifier, derivation: forged.claim, proof })).toMatchObject({ status: 'step-invalid' })
    // Signed op bodies read (each found by its unique signature): exactly the chunk's two ops.
    const contains = (hay: Uint8Array, needle: Uint8Array): boolean => {
      outer: for (let i = 0; i + needle.length <= hay.length; i++) {
        for (let k = 0; k < needle.length; k++) if (hay[i + k] !== needle[k]) continue outer
        return true
      }
      return false
    }
    const readOps = f.ops.filter(op => reads.some(bytes => contains(bytes, f.signed.get(bytesToHex(op.opId))!.signature)))
    expect(readOps.map(op => op.core.operationId)).toEqual(['increment-3', 'increment-4'])
    // No other leaf's state record is read.
    expect(keys.some(key => otherStates.some(hash => key.includes(hash)))).toBe(false)
  })

  it('settles a dishonest checkpoint claim on-log from one proof: every peer agrees, false proofs and forged verdicts fail', async () => {
    const f = await fixture()
    const forged = await forgedSteps(f, 2, 2)
    const honestSteps = await createReplaySteps({ cas: f.cas, derivation: f.derivation, every: 2 })
    type K = { readonly privateKey: SigningPrivateKey; readonly pk: string }
    const key = async (): Promise<K> => {
      const kp = await generateSigningKeyPair(true)
      return { privateKey: kp.privateKey, pk: bytesToHex(kp.publicKeyBytes) }
    }
    const [admin, sealer, honest, challenger] = await Promise.all([key(), key(), key(), key()])
    const member = (k: K, administrator = false) => [k.pk, { publicKey: k.pk, reader: true, writer: true, administrator }]
    const genesis: LogGenesis = {
      version: 1, privateLog: false, limits: DEFAULT_GENESIS_LIMITS, salt: new Uint8Array(16).fill(11),
      initialTopics: {
        $admission: { members: Object.fromEntries([member(admin, true), member(sealer), member(honest), member(challenger)]), admission: null },
        $builders: { builders: [sealer.pk, honest.pk].sort(), quorum: 2 },
        $reducers: {
          runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
          imports: { ...await seedStandardModules(f.cas) },
          topics: {
            $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
            $reducers: { module: 'chronolog/builders', export: 'attestedReducers' },
            $builders: { module: 'chronolog/builders', export: 'attestedBuilders' },
          },
        },
      },
    }
    const logId = genesisLogId(encodeLogGenesis(genesis))
    let n = 1
    const op = async (author: K, ms: bigint, input: JsonValue): Promise<KernelOperationInput> => {
      const core: OperationCore = {
        version: 1, logId, author: Uint8Array.from(Buffer.from(author.pk, 'hex')), operationId: `p-${n}`, authorTimestampMs: ms,
        nonce: new Uint8Array(16).fill(n++), visibility: 'public', updates: [{ topic: '$builders', input }],
      }
      return { opId: operationIdDigest((await signOperationCore(core, author.privateKey)).coreBytes), core }
    }
    const sign = (k: K, d: ComputationResult, steps: string): Promise<SignedClaim> => signClaim({ kind: 'checkpoint', drvRef: d.drvRef, outputRef: d.outputRef, runtime: d.runtime, steps }, k.pk, k.privateKey)
    const lie = await sign(sealer, forged.claim, forged.stepsRef)
    const truth = await sign(honest, f.derivation, honestSteps.stepsRef)
    const prove = async (claim: SignedClaim, d: ComputationResult, index: number, extra: Record<string, JsonValue> = {}) => ({
      action: 'prove', claim: claim as unknown as JsonValue,
      verify: { kind: 'replay-step', proof: await replayStepProof(f.cas, claim.payload.steps!, index) as unknown as JsonValue, derivation: d as unknown as JsonValue },
      ...extra,
    }) as JsonValue
    const ops = [
      // A proof at a consistent step proves nothing true: the claim stands, the prover is sanctioned.
      await op(challenger, 100n, await prove(lie, forged.claim, 1)),
      // An author cannot supply its own verdict: the kernel recomputes it (step 3 is consistent).
      await op(honest, 200n, await prove(lie, forged.claim, 3, { verified: { status: 'step-invalid', reason: 'forged' } })),
      // The first divergent step refutes the sealer for everyone; the earlier sanction is lifted.
      await op(admin, 300n, await prove(lie, forged.claim, 2)),
      // An honest claim cannot be refuted.
      await op(admin, 400n, await prove(truth, f.derivation, 2)),
      // A proof whose derivation does not match the claim is refused.
      await op(honest, 500n, await prove(lie, f.derivation, 2)),
    ]
    const kernel = new TopicKernel({ genesis, cas: f.cas })
    await kernel.materialize(ops.slice(0, 2))
    // The forged 'step-invalid' was replaced by the kernel's own verdict: step 3 is consistent.
    expect(await kernel.query('$builders', { kind: 'challenge', id: claimId(lie) })).toMatchObject({ status: 'claim-upheld', proof: { index: 3 } })
    expect(await kernel.query('$builders', { kind: 'distrusted' })).toEqual([honest.pk])
    const result = await kernel.materialize(ops)
    expect(result.outcomes.map(o => o.rejectionCode ?? o.outcome)).toEqual(['accepted', 'accepted', 'accepted', 'accepted', 'proof_claim_mismatch'])
    // Re-sending the deciding proof changes nothing.
    expect((await kernel.materialize([...ops, await op(challenger, 600n, await prove(lie, forged.claim, 2))])).outcomes.at(-1)?.rejectionCode).toBe('reopen_not_new')
    expect(await kernel.query('$builders', { kind: 'challenge', id: claimId(lie) })).toMatchObject({
      status: 'claim-refuted', proof: { index: 2, reason: 'state_root_mismatch' }, rounds: [{ status: 'claim-upheld' }, { status: 'claim-upheld' }],
    })
    expect(await kernel.query('$builders', { kind: 'challenge', id: claimId(truth) })).toMatchObject({ status: 'claim-upheld' })
    // Sealer refuted; the earlier provers' false-challenge sanctions were lifted when the verdict
    // flipped; the admin who proved a step of the honest claim is sanctioned for it.
    expect(await kernel.query('$builders', { kind: 'distrusted' })).toEqual([sealer.pk, admin.pk].sort())
    // Another replica, with the ops in reverse arrival order, reaches the same state.
    const other = new TopicKernel({ genesis, cas: f.cas })
    for (const o of [...ops].reverse()) await other.materialize([o])
    await other.materialize(ops)
    expect(other.topic('$builders')).toEqual(kernel.topic('$builders'))
    kernel.sandbox.dispose(); other.sandbox.dispose()
    // The verifier binding's budget ($reducers.verifierFuel): a step over it is no verdict at all.
    const reducers = genesis.initialTopics.$reducers as Record<string, JsonValue>
    const tight: LogGenesis = { ...genesis, initialTopics: { ...genesis.initialTopics, $reducers: { ...reducers, verifierFuel: { mode: 'metered', max: 1 } } } }
    const tightLog = genesisLogId(encodeLogGenesis(tight))
    const core: OperationCore = {
      version: 1, logId: tightLog, author: Uint8Array.from(Buffer.from(admin.pk, 'hex')), operationId: 'tight', authorTimestampMs: 100n,
      nonce: new Uint8Array(16).fill(99), visibility: 'public', updates: [{ topic: '$builders', input: await prove(lie, forged.claim, 2) }],
    }
    const tightKernel = new TopicKernel({ genesis: tight, cas: f.cas })
    const tightResult = await tightKernel.materialize([{ opId: operationIdDigest((await signOperationCore(core, admin.privateKey)).coreBytes), core }])
    expect(tightResult.outcomes[0]).toMatchObject({ outcome: 'rejected', rejectionCode: 'proof_invalid', rejectionDetail: 'verifier_fuel_exceeded' })
    tightKernel.sandbox.dispose()
  })
})
