/**
 * Differential, fault-injection, and property-based verification of the newly merged upstream
 * Chronolog subsystems:
 * 1. `WorkerReducerHost` / `serveReducerWorker` parity vs `inProcessReducerHost`:
 *    - `closedImports: true` (direct, nested `ctx.query()`, transitive package deps)
 *    - CAS `MissingDependencyError` suspension/retry + `topicDelta` mirror stress (add/del/reorder/rewind)
 *    - Mid-call worker crash/restart recovery + `$builders` `verifyReplayStep` worker parity
 * 2. Superseded admission evidence pruning & independently replayed checkpoints:
 *    - `member-quorum` signer-subset supersession safety & unpruned `evaluateAdmission` equivalence
 *    - Equivocation preservation (conflicting checkpoints NEVER pruned) & multi-scope handoff survival
 *    - Successive checkpoints retain complete original history and match genesis replay bit-for-bit
 * 3. Branch ACLs, `read.groups`, invite routing & `chronolog/source` `cas` force-with-lease DST:
 *    - Prototype-lookup regression (`toString`, `constructor`, `__proto__`, `valueOf`) in TS & QuickJS
 *    - `fast-check` 1-to-1 differential fuzzing: TS `evaluateBranchRead` / `resolveBranchForPrincipal`
 *      vs QuickJS `chronolog/publications` `query({ kind: 'canRead' | 'resolveBranch' })`
 *    - Out-of-order `cas` force-with-lease push DST across 4 arrival permutations + removed writer checks
 */
import { afterAll, afterEach, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import {bytesToHex,hexToBytes,utf8} from '@chronolog/canonical'
import {DEFAULT_RUNTIME_MANIFEST,genesisLogId,signOperationCore,verifySignedOperation,type JsonValue,type LogGenesis,type SignedOperation} from '@chronolog/protocol'
import {
  ContentAddressedStore,
  casRef,
  decodeDerivationNode,
  derivationInput,
  encodeGitCommitPayload,
  MemoryBytesStore,
  parseCasRef,
  putPackageDag,
  sha1Hex,
  type BytesStore,
} from '@chronolog/records'
import {
  createReplaySteps,
  createReplayCheckpoint,
  readReplayHistory,
  createWorkerReducerHost,
  inProcessReducerHost,
  replayStepProof,
  serveReducerWorker,
  TopicKernel,
  type ReducerWorkerEndpoint,
  type WorkerReducerHost,
} from '@chronolog/materializer'
import { branchAdmissionFromMembers, evaluateBranchRead, resolveBranchForPrincipal, type BranchAdmissionMemberLike, type BranchPolicyLike, type BranchReadPrincipal, type BranchStateLike } from '@chronolog/protocol'
import {
  createApplicationSession,
  createLogGenesis,
  evidenceDigest,
  openApplicationDevice,
  signAdmissionCheckpoint,
  type AdmissionCheckpointPayload,
  type AdmissionEvidence,
  type ApplicationSession,
} from '@chronolog/peer-session'
import { createSourceReducerHost } from '../../peer-session/src/test-reducer-host.js'

const closes: Array<() => Promise<void>> = []
const hosts: WorkerReducerHost[] = []

afterEach(async () => {
  for (const close of closes.splice(0).reverse()) {
    try { await close() } catch { /* ignore */ }
  }
})

afterAll(async () => {
  for (const h of hosts.splice(0).reverse()) {
    try { await h.close() } catch { /* ignore */ }
  }
})

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64')
const hex64 = (n: number): string => n.toString(16).padStart(64, '0')

function gitCommit(parents: readonly string[], timestampSec: number, message: string) {
  const who = { name: 'Dev', email: 'dev@example.com', timestampSec, tzOffset: '+0100' }
  const raw = encodeGitCommitPayload({
    treeSha: sha1Hex(new TextEncoder().encode(`tree:${message}`)),
    parents,
    author: who,
    committer: who,
    message,
  })
  const sha = sha1Hex(new Uint8Array([...new TextEncoder().encode(`commit ${raw.byteLength}\0`), ...raw]))
  return {
    sha,
    item: {
      sha,
      raw: b64(raw),
      treeHash: hex64(timestampSec),
      files: 2,
      bytes: 96,
      treeRef: {
        profile: 'chronolog-blob-v2',
        visibility: 'public',
        hash: hex64(timestampSec),
        bytes: 128,
        mediaType: 'application/vnd.chronolog.source-tree+json',
      },
    },
  }
}

// ============================================================================
// 1. WorkerReducerHost parity, closedImports, suspension & fault injection
// ============================================================================

describe('Upstream Verification 1 — WorkerReducerHost parity, closedImports, CAS suspension & faults', () => {
  it('preserves closedImports parity (direct, transitive package deps, and nested ctx.query) across WorkerReducerHost vs inProcessReducerHost', async () => {
    const dev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    const ambientLeakerPkg = await putPackageDag(cas, {
      name: 'ambient-leaker',
      files: {
        'index.js': utf8(`
          import { secret } from '@app/ambient';
          export default {
            reduce(state, tx) { return { ok: true, state: { v: secret + ':' + String(tx.payload) } }; },
            query(state) { return { secret, state }; },
          };
        `),
      },
      exports: { '.': 'index.js' },
      builtins: [],
    })

    const { STANDARD_MODULE_IMPORTS } = await import('@chronolog/materializer')
    const helperPkg = await putPackageDag(cas, {
      name: 'closed-helper',
      files: {
        'index.js': utf8(`
          import { validate } from 'chronolog/schema';
          export function checkDelta(input) {
            return validate({ type: 'object', properties: { delta: { type: 'number' } }, required: ['delta'] }, input);
          }
        `),
      },
      exports: { '.': 'index.js' },
      dependencies: { 'chronolog/schema': STANDARD_MODULE_IMPORTS['chronolog/schema']! },
      builtins: [],
    })
    const closedPkg = await putPackageDag(cas, {
      name: 'closed-self-contained-pinned',
      files: {
        'index.js': utf8(`
          import { checkDelta } from 'closed-helper';
          export default {
            reduce(state, tx) {
              const cur = state || { count: 0, log: [] };
              const v = checkDelta(tx.payload);
              if (!v.ok) return v;
              const n = Number(tx.payload.delta);
              return { ok: true, state: { count: cur.count + n, log: cur.log.concat([n]) } };
            },
            query(state, input) {
              const cur = state || { count: 0, log: [] };
              return input && input.kind === 'sum' ? cur.count : cur;
            },
          };
        `),
      },
      exports: { '.': 'index.js' },
      dependencies: { 'closed-helper': helperPkg.ref },
      builtins: [],
    })

    const callerSrc = `
      export default {
        reduce(state, tx, ctx) {
          if (tx.payload === 'call-closed-leaker') {
            return { ok: true, state: { res: ctx.query('closedLeak', null) } };
          }
          if (tx.payload === 'call-closed-ok') {
            return { ok: true, state: { res: ctx.query('closedOk', { kind: 'sum' }) } };
          }
          return { ok: true, state: { res: ctx.query('openLeak', null) } };
        },
        query(state) { return state; },
      };
    `

    const genesis = await createLogGenesis({
      creator: { publicKey: dev.identity.publicKey, wrapKey: dev.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      imports: {
        '@app/ambient': 'export const secret = "AMBIENT_OK";',
        '@app/caller': callerSrc,
      },
      topics: {
        openLeak: { module: ambientLeakerPkg.ref, initialState: null },
        closedLeak: { module: ambientLeakerPkg.ref, closedImports: true, initialState: null },
        closedOk: { module: closedPkg.ref, closedImports: true, initialState: { count: 0, log: [] } },
        caller: { module: '@app/caller', initialState: null },
      },
    })
    const casNodes = [
      ...genesis.casNodes,
      ...(await cas.collectSubgraph([ambientLeakerPkg.hash, closedPkg.hash])),
    ]

    const workerHost = createSourceReducerHost()
    hosts.push(workerHost)

    const openRep = async (rh?: WorkerReducerHost): Promise<ApplicationSession> => {
      const s = await createApplicationSession({
        device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: dev.identity, managedWrapKey: dev.wrapKey }),
        genesis: genesis.genesisBytes,
        casNodes,
        ...(rh === undefined ? {} : { reducerHost: rh }),
      })
      closes.push(() => s.close())
      return s
    }

    const inProc = await openRep()
    const onWorker = await openRep(workerHost)

    const ops: Array<{ readonly ts: bigint; readonly opId: string; readonly topic: string; readonly input: JsonValue }> = [
      { ts: 100n, opId: 'open-1', topic: 'openLeak', input: 'hi' },
      { ts: 110n, opId: 'closed-leak-1', topic: 'closedLeak', input: 'hi' },
      { ts: 120n, opId: 'closed-ok-1', topic: 'closedOk', input: { delta: 7 } },
      { ts: 130n, opId: 'caller-open', topic: 'caller', input: 'call-open' },
      { ts: 140n, opId: 'caller-closed-ok', topic: 'caller', input: 'call-closed-ok' },
      { ts: 150n, opId: 'caller-closed-leak', topic: 'caller', input: 'call-closed-leaker' },
    ]

    for (const step of ops) {
      const submitted = await inProc.submit({ authorTimestampMs: step.ts, operationId: step.opId, updates: [{ topic: step.topic, input: step.input }] })
      const a = await submitted.materialized()
      await onWorker.mergeFacts(await inProc.exportFacts())
      const workerOutcome = await onWorker.opOutcome(submitted.id)
      const workerInspect = await onWorker.inspectOperation(submitted.id)
      const workerCode = workerInspect.materialized?.rejectionCode ?? null
      expect(workerOutcome).toBe(a.outcome)
      expect(workerCode).toBe(a.rejectionCode)
      if (step.opId === 'closed-leak-1' || step.opId === 'caller-closed-leak') {
        expect(workerOutcome).toBe('rejected')
        expect(workerCode ?? '').toMatch(/vm:module_load_error|reducer:crash/u)
      } else {
        expect([step.opId, workerOutcome, workerCode]).toEqual([step.opId, 'accepted', null])
      }
    }

    for (const t of ['openLeak', 'closedLeak', 'closedOk', 'caller']) {
      expect([t, onWorker.topic(t)]).toEqual([t, inProc.topic(t)])
    }
    expect(onWorker.revision().stateRoot).toBe(inProc.revision().stateRoot)
    expect((await onWorker.query('closedOk', { kind: 'sum' })).value).toBe(7)
    expect((await onWorker.query('caller')).value).toEqual((await inProc.query('caller')).value)
  }, 60_000)

  it('handles CAS MissingDependencyError suspension/resume, topicDelta deletions/reordering/rewinds, mid-call worker crash recovery, and verifyReplayStep parity', async () => {
    const dev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const externalCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const blobBytes = utf8(JSON.stringify({ answer: 42 }))
    const blobHash = await externalCas.put(blobBytes, [], 'public')

    const casReaderSrc = `
      import { get } from 'chronolog:cas';
      export default {
        reduce(state, tx) {
          const { bytesHex } = JSON.parse(get(tx.payload.hash));
          let text = '';
          for (let i = 0; i < bytesHex.length; i += 2) text += String.fromCharCode(parseInt(bytesHex.slice(i, i + 2), 16));
          return { ok: true, state: { parsed: JSON.parse(text), n: ((state && state.n) || 0) + 1 } };
        },
        query(state) { return state; },
      };
    `
    const kvSrc = `
      export default {
        reduce(state, tx) {
          if (tx.payload && tx.payload.bad) return { ok: false, code: 'bad_kv' };
          return { ok: true, state: { ...(state || {}), [tx.payload.k]: tx.payload.v } };
        },
        query(state) { return state; },
      };
    `

    const genesis = await createLogGenesis({
      creator: { publicKey: dev.identity.publicKey, wrapKey: dev.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      imports: { 'app/cas-reader': casReaderSrc, 'app/kv': kvSrc },
      topics: {
        reader: { module: 'app/cas-reader', initialState: null },
        kvA: { module: 'app/kv', initialState: {} },
        kvB: { module: 'app/kv', initialState: {} },
      },
    })

    // Build an in-memory worker host whose endpoint crashes ONCE on call #3, forcing lane respawn!
    let crashesRemaining = 1
    let invokesSeen = 0
    let spawns = 0
    const flakyWorkerHost = createWorkerReducerHost({
      spawn: (): ReducerWorkerEndpoint => {
        spawns++
        let toHost: ((msg: unknown) => void) | undefined
        let onErr: ((err: Error) => void) | undefined
        let toWorker: ((msg: unknown) => void) | undefined
        let dead = false
        serveReducerWorker({
          postMessage: msg => { if (!dead) queueMicrotask(() => toHost?.(msg)) },
          onMessage: listener => { toWorker = listener },
        })
        return {
          postMessage: msg => {
            if (dead) return
            if ((msg as { t?: string }).t === 'invoke') {
              invokesSeen++
              if (invokesSeen === 3 && crashesRemaining > 0) {
                crashesRemaining--
                dead = true
                queueMicrotask(() => onErr?.(new Error('simulated worker crash')))
                return
              }
            }
            queueMicrotask(() => toWorker?.(msg))
          },
          onMessage: listener => { toHost = listener },
          onError: listener => { onErr = listener },
          terminate: () => { dead = true },
        }
      },
      startupTimeoutMs: 5_000,
    })
    hosts.push(flakyWorkerHost)

    const nodeHost = createSourceReducerHost()
    hosts.push(nodeHost)

    const openRep = async (rh?: WorkerReducerHost): Promise<ApplicationSession> => {
      const s = await createApplicationSession({
        device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: dev.identity, managedWrapKey: dev.wrapKey }),
        genesis: genesis.genesisBytes,
        casNodes: genesis.casNodes,
        ...(rh === undefined ? {} : { reducerHost: rh }),
      })
      closes.push(() => s.close())
      return s
    }

    const inProc = await openRep()
    const onNodeWorker = await openRep(nodeHost)
    const onFlaky = await openRep(flakyWorkerHost)

    // 1. Author ops (including CAS-reading op whose CAS node is NOT yet in any replica, plus topic add/delete & rewinds)
    const author = await openRep()
    await author.submit({ authorTimestampMs: 500n, operationId: 'kv-a-2', updates: [{ topic: 'kvA', input: { k: 'second', v: 2 } }] })
    await author.submit({ authorTimestampMs: 200n, operationId: 'kv-a-1', updates: [{ topic: 'kvA', input: { k: 'first', v: 1 } }] }) // rewind!
    await author.submit({ authorTimestampMs: 300n, operationId: 'kv-b-rej', updates: [{ topic: 'kvB', input: { bad: true } }] })
    await author.submit({ authorTimestampMs: 400n, operationId: 'add-kvc', updates: [{ topic: '$reducers', input: { topics: { kvC: { module: 'app/kv' } } } }] })
    await author.submit({ authorTimestampMs: 450n, operationId: 'write-kvc', updates: [{ topic: 'kvC', input: { k: 'c', v: 3 } }] })
    await author.submit({ authorTimestampMs: 480n, operationId: 'del-kvb', updates: [{ topic: '$reducers', input: { topics: { kvB: null } } }] })
    await author.submit({ authorTimestampMs: 600n, operationId: 'cas-read', updates: [{ topic: 'reader', input: { hash: blobHash } }] })

    const factsWithoutBlob = await author.exportFacts()

    // Merge without blob -> all three replicas must suspend on `blobHash`!
    // (onFlaky may reject one internal rematerialize call on its simulated crash; merge again or recover cleanly)
    for (const rep of [inProc, onNodeWorker]) {
      await rep.mergeFacts(factsWithoutBlob)
      expect(rep.missingCasDependencies()).toContain(blobHash)
    }
    try {
      await onFlaky.mergeFacts(factsWithoutBlob)
    } catch (err) {
      expect(String(err)).toContain('REDUCER_WORKER_FAILED')
    }
    // After the simulated crash, the lane respawns cleanly on next merge!
    const blobNodes = await externalCas.collectSubgraph([blobHash])
    const blobFacts = { ...factsWithoutBlob, casNodes: blobNodes }
    for (const rep of [inProc, onNodeWorker, onFlaky]) {
      await rep.mergeFacts(blobFacts)
    }

    expect(spawns).toBeGreaterThanOrEqual(2)
    expect(onNodeWorker.revision().stateRoot).toBe(inProc.revision().stateRoot)
    expect(onFlaky.revision().stateRoot).toBe(inProc.revision().stateRoot)
    expect((await onNodeWorker.query('reader')).value).toEqual({ parsed: { answer: 42 }, n: 1 })
    expect((await onFlaky.query('reader')).value).toEqual({ parsed: { answer: 42 }, n: 1 })
    expect((await onNodeWorker.query('kvC')).value).toEqual({ c: 3 })

    // 2. History admission is outside the narrow one-step transition profile.
    // Reject it explicitly; a valid single transition never certifies this session's full state.
    const sessionCheckpoint=await inProc.checkpoint()
    expect(sessionCheckpoint.cache.stateRoot).toBe(inProc.revision().stateRoot)
    await expect(createReplaySteps({cas:inProc.cas,derivation:sessionCheckpoint.derivation,every:2})).rejects.toThrow('REPLAY_STEPS_CONTEXT_UNSUPPORTED')

    // Exercise supported Worker/local step parity using original signatures over a
    // separate genesis without history admission or reducer-definition mutations.
    const kvHash=await inProc.cas.put(utf8(kvSrc),[],'public'),readerHash=await inProc.cas.put(utf8(casReaderSrc),[],'public')
    const stepGenesis:LogGenesis={version:1,privateLog:false,salt:new Uint8Array(16).fill(17),limits:genesis.genesis.limits,
      initialTopics:{$reducers:{runtime:{...DEFAULT_RUNTIME_MANIFEST},imports:{kv:casRef(kvHash),reader:casRef(readerHash)},topics:{kvA:{module:'kv'},reader:{module:'reader'}}},kvA:{},reader:null}}
    const signedSteps=new Map<string,SignedOperation>(),stepInputs:Awaited<ReturnType<typeof verifySignedOperation>>[]=[]
    const updates:{topic:string;input:JsonValue}[]=[{topic:'kvA',input:{k:'first',v:1}},{topic:'kvA',input:{k:'second',v:2}},{topic:'reader',input:{hash:blobHash}}]
    for(const [index,update] of updates.entries()){
      const signed=await signOperationCore({version:1,logId:genesisLogId(stepGenesis),author:hexToBytes(dev.identity.publicKey),operationId:'step-'+index,
        authorTimestampMs:BigInt(index+1),nonce:new Uint8Array(16),visibility:'public',updates:[update]},dev.identity.privateKey)
      const input=await verifySignedOperation(signed);signedSteps.set(bytesToHex(input.opId),signed);stepInputs.push(input)
    }
    const cp=await createReplayCheckpoint({genesis:stepGenesis,cas:inProc.cas,inputs:stepInputs,signedOperation:async id=>signedSteps.get(id)??null})
    expect(cp.cache.topics.kvA).toEqual({first:1,second:2})
    expect(cp.cache.topics.reader).toEqual({parsed:{answer:42},n:1})
    const steps = await createReplaySteps({
      cas: inProc.cas,
      derivation: cp.derivation,
      every: 2,
    })
    const validProof = await replayStepProof(inProc.cas, steps.stepsRef, steps.leaves.length-1)
    const verifyOpts = {
      cas: inProc.cas,
      proof: validProof,
      derivation: cp.derivation,
      fuelBudget: 100_000_000,
      sandboxOptions: {},
    }
    const localValid = await inProcessReducerHost.verifyReplayStep(verifyOpts)
    const workerValid = await nodeHost.verifyReplayStep(verifyOpts)
    expect(localValid.status).toBe('step-valid')
    expect(workerValid).toEqual(localValid)

    // Tamper the claimed derivation outputRef -> both must agree on `step-invalid` (or identical verdict)!
    const forgedOpts = {
      ...verifyOpts,
      derivation: { ...cp.derivation, outputRef: `cas:sha256-${'f'.repeat(64)}` },
      proof: await replayStepProof(inProc.cas, steps.stepsRef, steps.leaves.length - 1),
    }
    const localForged = await inProcessReducerHost.verifyReplayStep(forgedOpts)
    const workerForged = await nodeHost.verifyReplayStep(forgedOpts)
    expect(localForged.status).toBe('proof-invalid')
    expect(workerForged).toEqual(localForged)
  }, 60_000)
})

// ============================================================================
// 2. Superseded admission evidence pruning & independently replayed checkpoints
// ============================================================================

describe('Upstream Verification 2 — Superseded evidence pruning, equivocation retention & chained checkpoints', () => {
  it('prunes only signer-superset checkpoints, preserves equivocation evidence, keeps multi-scope handoffs, and retains complete signed histories across successive independently replayed checkpoints', async () => {
    const devA = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const devB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const devC = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })

    // 1. Multi-signer `member-quorum` (2 of 3): [A, B] -> [B, C] (NOT superset, must keep!) -> [A, B, C] (superset, prunes both!)
    const storeA: BytesStore = new MemoryBytesStore()
    const createdQuorum = await createLogGenesis({
      creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [
        { publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, reader: true, writer: true, administrator: true },
        { publicKey: devC.identity.publicKey, wrapKey: devC.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      ],
      privateLog: false,
      admissionSchedule: [{ effectiveAfterMs: 0, policy: { kind: 'member-quorum', threshold: 2 } }],
      imports: { counter: 'export default { reduce(s) { return { ok: true, state: (s || 0) + 1 }; } };' },
      topics: { counter: { module: 'counter', initialState: 0 } },
    })

    const openQuorum = async (dev: typeof devA, store: BytesStore = new MemoryBytesStore()): Promise<ApplicationSession> => {
      const s = await createApplicationSession({
        device: await openApplicationDevice({ store, create: true, managedSigner: dev.identity, managedWrapKey: dev.wrapKey }),
        genesis: createdQuorum.genesisBytes,
        casNodes: createdQuorum.casNodes,
      })
      closes.push(() => s.close())
      return s
    }

    const sA = await openQuorum(devA, storeA)
    const sB = await openQuorum(devB)
    const sC = await openQuorum(devC)

    const signQuorumCheckpoint = async (
      throughMs: bigint,
      signers: readonly (typeof devA)[],
    ): Promise<AdmissionEvidence> => {
      const { evidence } = await sA.admission.createCheckpoint({
        throughMs,
        data: async (payload: AdmissionCheckpointPayload) => ({
          signatures: await Promise.all(signers.map(dev => signAdmissionCheckpoint(payload, dev.identity))),
        }),
      })
      return evidence
    }

    // Round 1: 3 ops, signed by [A, B]
    for (let i = 1; i <= 3; i++) {
      await (await sA.submit({ authorTimestampMs: BigInt(i * 10), updates: [{ topic: 'counter', input: null }] })).materialized()
    }
    const cp1 = await signQuorumCheckpoint(50n, [devA, devB])
    expect((await sA.exportFacts()).evidence).toHaveLength(1)
    expect(sA.admission.status().closedThroughMs).toBe(50n)

    // Round 2: 3 more ops, signed by [B, C] -> A is NOT in [B, C], so cp1 MUST NOT be pruned!
    for (let i = 1; i <= 3; i++) {
      await (await sA.submit({ authorTimestampMs: BigInt(100 + i * 10), updates: [{ topic: 'counter', input: null }] })).materialized()
    }
    const cp2 = await signQuorumCheckpoint(150n, [devB, devC])
    expect((await sA.exportFacts()).evidence).toHaveLength(2)
    expect(sA.admission.status().closedThroughMs).toBe(150n)

    // Round 3: 3 more ops, signed by [A, B, C] -> superset of both [A, B] and [B, C], so cp1 & cp2 ARE pruned!
    for (let i = 1; i <= 3; i++) {
      await (await sA.submit({ authorTimestampMs: BigInt(200 + i * 10), updates: [{ topic: 'counter', input: null }] })).materialized()
    }
    const cp3 = await signQuorumCheckpoint(250n, [devA, devB, devC])
    void sB
    void sC
    expect((await sA.exportFacts()).evidence).toHaveLength(1)
    expect(sA.admission.status().closedThroughMs).toBe(250n)
    expect(sA.admission.status().includedOpIds.size).toBe(9)
    expect(sA.topic('counter')).toBe(9)

    // Verify all 3 digests remain held public fact IDs and re-offering cp1/cp2 is a no-op
    const heldIds = sA.factIds('public')
    for (const cp of [cp1, cp2, cp3]) expect(heldIds.has(await evidenceDigest(cp))).toBe(true)
    await sA.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [cp1, cp2] })
    expect((await sA.exportFacts()).evidence).toHaveLength(1)

    // Pruning redundant admission evidence cannot discard the signed computation history.
    const cp3Payload = cp3.payload as AdmissionCheckpointPayload
    const cp3Drv = decodeDerivationNode((await sA.cas.get(parseCasRef(cp3Payload.derivation.drvRef), 'public'))!.bytes)
    expect(derivationInput(cp3Drv, 'state')).toBeUndefined()
    expect(derivationInput(cp3Drv, 'base')).toBeUndefined()
    const originalHistory=await readReplayHistory(sA.cas,derivationInput(cp3Drv,'history')!,'public')
    expect(originalHistory).toHaveLength(9)
    expect(originalHistory.map(entry=>bytesToHex(entry.opId)).sort()).toEqual([...sA.admission.status().includedOpIds].sort())
    expect(new Set(originalHistory.map(entry=>bytesToHex(entry.signed.coreBytes))).size).toBe(9)
    const evaluatedCp3 = await sA.evaluateDerivation(cp3Payload.derivation.drvRef, { skipMemo: true })
    expect(evaluatedCp3.outputRef).toBe(cp3Payload.derivation.outputRef)

    // Fresh unpruned replica replaying ALL ops from genesis must match `sA` stateRoot bit-for-bit!
    const fresh = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: devA.identity, managedWrapKey: devA.wrapKey }),
      genesis: createdQuorum.genesisBytes,
      casNodes: createdQuorum.casNodes,
    })
    closes.push(() => fresh.close())
    const exported = await sA.exportFacts()
    await fresh.mergeFacts({ ...exported, evidence: [] })
    expect(fresh.revision().stateRoot).toBe(sA.revision().stateRoot)

    // 2. Equivocation preservation + multi-scope handoff survival!
    const createdDual = await createLogGenesis({
      creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, reader: true, writer: true, administrator: true }],
      privateLog: false,
      admissionSchedule: [
        { effectiveAfterMs: 0, policy: { kind: 'signed-frontier', signer: devA.identity.publicKey } },
        { effectiveAfterMs: 150, policy: { kind: 'signed-frontier', signer: devB.identity.publicKey } },
      ],
      imports: { counter: 'export default { reduce(s) { return { ok: true, state: (s || 0) + 1 }; } };' },
      topics: { counter: { module: 'counter', initialState: 0 } },
    })

    const dStore = new MemoryBytesStore()
    const dA = await createApplicationSession({
      device: await openApplicationDevice({ store: dStore, create: true, managedSigner: devA.identity, managedWrapKey: devA.wrapKey }),
      genesis: createdDual.genesisBytes,
      casNodes: createdDual.casNodes,
    })
    closes.push(() => dA.close())
    const dB = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: devB.identity, managedWrapKey: devB.wrapKey }),
      genesis: createdDual.genesisBytes,
      casNodes: createdDual.casNodes,
    })
    closes.push(() => dB.close())

    await (await dA.submit({ authorTimestampMs: 20n, updates: [{ topic: 'counter', input: null }] })).materialized()
    const sc0Cp1 = (await dA.admission.createCheckpoint({ throughMs: 50n })).evidence
    await (await dA.submit({ authorTimestampMs: 120n, updates: [{ topic: 'counter', input: null }] })).materialized()
    const sc0Cp2 = (await dA.admission.createCheckpoint({ throughMs: 160n })).evidence
    // Scope 0 cp1 is pruned by scope 0 cp2, leaving sc0Cp2 alive to satisfy the handoff to scope 1 (effectiveAfterMs: 150)!
    expect((await dA.exportFacts()).evidence).toEqual([sc0Cp2])
    await dB.mergeFacts(await dA.exportFacts())
    await (await dB.submit({ authorTimestampMs: 200n, updates: [{ topic: 'counter', input: null }] })).materialized()
    const sc1Cp = (await dB.admission.createCheckpoint({ throughMs: 250n })).evidence
    await dA.mergeFacts(await dB.exportFacts())
    // Cross-scope checkpoints MUST NOT supersede each other (sc0Cp2 stays for handoff, sc1Cp stays for latest)!
    expect((await dA.exportFacts()).evidence).toHaveLength(2)
    expect(dA.admission.status().closedThroughMs).toBe(250n)
    void sc0Cp1
    void sc1Cp

    // Now test equivocation: two conflicting checkpoints from devA at the same frontier `closedThroughMs = 50n`
    const equivGen = await createLogGenesis({
      creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      admissionSchedule: [{ effectiveAfterMs: 0, policy: { kind: 'signed-frontier', signer: devA.identity.publicKey } }],
      imports: { counter: 'export default { reduce(s, tx) { return { ok: true, state: (s || 0) + Number(tx.payload) }; } };' },
      topics: { counter: { module: 'counter', initialState: 0 } },
    })
    const fork1 = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: devA.identity, managedWrapKey: devA.wrapKey }),
      genesis: equivGen.genesisBytes,
      casNodes: equivGen.casNodes,
    })
    const fork2 = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: devA.identity, managedWrapKey: devA.wrapKey }),
      genesis: equivGen.genesisBytes,
      casNodes: equivGen.casNodes,
    })
    closes.push(() => fork1.close(), () => fork2.close())

    await (await fork1.submit({ authorTimestampMs: 10n, operationId: 'f1', updates: [{ topic: 'counter', input: 1 }] })).materialized()
    const eq1 = (await fork1.admission.createCheckpoint({ throughMs: 50n })).evidence
    await (await fork2.submit({ authorTimestampMs: 10n, operationId: 'f2', updates: [{ topic: 'counter', input: 99 }] })).materialized()
    const eq2 = (await fork2.admission.createCheckpoint({ throughMs: 50n })).evidence
    // Even if fork1 also creates a later checkpoint containing f1+f2 at t=100, equivocation proof MUST NOT be pruned!
    await fork1.mergeFacts(await fork2.exportFacts())
    const eqLater = (await fork1.admission.createCheckpoint({ throughMs: 100n })).evidence
    const decision = fork1.admission.status()
    expect(decision.equivocations.length).toBeGreaterThan(0)
    expect(decision.supersededEvidence).toHaveLength(0)
    const exportedEq = (await fork1.exportFacts()).evidence
    expect(exportedEq.length).toBeGreaterThanOrEqual(3)
    const eqDigests = new Set(await Promise.all(exportedEq.map(e => evidenceDigest(e))))
    expect(eqDigests.has(await evidenceDigest(eq1))).toBe(true)
    expect(eqDigests.has(await evidenceDigest(eq2))).toBe(true)
    expect(eqDigests.has(await evidenceDigest(eqLater))).toBe(true)
  }, 60_000)
})

// ============================================================================
// 3. Branch ACLs, read.groups, invite routing & source cas lease DST
// ============================================================================

describe('Upstream Verification 3 — Branch ACL TS↔QuickJS differential fuzzing & source cas lease DST', () => {
  it('blocks prototype-property branch names (toString, constructor, __proto__, valueOf) in both TS and QuickJS', async () => {
    const dev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: dev.identity.publicKey, wrapKey: dev.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
    })
    const session = await createApplicationSession({ device: dev, genesis: created.genesisBytes, casNodes: created.casNodes })
    closes.push(() => session.close())

    const protoNames = ['toString', 'constructor', '__proto__', 'valueOf', 'hasOwnProperty']
    const tsState: BranchStateLike = { defaultBranch: 'main', branches: {}, routes: { 'account:evil': 'toString' } }
    for (const bad of protoNames) {
      expect(evaluateBranchRead(tsState, bad, {}, branchAdmissionFromMembers([]))).toEqual({ allowed: false, hidden: true })
      expect((await session.query('$publications', { kind: 'canRead', branch: bad, principal: {} })).value).toEqual({ allowed: false, hidden: true })
      expect((await session.query('$publications', { branch: bad })).value).toMatchObject({ revision: 0, current: null })
    }
    expect(resolveBranchForPrincipal(tsState, { accountId: 'evil' }, branchAdmissionFromMembers([])).branch).toBe('main')
  })

  it('fast-check: TS evaluateBranchRead & resolveBranchForPrincipal match QuickJS chronolog/publications 1-to-1 across randomized policies, bucketed/flat $admission.members, and principals', async () => {
    const dev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: dev.identity.publicKey, wrapKey: dev.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await cas.putManyVerified(created.casNodes)

    const pks = [
      'aa'.repeat(1952),
      'bb'.repeat(1952),
      'cc'.repeat(1952),
      'dd'.repeat(1952),
    ]
    const accounts = ['acc-1', 'acc-2', 'acc-3']
    const groups = ['eng', 'Ops', 'design', 'VIP']
    const links = ['lnk-1', 'lnk-2']
    const invites = ['11111111111111111111111111111111', '22222222222222222222222222222222']
    const branchNames = ['main', 'preview', 'alice', 'team', 'hidden-x']

    const policyArb: fc.Arbitrary<BranchPolicyLike> = fc.record({
      kind: fc.constantFrom<'shared' | 'personal'>('shared', 'personal'),
      owner: fc.option(
        fc.record({
          accountId: fc.option(fc.constantFrom(...accounts), { nil: undefined }),
          publicKey: fc.option(fc.constantFrom(...pks), { nil: undefined }),
        }),
        { nil: undefined },
      ),
      read: fc.record({
        mode: fc.constantFrom<'all' | 'members' | 'restricted'>('all', 'members', 'restricted'),
        keys: fc.subarray(pks),
        accounts: fc.subarray(accounts),
        links: fc.subarray([...links, ...invites.map(i => `invite:${i}`)]),
        groups: fc.subarray(groups),
        hidden: fc.boolean(),
      }),
    }).map(r => ({
      kind: r.kind,
      ...(r.owner === undefined ? {} : {
        owner: {
          ...(r.owner.accountId === undefined ? {} : { accountId: r.owner.accountId }),
          ...(r.owner.publicKey === undefined ? {} : { publicKey: r.owner.publicKey }),
        },
      }),
      read: r.read,
    }))

    const memberArb: fc.Arbitrary<BranchAdmissionMemberLike> = fc.record({
      publicKey: fc.constantFrom(...pks),
      administrator: fc.boolean(),
      attested: fc.option(
        fc.record({
          accountId: fc.option(fc.constantFrom(...accounts), { nil: undefined }),
          groups: fc.subarray(groups),
        }),
        { nil: undefined },
      ),
    }).map(m => ({
      publicKey: m.publicKey,
      administrator: m.administrator,
      ...(m.attested === undefined ? {} : {
        attested: {
          ...(m.attested.accountId === undefined ? {} : { accountId: m.attested.accountId }),
          attestation: { payload: { publicKey: m.publicKey, groups: m.attested.groups } },
        },
      }),
    }))

    const principalArb: fc.Arbitrary<BranchReadPrincipal> = fc.record({
      accountId: fc.option(fc.constantFrom(...accounts), { nil: null }),
      keys: fc.subarray(pks),
      linkId: fc.option(fc.constantFrom(...links), { nil: null }),
      inviteIds: fc.subarray(invites),
      isOwner: fc.boolean(),
      isAnonymous: fc.boolean(),
    })

    const caseArb = fc.record({
      bucketedMembers: fc.boolean(),
      members: fc.array(memberArb, { minLength: 0, maxLength: 4 }),
      defaultBranch: fc.constantFrom('main', 'preview'),
      branches: fc.array(fc.tuple(fc.constantFrom(...branchNames), policyArb), { minLength: 1, maxLength: 5 }),
      routes: fc.array(
        fc.tuple(
          fc.constantFrom(
            ...accounts.map(a => `account:${a}`),
            ...pks.map(k => `pk:${k}`),
            ...invites.map(i => `invite:${i}`),
            ...links.map(l => `link:${l}`),
          ),
          fc.constantFrom(...branchNames, 'nonexistent'),
        ),
        { minLength: 0, maxLength: 6 },
      ),
      principal: principalArb,
      queryBranch: fc.constantFrom(...branchNames, 'missing-branch', 'toString'),
      availableBranches: fc.option(fc.subarray(branchNames), { nil: undefined }),
    })

    // Run 40 randomized scenarios in QuickJS TopicKernel vs pure TS helpers
    await fc.assert(
      fc.asyncProperty(caseArb, async scenario => {
        // Deduplicate members by publicKey (as `$admission.members` does)
        const byPk = new Map<string, BranchAdmissionMemberLike>()
        for (const m of scenario.members) byPk.set(m.publicKey, m)
        const uniqueMembers = [...byPk.values()]

        const membersTopic: Record<string, JsonValue> = {}
        if (scenario.bucketedMembers) {
          for (const m of uniqueMembers) {
            const bucket = m.publicKey.slice(0, 2)
            const cur = (membersTopic[bucket] as Record<string, JsonValue> | undefined) ?? {}
            cur[m.publicKey] = {
              publicKey: m.publicKey,
              reader: true,
              writer: true,
              administrator: m.administrator === true,
              ...(m.attested === undefined ? {} : { attested: m.attested as unknown as JsonValue }),
            }
            membersTopic[bucket] = cur
          }
        } else {
          for (const m of uniqueMembers) {
            membersTopic[m.publicKey] = {
              publicKey: m.publicKey,
              reader: true,
              writer: true,
              administrator: m.administrator === true,
              ...(m.attested === undefined ? {} : { attested: m.attested as unknown as JsonValue }),
            }
          }
        }

        const branchesObj: Record<string, JsonValue> = {}
        const tsBranches: Record<string, { readonly policy?: BranchPolicyLike }> = {}
        for (const [name, policy] of scenario.branches) {
          branchesObj[name] = { name, revision: 0, current: null, history: [], policy: policy as unknown as JsonValue }
          tsBranches[name] = { policy }
        }
        const routesObj: Record<string, string> = {}
        for (const [target, targetBranch] of scenario.routes) routesObj[target] = targetBranch

        const patchedGenesis = {
          ...created.genesis,
          initialTopics: {
            ...created.genesis.initialTopics,
            $admission: {
              ...(created.genesis.initialTopics.$admission as Record<string, JsonValue>),
              members: membersTopic,
            },
            $publications: {
              format: 'chronolog-publications/v2',
              defaultBranch: scenario.defaultBranch,
              branches: branchesObj,
              routes: routesObj,
            },
          },
        }
        const kernel = new TopicKernel({ genesis: patchedGenesis, cas, vmImages: true })
        try {
          const tsState: BranchStateLike = {
            defaultBranch: scenario.defaultBranch,
            branches: tsBranches,
            routes: routesObj,
          }
          const tsCanRead = evaluateBranchRead(tsState, scenario.queryBranch, scenario.principal, branchAdmissionFromMembers(uniqueMembers))
          const vmCanRead = await kernel.query('$publications', {
            kind: 'canRead',
            branch: scenario.queryBranch,
            principal: scenario.principal as unknown as JsonValue,
          })
          expect(vmCanRead).toEqual(tsCanRead)

          const tsResolve = resolveBranchForPrincipal(tsState, scenario.principal, branchAdmissionFromMembers(uniqueMembers), scenario.availableBranches)
          const vmResolve = await kernel.query('$publications', {
            kind: 'resolveBranch',
            principal: scenario.principal as unknown as JsonValue,
            ...(scenario.availableBranches === undefined ? {} : { availableBranches: scenario.availableBranches }),
          })
          expect(vmResolve).toEqual(tsResolve)
        } finally {
          kernel.dispose()
        }
      }),
      { numRuns: 40, seed: 20261130 },
    )
  }, 60_000)

  it('chronolog/source cas force-with-lease DST: converges across arrival permutations, preserves commits under refs/conflicts/<branch>/<opId>, and blocks removed writers', async () => {
    const adminDev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const pubDev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const writerDev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })

    const created = await createLogGenesis({
      creator: { publicKey: adminDev.identity.publicKey, wrapKey: adminDev.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
      members: [
        { publicKey: pubDev.identity.publicKey, wrapKey: pubDev.wrapKey.publicKey, reader: true, writer: true, publisher: true },
        { publicKey: writerDev.identity.publicKey, wrapKey: writerDev.wrapKey.publicKey, reader: true, writer: true, publisher: false },
      ],
      privateLog: false,
      topics: { source: { module: 'chronolog/source', export: 'sourceRepo' } },
    })

    const open = async (dev: typeof adminDev): Promise<ApplicationSession> => {
      const s = await createApplicationSession({
        device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: dev.identity, managedWrapKey: dev.wrapKey }),
        genesis: created.genesisBytes,
        casNodes: created.casNodes,
      })
      closes.push(() => s.close())
      return s
    }

    const admin = await open(adminDev)
    const pub = await open(pubDev)
    const writer = await open(writerDev)

    const c0 = gitCommit([], 1_700_000_000, 'base\n')
    const cEarly = gitCommit([c0.sha], 1_700_000_010, 'early concurrent\n')
    const cLateLease = gitCommit([c0.sha], 1_700_000_020, 'late cas lease expecting c0\n')
    const cGoodLease = gitCommit([cEarly.sha], 1_700_000_030, 'cas lease expecting cEarly\n')

    // 1. Admin pushes c0 at t=1000 and configures restricted branch `feat` for writer
    await (await admin.submit({
      authorTimestampMs: 1_000n,
      operationId: 'init-c0',
      updates: [
        { topic: 'source', input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: null, newSha: c0.sha, commits: [c0.item] } },
      ],
    })).materialized()
    await (await admin.submit({
      authorTimestampMs: 1_100n,
      operationId: 'cfg-feat',
      updates: [
        {
          topic: '$publications',
          input: {
            action: 'configureBranch',
            branch: 'feat',
            policy: { kind: 'shared', write: { mode: 'restricted', keys: [writerDev.identity.publicKey] }, read: { mode: 'all' } },
          },
        },
      ],
    })).materialized()

    // Sync c0 to pub and writer
    await pub.mergeFacts(await admin.exportFacts())
    await writer.mergeFacts(await admin.exportFacts())

    // 2. Concurrent pushes to `refs/heads/feat`:
    //    - `writer` pushes `cLateLease` at t=3000 with `cas: true, force: true, expectedOldSha: c0.sha` (initially succeeds locally!)
    //    - `admin` pushes `cEarly` at t=2000 (arrives AFTER writer's push, breaking writer's lease under timestamp order!)
    //    - `admin` pushes `cGoodLease` at t=4000 with `cas: true, force: true, expectedOldSha: cEarly.sha` (lease holds!)
    const featInit = await (await admin.submit({
      authorTimestampMs: 1_500n,
      operationId: 'feat-c0',
      updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/feat', expectedOldSha: null, newSha: c0.sha } }],
    })).materialized()
    expect(featInit.outcome).toBe('accepted')
    await writer.mergeFacts(await admin.exportFacts())

    const writerOp = await writer.submit({
      authorTimestampMs: 3_000n,
      operationId: 'writer-cas-late',
      updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/feat', expectedOldSha: c0.sha, newSha: cLateLease.sha, force: true, cas: true, commits: [cLateLease.item] } }],
    })
    await writerOp.materialized()
    // Locally, before seeing admin's earlier push, writer's lease held and moved `feat` to cLateLease
    expect(((await writer.query('source', { kind: 'resolve', ref: 'feat' })).value as { sha: string }).sha).toBe(cLateLease.sha)

    const earlyOp = await admin.submit({
      authorTimestampMs: 2_000n,
      operationId: 'admin-early',
      updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/feat', expectedOldSha: c0.sha, newSha: cEarly.sha, commits: [cEarly.item] } }],
    })
    await earlyOp.materialized()

    const goodLeaseOp = await admin.submit({
      authorTimestampMs: 4_000n,
      operationId: 'admin-cas-ok',
      updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/feat', expectedOldSha: cEarly.sha, newSha: cGoodLease.sha, force: true, cas: true, commits: [cGoodLease.item] } }],
    })
    await goodLeaseOp.materialized()

    // 3. Remove `writer` at t=5000, then writer tries to push to `feat` & publish to `feat` at t=6000 -> MUST BE DENIED!
    await (await admin.removeMember(writerDev.identity.publicKey, { authorTimestampMs: 5_000n })).materialized()
    const cAfterRemove = gitCommit([cGoodLease.sha], 1_700_000_040, 'after remove\n')
    const writerPostRemovePush = await writer.submit({
      authorTimestampMs: 6_000n,
      operationId: 'writer-after-remove',
      updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/feat', expectedOldSha: cGoodLease.sha, newSha: cAfterRemove.sha, commits: [cAfterRemove.item] } }],
    })
    const writerPostRemovePub = await writer.submit({
      authorTimestampMs: 6_100n,
      operationId: 'writer-pub-after-remove',
      updates: [{ topic: '$publications', input: { action: 'publish', branch: 'feat', entry: 'index.html', files: [{ path: 'index.html', hash: hex64(1), size: 4, type: 'text/html' }] } }],
    })

    const allAdminFacts = await admin.exportFacts()
    const allWriterFacts = await writer.exportFacts()
    const allOps = [
      ...allAdminFacts.publicOps,
      ...allWriterFacts.publicOps,
    ]
    const allCas = [...allAdminFacts.casNodes, ...allWriterFacts.casNodes]

    // Replay all ops in 4 distinct arrival permutations on 4 fresh replicas
    const permutations = [
      allOps,
      [...allOps].reverse(),
      [...allOps.filter((_, i) => i % 2 === 0), ...allOps.filter((_, i) => i % 2 === 1)],
      [...allOps.filter((_, i) => i % 2 === 1), ...allOps.filter((_, i) => i % 2 === 0)].reverse(),
    ]

    const roots: string[] = []
    for (const perm of permutations) {
      const rep = await open(pubDev)
      for (const rawOp of perm) {
        await rep.mergeFacts({ publicOps: [rawOp], encryptedEnvelopes: [], casNodes: allCas, retentions: [], evidence: [] })
      }
      roots.push(rep.revision().stateRoot)

      // Final `feat` ref MUST be `cGoodLease` (never moved past the broken lease!)
      expect(((await rep.query('source', { kind: 'resolve', ref: 'feat' })).value as { sha: string }).sha).toBe(cGoodLease.sha)
      // Broken-lease push MUST record `outcome: 'conflict'` and keep `cLateLease` under `refs/conflicts/feat/<opId prefix>`!
      const req = (await rep.query('source', { kind: 'request', author: writerDev.identity.publicKey, operationId: 'writer-cas-late' })).value as {
        outcome: string
        conflictRef: string
      }
      expect(req.outcome).toBe('conflict')
      expect(req.conflictRef).toMatch(/^refs\/conflicts\/feat\//u)
      expect(((await rep.query('source', { kind: 'resolve', ref: req.conflictRef })).value as { sha: string }).sha).toBe(cLateLease.sha)
      // Post-removal push & publish MUST both be rejected (`branch_write_forbidden` / admission denied)!
      expect(await rep.opOutcome(writerPostRemovePush.id)).toBe('rejected')
      expect(await rep.opOutcome(writerPostRemovePub.id)).toBe('rejected')
    }
    expect(new Set(roots).size).toBe(1)
  }, 60_000)
})
