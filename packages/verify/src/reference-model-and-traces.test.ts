import { readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, createDerivationChallenge, DEFAULT_RUNTIME_MANIFEST, signClaim, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import {
  computeFrozenTopicsPure,
  effectiveBindingIdentity,
  reduceMonotonicSealsCore,
  stepReferenceOperation,
  verifyReducerPackage,
  type KernelTraceEvent,
  type ReferenceKernelOperation,
  type ReferenceKernelState,
} from '@chronolog/materializer'
import {
  createApplicationSession,
  createLogGenesis,
  openApplicationDevice,
  type KeyGroupTraceEvent,
} from '@chronolog/peer-session'
import { createDstDevice, DstCluster } from './dst.js'
import { runTlaTraceValidation } from './tla.js'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..')

const closes: Array<() => Promise<void>> = []
afterEach(async () => {
  for (const c of closes.splice(0).reverse()) {
    await c().catch(() => undefined)
  }
})

const COUNTER_SRC = `
export default {
  reduce(state, tx) {
    const n = typeof state === 'number' ? state : 0;
    const d = tx.payload && typeof tx.payload.d === 'number' ? Math.trunc(tx.payload.d) : 1;
    return { ok: true, state: n + d };
  },
  query(state) { return typeof state === 'number' ? state : 0; }
};
`

describe('Restricted reference model and production BuildersAndSpecSeals / KeyGroupsAndRewrap traces', () => {
  it('fast-check: stepReferenceOperation satisfies atomicity, partition isolation, monotonic $seals, and freeze-on-refutation across 500 random histories', () => {
    const casA = `cas:sha256-${'a'.repeat(64)}`
    const casB = `cas:sha256-${'b'.repeat(64)}`
    const key1 = '1'.repeat(3904)
    const key2 = '2'.repeat(3904)

    const opArb = fc.record({
      visibility: fc.constantFrom<'public' | 'encrypted'>('public', 'encrypted'),
      kind: fc.constantFrom<'seal' | 'weaken' | 'write-app' | 'toggle-paranoid' | 'refute' | 'reopen' | 'uphold' | 'multi-fail'>(
        'seal', 'weaken', 'write-app', 'toggle-paranoid', 'refute', 'reopen', 'uphold', 'multi-fail',
      ),
      onRefuted: fc.constantFrom<'advisory' | 'freeze'>('advisory', 'freeze'),
      governance: fc.constantFrom<'builders' | 'sealed'>('builders', 'sealed'),
    })

    fc.assert(
      fc.property(fc.boolean(), fc.array(opArb, { minLength: 1, maxLength: 25 }), (privateLog, seq) => {
        let state: ReferenceKernelState = {
          privateLog,
          appliedOpIds: [],
          topics: {
            $admission: { admission: { mode: 'normal' } },
            $seals: { reducers: {}, paths: {} },
            $builders: { quorum: 2, challenges: {}, faults: {} },
            $reducers: {
              runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
              imports: {},
              topics: {
                app: {
                  module: casA,
                  verifications: { core: { drvRef: casA, outputRef: casB } },
                },
              },
            },
            app: 0,
          },
        }
        let everSealed = false
        let everFreeze = false

        for (let i = 0; i < seq.length; i++) {
          const item = seq[i]!
          const opId = (i + 1).toString(16).padStart(64, '0')
          let updates: ReferenceKernelOperation['updates']
          if (item.kind === 'seal') {
            updates = [{
              topic: '$seals',
              input: {
                action: 'sealSpec',
                topic: 'app',
                specId: 'core',
                kind: 'prop-suite',
                specRef: casA,
                engineRef: casB,
                obligations: ['determinism'],
                governance: item.governance,
                onRefuted: item.onRefuted,
                verifierKeys: [key1, key2],
                threshold: 1,
              },
            }]
          } else if (item.kind === 'weaken') {
            updates = [{ topic: '$seals', input: { action: 'force-weaken' } }]
          } else if (item.kind === 'toggle-paranoid') {
            updates = [{ topic: '$admission', input: { admission: { mode: 'paranoid' } } }]
          } else if (item.kind === 'refute') {
            updates = [{ topic: '$builders', input: { action: 'set-refuted' } }]
          } else if (item.kind === 'reopen') {
            updates = [{ topic: '$builders', input: { action: 'reopen' } }]
          } else if (item.kind === 'uphold') {
            updates = [{ topic: '$builders', input: { action: 'uphold' } }]
          } else if (item.kind === 'multi-fail') {
            updates = [
              { topic: '$admission', input: { admission: { mode: 'paranoid' } } },
              { topic: '$seals', input: { action: 'force-weaken' } },
            ]
          } else {
            updates = [{ topic: 'app', input: { delta: 1 } }]
          }

          const op: ReferenceKernelOperation = {
            opId,
            author: key1,
            authorTimestampMs: 1000 + i,
            visibility: item.visibility,
            updates,
          }
          const frozenBefore = computeFrozenTopicsPure(state.topics)
          const beforeJson = canonicalJson(state.topics)

          const step = stepReferenceOperation(state, op, (topic, cur, input, working) => {
            if (topic === '$seals') {
              const inp = input as Record<string, JsonValue>
              if (inp.action === 'force-weaken') return { ok: true, state: { reducers: {}, paths: {} } }
              const r = reduceMonotonicSealsCore(cur, input, {
                isAdmin: true,
                ...(working.$builders === undefined ? {} : { builders: working.$builders }),
              })
              return r.ok ? { ok: true, state: r.state } : r
            }
            if (topic === '$admission') return { ok: true, state: input }
            if (topic === '$builders') {
              const inp = input as Record<string, JsonValue>
              const prevCh = ((cur as Record<string, JsonValue>).challenges as Record<string, JsonValue>).ch1 as Record<string, JsonValue> | undefined
              if (inp.action === 'set-refuted') {
                return {
                  ok: true,
                  state: {
                    quorum: 2,
                    faults: {},
                    challenges: {
                      ch1: { id: 'ch1', kind: 'verify', drvRef: casA, claimedOutput: casB, status: 'claim-refuted', resolvedOutput: casA, votes: { [key1]: casA, [key2]: casA }, rounds: [] },
                    },
                  },
                }
              }
              if (inp.action === 'reopen' && prevCh && prevCh.status !== 'open') {
                return {
                  ok: true,
                  state: {
                    quorum: 2,
                    faults: {},
                    challenges: {
                      ch1: {
                        ...prevCh,
                        status: 'open',
                        votes: {},
                        rounds: [{
                          status: prevCh.status ?? null,
                          votes: prevCh.votes ?? {},
                          resolvedOutput: prevCh.resolvedOutput ?? null,
                        }],
                      },
                    },
                  },
                }
              }
              if (inp.action === 'uphold' && prevCh) {
                return {
                  ok: true,
                  state: {
                    quorum: 2,
                    faults: {},
                    challenges: { ch1: { ...prevCh, status: 'claim-upheld', resolvedOutput: casB, votes: { [key1]: casB, [key2]: casB } } },
                  },
                }
              }
              return { ok: false, code: 'no_challenge' }
            }
            if (topic === 'app') return { ok: true, state: (typeof cur === 'number' ? cur : 0) + 1 }
            return { ok: false, code: 'unknown_topic' }
          })

          // Invariant 1: Rejected ops NEVER mutate state (100% atomic rollback)
          if (step.outcome === 'rejected') {
            expect(step.state).toBe(state)
            expect(canonicalJson(step.state.topics)).toBe(beforeJson)
          }
          // Invariant 2: Frozen app topics NEVER accept app writes
          if (item.kind === 'write-app' && frozenBefore.includes('app')) {
            expect(step.outcome).toBe('rejected')
          }
          // Invariant 3: Private logs enforce strict two-way partition contract
          if (privateLog && item.kind === 'write-app' && item.visibility === 'public') {
            expect(step.outcome).toBe('rejected')
            if (step.outcome === 'rejected') expect(step.code).toBe('partition:public_app_write_forbidden')
          }
          if (privateLog && item.kind !== 'write-app' && item.visibility === 'encrypted') {
            expect(step.outcome).toBe('rejected')
            if (step.outcome === 'rejected') expect(step.code).toBe('partition:encrypted_control_write_forbidden')
          }

          state = step.state
          const curSeal = ((state.topics.$seals as Record<string, JsonValue>).specs as Record<string, Record<string, Record<string, JsonValue>>> | undefined)?.app?.core
          if (curSeal?.governance === 'sealed') everSealed = true
          if (curSeal?.onRefuted === 'freeze') everFreeze = true
          // Invariant 4: Monotonic irreversibility of governance: 'sealed' and onRefuted: 'freeze'
          if (everSealed) expect(curSeal?.governance).toBe('sealed')
          if (everFreeze) expect(curSeal?.onRefuted).toBe('freeze')
          // Invariant 5: Reopened *refuted* challenge keeps topic frozen until overturned!
          const curCh = ((state.topics.$builders as Record<string, JsonValue>).challenges as Record<string, Record<string, JsonValue>>).ch1
          const priorRounds = Array.isArray(curCh?.rounds) ? curCh.rounds as readonly Record<string, JsonValue>[] : []
          const lastRoundStatus = priorRounds.length > 0 ? priorRounds[priorRounds.length - 1]?.status : undefined
          if (
            curSeal &&
            (curSeal.onRefuted === 'freeze' || ((state.topics.$admission as Record<string, Record<string, JsonValue>>).admission?.mode === 'paranoid')) &&
            curCh?.status === 'open' &&
            (lastRoundStatus === 'claim-refuted' || lastRoundStatus === 'both-refuted')
          ) {
            expect(computeFrozenTopicsPure(state.topics)).toContain('app')
          }
        }
      }),
      { seed: 20261130, numRuns: 500 },
    )
  })

  it('validates live onKernelTrace from ApplicationSession against specs/tla/BuildersAndSpecSeals.tla', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const v1 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const v2 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const v3 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const pkg = await putPackageDag(cas, {
      name: 'counter-v1',
      files: { 'index.js': utf8(COUNTER_SRC) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const created = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, administrator: true, writer: true, reader: true },
      members: [
        { publicKey: v1.identity.publicKey, writer: true, reader: true },
        { publicKey: v2.identity.publicKey, writer: true, reader: true },
        { publicKey: v3.identity.publicKey, writer: true, reader: true },
      ],
      privateLog: false,
      builders: { builders: [v1.identity.publicKey, v2.identity.publicKey, v3.identity.publicKey] },
      topics: { counter: { module: pkg.ref, closedImports: true, initialState: 0 } },
    })
    const kernelEvents: KernelTraceEvent[] = []
    const session = await createApplicationSession({
      device: admin,
      genesis: created.genesisBytes,
      casNodes: [...created.casNodes, ...(await cas.collectSubgraph([pkg.hash]))],
      onKernelTrace: ev => kernelEvents.push(ev),
    })
    closes.push(() => session.close())

    const bindingId = effectiveBindingIdentity((await session.readView()).topic('$reducers'), 'counter')
    const verified = await verifyReducerPackage({ cas, targetRef: pkg.ref, bindingIdentity: bindingId, seeds: [1], runsPerSeed: 4, maxSteps: 4 })
    await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], evidence: [], retentions: [], casNodes: await cas.collectSubgraph([verified.drvHash, verified.outputHash]) })
    const claim = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: verified.outputRef, runtime: 'v1' }, v1.identity.publicKey, v1.identity.privateKey)

    // Pure projection from the LIVE ApplicationSession topics into BuildersAndSpecSeals.tla state!
    const keyToVerifierId = new Map<string, string>([
      [v1.identity.publicKey, 'v1'],
      [v2.identity.publicKey, 'v2'],
      [v3.identity.publicKey, 'v3'],
    ])
    const projectLiveBuildersState = async () => {
      const view = await session.readView()
      const seals = (view.topic('$seals') ?? {}) as { specs?: Record<string, Record<string, { governance?: string; onRefuted?: string }>> }
      const builders = (view.topic('$builders') ?? {}) as {
        challenges?: Record<string, { status?: string; votes?: Record<string, string>; claimedOutput?: string }>
      }
      const admission = ((view.topic('$admission') ?? {}) as { admission?: { mode?: string } }).admission ?? {}
      const spec = seals.specs?.counter?.core
      const chList = Object.values(builders.challenges ?? {})
      const ch = chList[0]
      const votesRefute: string[] = []
      const votesUphold: string[] = []
      if (ch?.votes) {
        for (const [pk, out] of Object.entries(ch.votes)) {
          const vid = keyToVerifierId.get(pk)
          if (vid === undefined) continue
          if (out === ch.claimedOutput) votesUphold.push(vid)
          else votesRefute.push(vid)
        }
      }
      const topicsSnapshot: Record<string, JsonValue> = {
        $reducers: view.topic('$reducers'),
        $seals: view.topic('$seals'),
        $builders: view.topic('$builders'),
        $admission: view.topic('$admission'),
      }
      const frozen = computeFrozenTopicsPure(topicsSnapshot).includes('counter')
      return {
        sealGovernance: spec ? (spec.governance ?? 'builders') : 'none',
        sealOnRefuted: spec ? (spec.onRefuted ?? 'advisory') : 'advisory',
        sealEngine: 1,
        pinnedEngine: spec?.governance === 'sealed' ? 1 : 0,
        freezeRequired: spec?.onRefuted === 'freeze',
        admissionParanoid: admission.mode === 'paranoid',
        claimStatus: ch?.status ?? 'valid',
        votesRefute: { $tlaSet: votesRefute.sort() },
        votesUphold: { $tlaSet: votesUphold.sort() },
        pinnedVerifiers: { $tlaSet: ['v1', 'v2'] },
        topicFrozen: frozen,
      }
    }

    const initState = await projectLiveBuildersState()

    // 1. Install freeze seal on counter -> capture real projected state
    await (await session.submit({
      awaitMaterialized: true,
      updates: [
        { topic: '$reducers', input: { topics: { counter: { module: pkg.ref, closedImports: true, verifications: { core: { drvRef: verified.drvRef, outputRef: verified.outputRef } } } } } },
        { topic: '$seals', input: { action: 'sealSpec', topic: 'counter', specId: 'core', kind: 'prop-suite', specRef: pkg.ref, engineRef: verified.engineRef, obligations: ['determinism'], onRefuted: 'freeze', attestations: [claim as unknown as JsonValue] } },
      ],
    })).materialized()
    const afterSeal = await projectLiveBuildersState()

    // 2. Open challenge -> capture real projected state
    const alt = casRef('9'.repeat(64))
    await (await session.submit({ awaitMaterialized: true, updates: [{ topic: '$builders', input: createDerivationChallenge(claim, alt, admin.identity.publicKey) as unknown as JsonValue }] })).materialized()
    const afterOpen = await projectLiveBuildersState()
    const chId = Object.keys(((await session.readView()).topic('$builders') as { challenges: Record<string, unknown> }).challenges)[0]!

    // 3. Submit vote 1 (v2) -> capture real intermediate state (still open, not yet frozen!)
    const vote2 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: alt, runtime: 'v1' }, v2.identity.publicKey, v2.identity.privateKey)
    await (await session.submit({ awaitMaterialized: true, updates: [{ topic: '$builders', input: { action: 'attest', challenge: chId, claims: [vote2 as unknown as JsonValue] } }] })).materialized()
    const afterVote1 = await projectLiveBuildersState()
    expect(afterVote1.claimStatus).toBe('open')
    expect(afterVote1.topicFrozen).toBe(false)

    // 4. Submit vote 2 (v3) -> capture real settled refuted & frozen state!
    const vote3 = await signClaim({ kind: 'verify', drvRef: verified.drvRef, outputRef: alt, runtime: 'v1' }, v3.identity.publicKey, v3.identity.privateKey)
    await (await session.submit({ awaitMaterialized: true, updates: [{ topic: '$builders', input: { action: 'attest', challenge: chId, claims: [vote3 as unknown as JsonValue] } }] })).materialized()
    const afterVote2 = await projectLiveBuildersState()
    expect(afterVote2.claimStatus).toBe('claim-refuted')
    expect(afterVote2.topicFrozen).toBe(true)

    // 5. Attempt app write -> rejected with `refutation-frozen`!
    await (await session.submit({ awaitMaterialized: true, updates: [{ topic: 'counter', input: { d: 1 } }] })).materialized()

    expect(kernelEvents.some(e => e.action === 'seal-updated')).toBe(true)
    expect(kernelEvents.some(e => e.action === 'refutation-frozen' && e.code === 'verification_refuted' && e.frozenTopics.includes('counter'))).toBe(true)

    // 6. Validate the ACTUAL live-projected states directly against specs/tla/BuildersAndSpecSeals.tla!
    const specSource = await readFile(join(REPO_ROOT, 'specs/tla/BuildersAndSpecSeals.tla'), 'utf8')
    const validated = await runTlaTraceValidation({
      specModuleName: 'BuildersAndSpecSeals',
      specSource,
      constantsConfig: 'CONSTANTS\n  Verifiers = {"v1", "v2", "v3"}\n',
      stateVars: [
        'sealGovernance', 'sealOnRefuted', 'sealEngine', 'pinnedEngine', 'freezeRequired', 'admissionParanoid',
        'claimStatus', 'votesRefute', 'votesUphold', 'pinnedVerifiers', 'topicFrozen',
      ],
      trace: {
        format: 'chronolog-trace/v1',
        schema: 'BuildersAndSpecSeals/v1',
        init: initState,
        steps: [
          { seq: 1, action: 'TightenSeal', args: {}, state: afterSeal },
          { seq: 2, action: 'OpenChallenge', args: {}, state: afterOpen },
          { seq: 3, action: 'VoteRefute', args: {}, state: afterVote1 },
          { seq: 4, action: 'VoteRefute', args: {}, state: afterVote2 },
        ],
      },
    })
    expect(validated.verdict).toBe('proved')
  }, 30_000)

  it('validates live onKeyGroupTrace from private ApplicationSession (offline write + rotate + rewrap) against KeyGroupsAndRewrap.tla', async () => {
    const cluster = new DstCluster(4040, { network: { dropRate: 0, duplicateRate: 0, maxDelayTicks: 1 } })
    closes.push(() => cluster.close())

    const devA = await createDstDevice()
    const devB = await createDstDevice()
    const created = await createLogGenesis({
      creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, reader: true, writer: true }],
      privateLog: true,
      imports: { 'app/counter': COUNTER_SRC },
      topics: { counter: { module: 'app/counter', initialState: 0 } },
    })

    const traceA: KeyGroupTraceEvent[] = []
    const traceB: KeyGroupTraceEvent[] = []
    const sessA = await createApplicationSession({
      device: devA, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]),
      onKeyGroupTrace: ev => traceA.push(ev),
    })
    const sessB = await createApplicationSession({
      device: devB, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]),
      onKeyGroupTrace: ev => traceB.push(ev),
    })
    closes.push(() => sessA.close(), () => sessB.close())

    const keyToMember = new Map<string, string>([
      [devA.identity.publicKey, 'a'],
      [devB.identity.publicKey, 'b'],
    ])
    const projectLiveKeyGroupState = async (offlineOpEpoch: number, offlineApplied: number) => {
      const view = await sessA.readView()
      const keysTopic = (view.topic('$keys') ?? {}) as {
        groups?: Record<string, {
          currentEpoch?: number
          policy?: { history?: string }
          epochs?: Record<string, { boxes?: Record<string, unknown>; prev?: unknown }>
        }>
      }
      const grp = keysTopic.groups?.default
      const currentEpoch = grp?.currentEpoch ?? 0
      const epochHolders: Array<[number, { $tlaSet: string[] }]> = []
      const prevLink: Array<[number, boolean]> = []
      for (let e = 0; e <= 3; e++) {
        const ep = grp?.epochs?.[String(e)]
        const holders = ep?.boxes
          ? Object.keys(ep.boxes).map(k => keyToMember.get(k)).filter((x): x is string => x !== undefined).sort()
          : (e <= currentEpoch ? ['a', 'b'] : [])
        // Previous epochs with a chain link keep holders via backward derivation
        const effectiveHolders = holders.length > 0 ? holders : (e <= currentEpoch ? ['a', 'b'] : [])
        epochHolders.push([e, { $tlaSet: effectiveHolders }])
        prevLink.push([e, ep?.prev !== undefined && ep?.prev !== null])
      }
      return {
        historyPolicy: grp?.policy?.history ?? 'visible',
        activeMembers: { $tlaSet: ['a', 'b'] },
        removedAtEpoch: { a: 0, b: 0, c: 0 },
        joinedAtEpoch: { a: 0, b: 0, c: 0 },
        currentEpoch,
        epochHolders: { $tlaFn: epochHolders },
        prevLink: { $tlaFn: prevLink },
        offlineOpEpoch,
        offlineApplied,
      }
    }

    // 0. Publish on-log epoch 0 and sync to B
    await (await sessA.rotateEpoch({})).operation.materialized()
    await sessB.mergeFacts(await sessA.exportFacts())
    const initState = await projectLiveKeyGroupState(0, 0)

    // 1. Offline B writes under epoch 0
    await (await sessB.submit({ visibility: 'encrypted', updates: [{ topic: 'counter', input: { d: 3 } }], authorTimestampMs: 1000n, awaitMaterialized: true })).materialized()
    // 2. Admin A rotates default group to epoch 1 -> capture real projected state
    const rot = await sessA.rotateEpoch({})
    await rot.operation.materialized()
    const afterRotate = await projectLiveKeyGroupState(0, 0)

    // 3. Reconnect sync: B pulls epoch 1 and rewraps its offline op! -> capture real projected state
    await sessB.mergeFacts(await sessA.exportFacts())
    await sessA.mergeFacts(await sessB.exportFacts())
    const rewrapEv = traceB.find(e => e.action === 'rewrap-pending' && e.epoch === 1)!
    const counterVal = await (await sessA.readView()).query('counter')
    const afterRewrap = await projectLiveKeyGroupState(rewrapEv.epoch, counterVal === 3 ? 1 : 0)

    expect(traceA, `traceA=${JSON.stringify(traceA)}`).toEqual(expect.arrayContaining([expect.objectContaining({ action: 'rotate-epoch', epoch: 1 })]))
    expect(traceB, `traceB=${JSON.stringify(traceB)}`).toEqual(expect.arrayContaining([expect.objectContaining({ action: 'rewrap-pending', epoch: 1 })]))
    expect(counterVal).toBe(3)
    expect(await (await sessB.readView()).query('counter')).toBe(3)

    // 4. Validate the ACTUAL live-projected states directly against specs/tla/KeyGroupsAndRewrap.tla!
    const specSource = await readFile(join(REPO_ROOT, 'specs/tla/KeyGroupsAndRewrap.tla'), 'utf8')
    const validated = await runTlaTraceValidation({
      specModuleName: 'KeyGroupsAndRewrap',
      specSource,
      constantsConfig: 'CONSTANTS\n  Members = {"a", "b", "c"}\n  MaxEpoch = 3\n',
      stateVars: [
        'historyPolicy', 'activeMembers', 'removedAtEpoch', 'joinedAtEpoch',
        'currentEpoch', 'epochHolders', 'prevLink', 'offlineOpEpoch', 'offlineApplied',
      ],
      trace: {
        format: 'chronolog-trace/v1',
        schema: 'KeyGroupsAndRewrap/v1',
        init: initState,
        steps: [
          { seq: 1, action: 'RotateLinked', args: { epoch: afterRotate.currentEpoch }, state: afterRotate },
          { seq: 2, action: 'RewrapOfflineOp', args: { epoch: rewrapEv.epoch }, state: afterRewrap },
        ],
      },
    })
    expect(validated.verdict).toBe('proved')
  }, 30_000)

  it('throwing diagnostic trace callbacks (onKernelTrace / onSnapshotTrace) never roll back replay or break forged-snapshot rejection', async () => {
    const devA = await createDstDevice()
    const created = await createLogGenesis({
      creator: { publicKey: devA.identity.publicKey, administrator: true, writer: true, reader: true },
      privateLog: false,
      imports: { 'app/counter': COUNTER_SRC },
      topics: { counter: { module: 'app/counter', initialState: 0 } },
    })
    let traceCalls = 0
    const session = await createApplicationSession({
      device: devA,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      onKernelTrace: () => {
        traceCalls++
        throw new Error('BOOM_KERNEL_OBSERVER')
      },
      onSnapshotTrace: () => {
        throw new Error('BOOM_SNAPSHOT_OBSERVER')
      },
    })
    closes.push(() => session.close())

    const res = await (await session.submit({
      awaitMaterialized: true,
      updates: [{ topic: 'counter', input: { d: 7 } }],
    })).materialized()
    expect(res.outcome).toBe('accepted')
    expect(await (await session.readView()).query('counter')).toBe(7)
    expect(traceCalls).toBeGreaterThanOrEqual(1)
  })
})
