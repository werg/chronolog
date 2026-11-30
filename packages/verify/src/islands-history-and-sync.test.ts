import { createServer } from 'node:http'
import { afterEach, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, encodeCanonicalCbor, hexToBytes, utf8 } from '@chronolog/canonical'
import {
  claimId,
  DEFAULT_GENESIS_LIMITS,
  DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis,
  generateEd25519KeyPair,
  genesisLogId,
  operationIdDigest,
  signClaim,
  signOperationCore,
  type ComputationResult,
  type Ed25519KeyPair,
  type JsonValue,
  type LogGenesis,
  type OperationCore,
  type SignedClaim,
  type SignedOperation,
  type TopicUpdate,
} from '@chronolog/protocol'
import {
  casRef,
  ContentAddressedStore,
  MemoryBytesStore,
  parseCasRef,
  putDerivationNode,
  putPackageDag,
  putTreeDag,
  type BytesStore,
} from '@chronolog/records'
import {
  createReplayCheckpoint,
  createReplaySteps,
  putReplayHistory,
  putReplayState,
  QuickJsSandbox,
  readReplayState,
  replayStepProof,
  REPLAY_STEP_FORMAT,
  REPLAY_STEPS_FORMAT,
  resolveHistoryInclusion,
  seedStandardModules,
  stepsMerkleRoot,
  TopicKernel,
  verifyReplayStep,
  type KernelOperationInput,
  type ReplayStepLeaf,
} from '@chronolog/materializer'
import {
  createApplicationSession,
  createLogGenesis,
  createSigningIdentity,
  decodeRecord,
  encodeRecord,
  inspectBranch,
  openApplicationDevice,
  type ApplicationDevice,
  type ApplicationSession,
  type CreatedLogGenesis,
} from '@chronolog/peer-session'
import {
  createBytesStoreCasMirrorStore,
  createCasMirrorClient,
  createCasMirrorHandler,
  encodeCasSubgraphBundle,
  type CasMirrorStore,
} from '@chronolog/peer-session/mirror'
import {
  generateSignalIdentity,
  SIGNAL_DOMAIN,
  SignalChannel,
  type SignalRoute,
} from '../../signals/src/index.js'

const CLEANUPS: Array<() => Promise<unknown>> = []
afterEach(async () => {
  for (const fn of CLEANUPS.splice(0).reverse()) {
    try {
      await fn()
    } catch {
      /* best-effort cleanup */
    }
  }
})

function trackSession(session: ApplicationSession): ApplicationSession {
  CLEANUPS.push(() => session.close())
  return session
}

function trackKernel(kernel: TopicKernel): TopicKernel {
  CLEANUPS.push(async () => { kernel.dispose() })
  return kernel
}

async function openChildDevice(parent: ApplicationDevice, store = new MemoryBytesStore()): Promise<ApplicationDevice> {
  return openApplicationDevice({
    store,
    create: true,
    managedSigner: parent.identity,
    managedWrapKey: parent.wrapKey,
    ...(parent.pqWrapKey === undefined ? {} : { managedPqWrapKey: parent.pqWrapKey }),
  })
}

async function openDeviceSession(
  created: Pick<CreatedLogGenesis, 'genesisBytes' | 'casNodes' | 'epoch0Key'>,
  device: ApplicationDevice,
  extra: Parameters<typeof createApplicationSession>[0] extends infer O
    ? Omit<O, 'device' | 'genesis' | 'casNodes'>
    : never = {},
): Promise<ApplicationSession> {
  const childDev = await openChildDevice(device)
  const session = await createApplicationSession({
    device: childDev,
    genesis: created.genesisBytes,
    casNodes: created.casNodes,
    ...(created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) }),
    ...extra,
  })
  return trackSession(session)
}

async function startHttpServer(handler: (req: Request) => Promise<Response>) {
  const server = createServer((req, res) => {
    void (async () => {
      const chunks: Uint8Array[] = []
      for await (const chunk of req) chunks.push(chunk as Uint8Array)
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined
      const host = req.headers.host ?? '127.0.0.1'
      const url = `http://${host}${req.url ?? '/'}`
      const headers = new Headers()
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v)
      }
      const webReq = new Request(url, {
        method: req.method ?? 'GET',
        headers,
        ...(body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body } : {}),
      })
      const webRes = await handler(webReq)
      res.statusCode = webRes.status
      webRes.headers.forEach((value, key) => res.setHeader(key, value))
      res.end(new Uint8Array(await webRes.arrayBuffer()))
    })()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address() as { port: number }
  const close = () => new Promise<void>(resolve => server.close(() => resolve()))
  CLEANUPS.push(close)
  return { baseUrl: `http://127.0.0.1:${addr.port}`, close }
}

const LEDGER_MOD = `
export default {
  reduce(state, tx, ctx) {
    const cur = state && typeof state === 'object' ? state : { entries: [] };
    if (!ctx.can('writer')) return { ok: false, code: 'writer_required' };
    if (tx.payload && tx.payload.fail) return { ok: false, code: 'nested_fail' };
    const subject = tx.payload && tx.payload.subject ? tx.payload.subject : tx.author;
    return {
      ok: true,
      state: {
        entries: [
          ...cur.entries,
          {
            val: tx.payload.val,
            canWriter: ctx.can('writer', subject),
            canVip: ctx.can('scope:vip', subject),
          },
        ],
      },
      events: [{ topic: 'ledger.entry', payload: { val: tx.payload.val } }],
    };
  },
  query(state) { return state; },
};
`

const COUNTER_MOD = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' ? state : { count: 0, values: [] };
    const delta = tx.payload && typeof tx.payload.delta === 'number' ? tx.payload.delta : 1;
    const tag = tx.payload && tx.payload.tag !== undefined ? tx.payload.tag : delta;
    return { ok: true, state: { count: cur.count + delta, values: [...cur.values, tag] } };
  },
  query(state) { return state; },
};
`

describe('Verification Island 6 — Nested historyInclusion & Branching', () => {
  it(
    'fast-check: deep nested historyInclusion (depth 6..12) fixes ctx.can to pre-inclusion state and rolls back atomically on partial failure',
    async () => {
      const sourceLog = new Uint8Array(32).fill(0x51)
      const sourceLogId = bytesToHex(sourceLog)

      await fc.assert(
        fc.asyncProperty(
          fc.integer({ min: 6, max: 12 }),
          fc.constantFrom<'revokeSelf' | 'grantVip' | 'none'>('revokeSelf', 'grantVip', 'none'),
          fc.boolean(),
          fc.integer({ min: 0, max: 11 }),
          async (depth, roleMutation, shouldFail, failSeed) => {
            const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
            const imports = await seedStandardModules(cas)
            const ledgerHash = await cas.put(utf8(LEDGER_MOD), [], 'public')
            const [owner, backupAdmin, importer] = await Promise.all([generateEd25519KeyPair(), generateEd25519KeyPair(), generateEd25519KeyPair()])
            const ownerPk = bytesToHex(owner.publicKeyBytes)
            const backupAdminPk = bytesToHex(backupAdmin.publicKeyBytes)
            const importerPk = bytesToHex(importer.publicKeyBytes)
            const memberSeed = (pk: string, administrator: boolean) => ({
              publicKey: pk,
              reader: true,
              writer: true,
              administrator,
              publisher: administrator,
            })
            const genesis: LogGenesis = {
              version: 1,
              privateLog: false,
              salt: new Uint8Array(16).fill(depth),
              limits: {
                maxMemoryBytes: 32 * 1024 * 1024,
                maxTopicStateBytes: 1_048_576,
                maxUpdatesPerOp: 64,
                maxFuel: 1_000_000,
              },
              initialTopics: {
                $reducers: {
                  runtime: { ...DEFAULT_RUNTIME_MANIFEST },
                  imports: { ...imports, ledger: casRef(ledgerHash) },
                  topics: {
                    $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
                    $branches: { module: 'chronolog/branches', export: 'registeredBranches' },
                    $seals: { module: 'chronolog/seals', export: 'monotonicSeals' },
                    ledger: { module: 'ledger' },
                  },
                },
                $admission: {
                  members: {
                    [ownerPk]: memberSeed(ownerPk, true),
                    [backupAdminPk]: memberSeed(backupAdminPk, true),
                    [importerPk]: memberSeed(importerPk, false),
                  },
                  logTargets: {
                    sources: [{ logId: sourceLogId, topics: ['ledger', '$admission'], importsOnly: true }],
                  },
                },
                $branches: { branches: {} },
                $seals: { reducers: {}, paths: {} },
                ledger: { entries: [] },
              },
            }

            const kernel = trackKernel(new TopicKernel({ genesis, cas }))
            let nonceCounter = 1
            const makeOp = async (opts: {
              readonly id: string
              readonly time: bigint
              readonly key: Ed25519KeyPair
              readonly target: Uint8Array
              readonly updates?: readonly TopicUpdate[]
              readonly historyRef?: string
            }) => {
              const core: OperationCore = {
                version: 1,
                logId: opts.target,
                author: opts.key.publicKeyBytes,
                authorTimestampMs: opts.time,
                operationId: opts.id,
                nonce: new Uint8Array(16).fill(nonceCounter++ & 0xff),
                visibility: 'public',
                updates: opts.updates ?? [],
                ...(opts.historyRef === undefined ? {} : { historyInclusion: { historyRef: opts.historyRef } }),
              }
              const signed = await signOperationCore(core, opts.key.privateKey)
              return { signed, core, opId: operationIdDigest(signed.coreBytes) }
            }

            // Bottom leaves (at deepest level): role mutation (t=1) followed by ledger write (t=2).
            const roleUpdate: TopicUpdate | null = roleMutation === 'revokeSelf'
              ? { topic: '$admission', input: { action: 'removeMember', publicKey: ownerPk } }
              : roleMutation === 'grantVip'
                ? {
                    topic: '$admission',
                    input: {
                      action: 'setMember',
                      member: { ...memberSeed(importerPk, false), scopes: ['vip'] },
                    },
                  }
                : null
            const leaves: Awaited<ReturnType<typeof makeOp>>[] = []
            if (roleUpdate !== null) {
              leaves.push(await makeOp({ id: 'role-change', time: 1n, key: owner, target: sourceLog, updates: [roleUpdate] }))
            }
            const innerSubject = roleMutation === 'revokeSelf' ? ownerPk : importerPk
            const innerWrite = await makeOp({
              id: 'inner-write',
              time: 2n,
              key: owner,
              target: sourceLog,
              updates: [{ topic: 'ledger', input: { val: 'inside', subject: innerSubject } }],
            })
            leaves.push(innerWrite)

            const failLevel = (failSeed % depth) + 1 // 1..depth (depth is innermost container)
            if (shouldFail && failLevel === depth) {
              leaves.push(await makeOp({
                id: 'fail-leaf',
                time: 3n,
                key: owner,
                target: sourceLog,
                updates: [{ topic: 'ledger', input: { fail: true } }],
              }))
            }

            let curRef = await putReplayHistory(cas, leaves, 'public')
            const containers: Awaited<ReturnType<typeof makeOp>>[] = []

            // Nest containers up to `depth - 1` outer wraps (total inclusion nesting = `depth`).
            for (let level = depth - 1; level >= 1; level--) {
              const container = await makeOp({
                id: `wrap-${level}`,
                time: BigInt(10 + (depth - level)),
                key: owner,
                target: sourceLog,
                historyRef: curRef,
              })
              containers.push(container)
              const levelEntries = [container]
              if (shouldFail && failLevel === level) {
                levelEntries.push(await makeOp({
                  id: `fail-at-${level}`,
                  time: BigInt(50 + level),
                  key: owner,
                  target: sourceLog,
                  updates: [{ topic: 'ledger', input: { fail: true } }],
                }))
              }
              curRef = await putReplayHistory(cas, levelEntries, 'public')
            }

            const resolved = await resolveHistoryInclusion(cas, { historyRef: curRef })
            expect(resolved.leaves.length).toBeGreaterThanOrEqual(shouldFail ? 2 : 1)

            const before = await makeOp({
              id: 'local-before',
              time: 5n,
              key: owner,
              target: kernel.logId,
              updates: [{ topic: 'ledger', input: { val: 'before' } }],
            })
            const outerInclusion = await makeOp({
              id: 'outer-inclusion',
              time: 100n,
              key: owner,
              target: kernel.logId,
              historyRef: curRef,
            })
            const after = await makeOp({
              id: 'local-after',
              time: 200n,
              key: roleMutation === 'revokeSelf' ? owner : importer,
              target: kernel.logId,
              updates: [{ topic: 'ledger', input: { val: 'after' } }],
            })

            const res = await kernel.materialize([after, outerInclusion, before])
            expect(res.outcomes.map(o => o.operationId)).toEqual(['local-before', 'outer-inclusion', 'local-after'])

            const entries = (kernel.topic('ledger') as {
              readonly entries: readonly { readonly val: string; readonly canWriter: boolean; readonly canVip: boolean }[]
            }).entries
            const admissionMembers = (kernel.topic('$admission') as {
              readonly members: Readonly<Record<string, Readonly<Record<string, JsonValue>>>>
            }).members

            if (shouldFail) {
              expect(res.outcomes[1]!.outcome).toBe('rejected')
              expect(res.outcomes[1]!.rejectionCode).toBe('nested_fail')
              expect(res.outcomes[1]!.events).toHaveLength(0)
              // Atomic rollback: neither `inner-write` nor `role-change` mutated state!
              expect(entries.map(e => e.val)).toEqual(['before', 'after'])
              expect(res.outcomes[2]!.outcome).toBe('accepted')
              // Membership/scopes remain untouched from pre-inclusion state.
              const allMembers = Object.values(admissionMembers)
                .flatMap(v => (v && typeof v === 'object' && 'publicKey' in v ? [v] : Object.values(v as Record<string, Record<string, JsonValue>>)))
              expect(allMembers.find(m => m.publicKey === ownerPk)?.administrator).toBe(true)
              expect(allMembers.find(m => m.publicKey === importerPk)?.scopes).toBeUndefined()
              for (const leaf of [...leaves, ...containers]) {
                expect(kernel.sourceConsumed(bytesToHex(leaf.opId))).toBe(false)
              }
            } else {
              expect(res.outcomes[1]!.outcome).toBe('accepted')
              const insideEntry = entries.find(e => e.val === 'inside')
              expect(insideEntry).toBeDefined()
              // ctx.can stays fixed to pre-inclusion state throughout the atomic transaction:
              // - even if `revokeSelf` removed owner earlier in the inclusion, `inside` still sees writer=true
              // - even if `grantVip` granted importer scope:vip earlier in the inclusion, `inside` still sees canVip=false
              expect(insideEntry!.canWriter).toBe(true)
              expect(insideEntry!.canVip).toBe(roleMutation === 'revokeSelf')
              expect(kernel.sourceConsumed(bytesToHex(innerWrite.opId))).toBe(true)
              for (const c of containers) {
                expect(kernel.sourceConsumed(bytesToHex(c.opId))).toBe(true)
              }

              if (roleMutation === 'revokeSelf') {
                expect(res.outcomes[2]!.outcome).toBe('rejected')
                expect(entries.map(e => e.val)).toEqual(['before', 'inside'])
              } else if (roleMutation === 'grantVip') {
                expect(res.outcomes[2]!.outcome).toBe('accepted')
                expect(entries.map(e => e.val)).toEqual(['before', 'inside', 'after'])
                expect(entries[2]!.canVip).toBe(true)
              } else {
                expect(res.outcomes[2]!.outcome).toBe('accepted')
                expect(entries.map(e => e.val)).toEqual(['before', 'inside', 'after'])
                expect(entries[2]!.canVip).toBe(false)
              }
            }
            kernel.dispose()
          },
        ),
        { seed: 20261130, numRuns: 10 },
      )
    },
    60_000,
  )

  it(
    'fast-check: applied-effect deduplication prevents double-application across raw follow, cherryPick (importedFrom), and nested historyInclusion',
    async () => {
      type DeliveryMethod = 'follow' | 'cherryPick' | 'includeFlat' | 'includeNested'
      const methodArb: fc.Arbitrary<DeliveryMethod> = fc.constantFrom('follow', 'cherryPick', 'includeFlat', 'includeNested')

      await fc.assert(
        fc.asyncProperty(fc.array(methodArb, { minLength: 4, maxLength: 8 }), async deliveryPlan => {
          const dev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
          const created = await createLogGenesis({
            creator: { publicKey: dev.identity.publicKey, wrapKey: dev.wrapKey.publicKey, reader: true, writer: true, administrator: true },
            privateLog: false,
            enableBranches: true,
            imports: { 'app/counter': COUNTER_MOD },
            topics: { counter: { module: 'app/counter', initialState: { count: 0, values: [] } } },
          })
          const parent = await openDeviceSession(created, dev)
          const branch = await parent.fork({ authorTimestampMs: 10n, label: 'source-branch' })
          const child = await openDeviceSession(branch, dev)

          const destBranch = await parent.fork({ authorTimestampMs: 40n, label: 'dest-branch' })
          const dest = await openDeviceSession(destBranch, dev)
          // Allow raw follow AND imports/inclusions from child.logId before op1/op2 timestamps (50n, 60n).
          await (await dest.setLogTargets({ sources: [{ logId: child.logId, topics: ['counter'] }] }, { authorTimestampMs: 45n })).materialized()

          const op1 = await child.submit({ authorTimestampMs: 50n, updates: [{ topic: 'counter', input: { delta: 3, tag: 'op1' } }], awaitMaterialized: true })
          const op2 = await child.submit({ authorTimestampMs: 60n, updates: [{ topic: 'counter', input: { delta: 5, tag: 'op2' } }], awaitMaterialized: true })
          expect((await op1.materialized()).outcome).toBe('accepted')
          expect((await op2.materialized()).outcome).toBe('accepted')

          const exportedOps = await child.exportBranchOperations()
          expect(exportedOps).toHaveLength(2)
          const flatExport = await child.exportBranchHistory()

          // Construct a 3-level nested historyInclusion signed by child's logId wrapping op1 & op2.
          const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
          await cas.putManyVerified(flatExport.casNodes)
          const innerCore: OperationCore = {
            version: 1,
            logId: hexToBytes(child.logId),
            author: hexToBytes(dev.identity.publicKey),
            authorTimestampMs: 65n,
            operationId: 'nested-wrap-1',
            nonce: new Uint8Array(16).fill(0x21),
            visibility: 'public',
            updates: [],
            historyInclusion: { historyRef: flatExport.historyRef },
          }
          const innerSigned = await signOperationCore(innerCore, dev.identity.privateKey)
          const innerRef = await putReplayHistory(cas, [{ signed: innerSigned }], 'public')
          const outerCore: OperationCore = {
            version: 1,
            logId: hexToBytes(child.logId),
            author: hexToBytes(dev.identity.publicKey),
            authorTimestampMs: 66n,
            operationId: 'nested-wrap-2',
            nonce: new Uint8Array(16).fill(0x22),
            visibility: 'public',
            updates: [],
            historyInclusion: { historyRef: innerRef },
          }
          const outerSigned = await signOperationCore(outerCore, dev.identity.privateKey)
          const nestedRef = await putReplayHistory(cas, [{ signed: outerSigned }], 'public')
          const nestedNodes = (await cas.collectSubgraph([parseCasRef(nestedRef)], { allowedPartition: 'public' }))
            .map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const }))

          await dest.mergeFacts({ casNodes: [...flatExport.casNodes, ...nestedNodes], publicOps: [], encryptedEnvelopes: [], evidence: [], retentions: [] })

          const priorPicks: Array<{ readonly id: string }> = []
          let appliedViaFollow = false
          let appliedViaImport = false
          let timeMs = 70n
          let seq = 0
          for (const method of deliveryPlan) {
            timeMs += 10n
            seq += 1
            if (method === 'follow') {
              await dest.followOperations(exportedOps)
              appliedViaFollow = true
              // op1 (50n) and op2 (60n) precede all dest imports (>= 80n) in canonical order,
              // so op1/op2 are accepted and every previously-accepted cherryPick deterministically flips to branch:already_imported!
              expect(await dest.opOutcome(op1.id)).toBe('accepted')
              for (const pick of priorPicks) {
                expect(await dest.opOutcome(pick.id)).toBe('rejected')
                expect((await dest.inspectOperation(pick.id)).materialized?.rejectionCode).toBe('branch:already_imported')
              }
            } else if (method === 'cherryPick') {
              for (let i = 0; i < exportedOps.length; i++) {
                const picked = await dest.cherryPick(exportedOps[i]!, {
                  operationId: `pick-${seq}-${i}`,
                  authorTimestampMs: timeMs + BigInt(i),
                })
                const outcome = await picked.materialized()
                if (appliedViaFollow || appliedViaImport) {
                  expect(outcome.outcome).toBe('rejected')
                  expect(outcome.rejectionCode).toBe('branch:already_imported')
                } else {
                  expect(outcome.outcome).toBe('accepted')
                  priorPicks.push({ id: picked.id })
                }
              }
              appliedViaImport = true
            } else if (method === 'includeFlat') {
              const inc = await dest.includeHistory(
                { historyRef: flatExport.historyRef },
                { operationId: `inc-flat-${seq}`, authorTimestampMs: timeMs },
              )
              expect((await inc.materialized()).outcome).toBe('accepted')
              appliedViaImport = true
            } else {
              const inc = await dest.includeHistory(
                { historyRef: nestedRef },
                { operationId: `inc-nested-${seq}`, authorTimestampMs: timeMs },
              )
              expect((await inc.materialized()).outcome).toBe('accepted')
              appliedViaImport = true
            }
            // Regardless of arrival order or duplicate deliveries, each original op applies AT MOST ONCE!
            expect(dest.topic('counter')).toEqual({ count: 8, values: ['op1', 'op2'] })
          }

          // Also verify the reverse canonical direction: an earlier includeHistory (t=500n) followed by
          // raw followOperations of a source op stamped later (t=600n) rejects the raw follow as branch:already_imported!
          const lateClockOp = await child.submit({
            authorTimestampMs: 600n,
            updates: [{ topic: 'counter', input: { delta: 10, tag: 'op3' } }],
            awaitMaterialized: true,
          })
          expect((await lateClockOp.materialized()).outcome).toBe('accepted')
          const lateExport = await child.exportBranchHistory({ opIds: [lateClockOp.id] })
          await dest.mergeFacts({ casNodes: lateExport.casNodes, publicOps: [], encryptedEnvelopes: [], evidence: [], retentions: [] })
          const earlyInclude = await dest.includeHistory(
            { historyRef: lateExport.historyRef },
            { operationId: 'early-include-op3', authorTimestampMs: 500n },
          )
          expect((await earlyInclude.materialized()).outcome).toBe('accepted')
          await dest.followOperations(await child.exportBranchOperations({ opIds: [lateClockOp.id] }))
          expect(await dest.opOutcome(lateClockOp.id)).toBe('rejected')
          expect((await dest.inspectOperation(lateClockOp.id)).materialized?.rejectionCode).toBe('branch:already_imported')
          expect(dest.topic('counter')).toEqual({ count: 18, values: ['op1', 'op2', 'op3'] })

          // Cold replica converges identically.
          const cold = await openDeviceSession(destBranch, dev)
          await cold.mergeFacts(await dest.exportFacts())
          expect(cold.revision().digest).toBe(dest.revision().digest)
          expect(cold.topic('counter')).toEqual({ count: 18, values: ['op1', 'op2', 'op3'] })

          await Promise.all([cold.close(), dest.close(), child.close(), parent.close()])
        }),
        { seed: 20261130, numRuns: 8 },
      )
    },
    60_000,
  )

  it('enforces private branch contentScopes / sealedKeyScopes isolation across epoch removals and new child members', async () => {
    const [ownerDev, peerADev, strangerDev] = await Promise.all([
      openApplicationDevice({ store: new MemoryBytesStore(), create: true }),
      openApplicationDevice({ store: new MemoryBytesStore(), create: true }),
      openApplicationDevice({ store: new MemoryBytesStore(), create: true }),
    ])

    const created = await createLogGenesis({
      creator: {
        publicKey: ownerDev.identity.publicKey,
        wrapKey: ownerDev.wrapKey.publicKey,
        pqWrapKey: ownerDev.pqWrapKey!.publicKey,
        reader: true,
        writer: true,
        administrator: true,
        publisher: true,
      },
      members: [
        {
          publicKey: peerADev.identity.publicKey,
          wrapKey: peerADev.wrapKey.publicKey,
          pqWrapKey: peerADev.pqWrapKey!.publicKey,
          reader: true,
          writer: true,
        },
      ],
      privateLog: true,
      enableBranches: true,
      imports: {
        'app/refs': 'export default { reduce(_state, tx) { return { ok: true, state: tx.payload }; }, query(s) { return s; } };',
      },
      topics: { refs: { module: 'app/refs', initialState: null } },
    })

    const parent = await openDeviceSession(created, ownerDev)
    // Epoch 0: both owner and peerA hold epoch 0.
    await (await parent.rotateEpoch({ newEpochKey: created.epoch0Key!, authorTimestampMs: 10n })).operation.materialized()
    const bytes0 = utf8('Parent epoch-0 secret attachment')
    const blobEpoch0 = await parent.content.put(bytes0)

    // Remove peerA with forward-secret epoch rotation -> epoch 1 belongs ONLY to owner.
    const removal = await parent.removeMember(peerADev.identity.publicKey, { rotateEpoch: true, authorTimestampMs: 20n })
    expect((await removal.materialized()).outcome).toBe('accepted')
    expect(parent.currentEpoch()).toBe(1)

    const bytes1 = utf8('Parent epoch-1 post-removal secret')
    const blobEpoch1 = await parent.content.put(bytes1)
    await (await parent.submit({
      authorTimestampMs: 30n,
      awaitMaterialized: true,
      updates: [{ topic: 'refs', input: { blobEpoch0: { ...blobEpoch0 }, blobEpoch1: { ...blobEpoch1 } } }],
    })).materialized()

    const branch = await parent.fork({ authorTimestampMs: 40n })
    expect(inspectBranch(branch.genesisBytes).parentLogId).toBe(parent.logId)
    const branchMeta = branch.genesis.initialTopics.$branches as {
      readonly contentScopes?: Readonly<Record<string, string>>
      readonly sealedKeyScopes?: Readonly<Record<string, unknown>>
    }
    expect(branchMeta.contentScopes?.[parent.applicationId]).toBe(parent.logId)
    expect(branchMeta.sealedKeyScopes?.[parent.logId]).toBeDefined()

    const childOwner = await openDeviceSession(branch, ownerDev)
    await childOwner.initializeBranchKeys(branch.groupEpochKeys, { authorTimestampMs: 41n })

    // Original recipient reads inherited blobs with original AAD; relabeling fails authentication.
    expect(await childOwner.content.get(blobEpoch0)).toEqual(bytes0)
    expect(await childOwner.content.get(blobEpoch1)).toEqual(bytes1)
    await expect(childOwner.content.get({ ...blobEpoch0, applicationId: childOwner.applicationId }))
      .rejects.toThrow('CONTENT_MANIFEST_INVALID')

    const childBytes = utf8('Child-scoped attachment')
    const childBlob = await childOwner.content.put(childBytes)
    expect(childBlob.applicationId).toBe(childOwner.applicationId)

    // Admit peerA and stranger as full readers/writers/admins on child.
    await (await childOwner.admitMember({
      publicKey: peerADev.identity.publicKey,
      wrapKey: peerADev.wrapKey.publicKey,
      pqWrapKey: peerADev.pqWrapKey!.publicKey,
      reader: true,
      writer: true,
      administrator: true,
      authorTimestampMs: 50n,
    })).materialized()
    await (await childOwner.admitMember({
      publicKey: strangerDev.identity.publicKey,
      wrapKey: strangerDev.wrapKey.publicKey,
      pqWrapKey: strangerDev.pqWrapKey!.publicKey,
      reader: true,
      writer: true,
      administrator: true,
      authorTimestampMs: 60n,
    })).materialized()

    const childFacts = await childOwner.exportFacts()
    const peerAChild = await openDeviceSession({ genesisBytes: branch.genesisBytes, casNodes: branch.casNodes }, peerADev)
    await peerAChild.mergeFacts(childFacts)
    const strangerChild = await openDeviceSession({ genesisBytes: branch.genesisBytes, casNodes: branch.casNodes }, strangerDev)
    await strangerChild.mergeFacts(childFacts)

    // Stranger holds child epoch 0, reads childBlob, but CANNOT read ANY parent-scoped blob!
    expect(strangerChild.hasEpochKey(0)).toBe(true)
    expect(await strangerChild.content.get(childBlob)).toEqual(childBytes)
    await expect(strangerChild.content.get(blobEpoch0)).rejects.toThrow('CONTENT_KEY_MISSING')
    await expect(strangerChild.content.get(blobEpoch1)).rejects.toThrow('CONTENT_KEY_MISSING')

    // peerA was an original epoch-0 parent recipient (so reads blobEpoch0 + childBlob),
    // but CANNOT read blobEpoch1 (never held parent epoch 1)!
    expect(await peerAChild.content.get(blobEpoch0)).toEqual(bytes0)
    expect(await peerAChild.content.get(childBlob)).toEqual(childBytes)
    await expect(peerAChild.content.get(blobEpoch1)).rejects.toThrow('CONTENT_KEY_MISSING')

    // Parent cannot read child-scoped blobs either.
    await parent.cas.putManyVerified(
      await childOwner.cas.collectSubgraph([childBlob.id], { allowedPartition: 'public' }),
    )
    await expect(parent.content.get(childBlob)).rejects.toThrow('CONTENT_SCOPE_INVALID')
  })
})

describe('Verification Island 7 — CAS Mirrors & Fact-Packs', () => {
  it(
    'fast-check: CAS mirror handler, client, and session reject adversarial corrupt CAS bytes fail-closed',
    async () => {
      const localCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const pkg = await putPackageDag(
        localCas,
        {
          name: 'demo/verified',
          files: {
            'index.js': 'import { v } from "./sub.js"; export default { query() { return v; } };',
            'sub.js': 'export const v = 777;',
          },
          exports: { '.': 'index.js' },
        },
        'public',
      )
      const pkgNodes = await localCas.collectSubgraph([pkg.hash], { allowedPartition: 'public' })
      const tree = await putTreeDag(localCas, { 'index.html': '<h1>Verified</h1>' }, 'public')
      const treeNodes = await localCas.collectSubgraph([tree.hash], { allowedPartition: 'public' })
      const allNodes = [...pkgNodes, ...treeNodes]
      const leafNode = pkgNodes.find(n => n.hash !== pkg.hash)!

      type CorruptMode = 'flipBit' | 'truncate' | 'appendGarbage' | 'swapNode'
      const corruptBytes = (bytes: Uint8Array, mode: CorruptMode, offsetSeed: number, alt: Uint8Array): Uint8Array => {
        if (mode === 'swapNode') return alt.slice()
        if (mode === 'truncate') return bytes.subarray(0, Math.max(0, bytes.byteLength - 1))
        if (mode === 'appendGarbage') {
          const out = new Uint8Array(bytes.byteLength + 1)
          out.set(bytes, 0)
          out[bytes.byteLength] = 0xff
          return out
        }
        const out = bytes.slice()
        const idx = offsetSeed % out.byteLength
        out[idx] = (out[idx]! ^ 0x01) & 0xff
        return out
      }

      // Start an honest mirror server for fallback tests.
      const honestStore = createBytesStoreCasMirrorStore(new MemoryBytesStore())
      for (const n of allNodes) await honestStore.putNode!(n.hash, n.bytes)
      const honestHandler = createCasMirrorHandler({ store: honestStore, allowWrites: true, isServableTree: () => true })
      const honestSrv = await startHttpServer(honestHandler)

      await fc.assert(
        fc.asyncProperty(
          fc.constantFrom<CorruptMode>('flipBit', 'truncate', 'appendGarbage', 'swapNode'),
          fc.integer({ min: 0, max: 1000 }),
          async (mode, offsetSeed) => {
            const poisoned = corruptBytes(leafNode.bytes, mode, offsetSeed, pkgNodes[0]!.bytes)

            // 1. Handler with corrupt store rejects GET /cas, GET ?subgraph=1, GET /trees, and corrupt PUT/POST!
            const rawBacking = new Map<string, Uint8Array>(allNodes.map(n => [n.hash, n.bytes]))
            rawBacking.set(leafNode.hash, poisoned)
            const corruptBackingStore: CasMirrorStore = {
              getNode: async h => rawBacking.get(h) ?? null,
              hasNode: async h => rawBacking.has(h),
              putNode: async (h, b) => { rawBacking.set(h, b) },
            }
            const strictHandler = createCasMirrorHandler({ store: corruptBackingStore, allowWrites: true, isServableTree: () => true })

            const getSingle = await strictHandler(new Request(`https://mirror.test/cas/sha256-${leafNode.hash}`))
            expect(getSingle.status).toBe(503)
            expect(await getSingle.json()).toMatchObject({ error: 'integrity_mismatch' })

            const getSub = await strictHandler(new Request(`https://mirror.test/cas/sha256-${pkg.hash}?subgraph=1`))
            expect(getSub.status).toBe(503)
            expect(await getSub.json()).toMatchObject({ error: 'integrity_mismatch' })

            // Corrupt tree root also fails closed with 503.
            const poisonedTree = corruptBytes(treeNodes[0]!.bytes, mode, offsetSeed, leafNode.bytes)
            rawBacking.set(tree.hash, poisonedTree)
            const getTree = await strictHandler(new Request(`https://mirror.test/trees/sha256-${tree.hash}/index.html`))
            expect(getTree.status).toBe(503)

            // Corrupt PUT & POST /cas/batch are rejected with 400 and never overwrite honest entries.
            const putCorrupt = await honestHandler(new Request(`https://mirror.test/cas/sha256-${leafNode.hash}`, {
              method: 'PUT',
              body: poisoned.slice(),
            }))
            expect(putCorrupt.status).toBe(400)
            const batchCorrupt = await honestHandler(new Request('https://mirror.test/cas/batch', {
              method: 'POST',
              body: encodeCasSubgraphBundle(pkg.hash, [{ hash: leafNode.hash, bytes: poisoned }]).slice(),
            }))
            expect(batchCorrupt.status).toBe(400)

            // 2. Client rejects corrupt bytes on single fetch, subgraph bundle, and fallback BFS!
            const lyingFetch: typeof fetch = async input => {
              const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
              if (u.includes('subgraph=1')) {
                const bundle = encodeCasSubgraphBundle(pkg.hash, [
                  { hash: pkg.hash, bytes: pkgNodes[0]!.bytes },
                  { hash: leafNode.hash, bytes: poisoned },
                ])
                return new Response(bundle.slice(), {
                  status: 200,
                  headers: { 'Content-Type': 'application/vnd.chronolog.cas-subgraph+cbor' },
                })
              }
              return new Response(poisoned.slice(), {
                status: 200,
                headers: { 'Content-Type': 'application/octet-stream' },
              })
            }
            const lyingClient = createCasMirrorClient('https://lying-mirror.test', { fetch: lyingFetch })
            expect(await lyingClient.fetchNode(leafNode.hash)).toBeNull()
            const subNodes = await lyingClient.fetchSubgraph(pkg.hash)
            expect(subNodes.some(n => n.hash === leafNode.hash)).toBe(false)
          },
        ),
        { seed: 20261130, numRuns: 16 },
      )

      // 3. End-to-end ApplicationSession: poisoned mirror is rejected fail-closed; honest secondary mirror succeeds.
      const poisonedServer = await startHttpServer(async req => {
        const url = new URL(req.url)
        if (url.pathname.startsWith('/derivations/')) {
          return fetch(`${honestSrv.baseUrl}${url.pathname}${url.search}`)
        }
        if (url.pathname.startsWith('/cas/')) {
          if (url.searchParams.get('subgraph') === '1') {
            const badNodes = pkgNodes.map(n => ({
              hash: n.hash,
              bytes: n.bytes.map((b, i) => (i === 0 ? b ^ 0x55 : b)),
            }))
            return new Response(encodeCasSubgraphBundle(pkg.hash, badNodes).slice(), {
              status: 200,
              headers: { 'Content-Type': 'application/vnd.chronolog.cas-subgraph+cbor' },
            })
          }
          return new Response(new Uint8Array([1, 2, 3, 4]), { status: 200 })
        }
        return new Response(null, { status: 404 })
      })

      const builder = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
      const consumer = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
      const srcHash = await localCas.put(utf8('export const src = 1;'), [], 'public')
      const fnHash = await localCas.put(utf8('export default { derive() { throw new Error("NO_LOCAL_EXEC"); } }'), [], 'public')
      const drv = await putDerivationNode(localCas, {
        format: 'chronolog-drv/v2',
        profile: 'quickjs-inline',
        fn: casRef(fnHash),
        inputs: [{ name: 'src', ref: casRef(srcHash) }],
        params: {},
        limits: { maxMemoryBytes: 8 * 1024 * 1024, maxFuel: 100_000 },
        verifiable: true,
      }, 'public')
      const att = await signClaim(
        { kind: 'build', drvRef: drv.ref, outputRef: pkg.ref, runtime: 'chronolog-quickjs/v2' },
        builder.identity.publicKey,
        builder.identity.privateKey,
      )
      expect(await createCasMirrorClient(honestSrv.baseUrl).publishDerivationAttestation(att)).toBe(true)

      const gen = await createLogGenesis({
        creator: { publicKey: consumer.identity.publicKey, wrapKey: consumer.wrapKey.publicKey },
        privateLog: false,
        builders: { builders: [builder.identity.publicKey], threshold: 1 },
      })

      // Session pointing ONLY at poisoned mirror: refuses corrupt output and never caches pkg.hash!
      const sPoisonedOnly = await openDeviceSession(gen, consumer, { casMirrors: [poisonedServer.baseUrl] })
      await expect(sPoisonedOnly.evaluateDerivation(drv.ref)).rejects.toThrow()
      expect(sPoisonedOnly.cas.hasSync(pkg.hash, 'public')).toBe(false)

      // Session pointing at [poisonedServer, honestSrv]: skips corrupt nodes and pulls verified pkg from honestSrv!
      const sFallback = await openDeviceSession(gen, consumer, { casMirrors: [poisonedServer.baseUrl, honestSrv.baseUrl] })
      const evalRes = await sFallback.evaluateDerivation(drv.ref)
      expect(evalRes.fromCache).toBe(true)
      expect(evalRes.outputRef).toBe(pkg.ref)
      expect(sFallback.cas.hasSync(pkg.hash, 'public')).toBe(true)
    },
    60_000,
  )

  it(
    'fast-check: evicted fact-packs + late backdated op arriving after packing rematerialize identically to a fresh replica from genesis',
    async () => {
      const FOLD = { high: 16, keep: 4, checkpoint: 8, pack: 8 }
      const PACK_MOD = `
        export default {
          reduce(state, tx) {
            const s = state || { n: 0, log: [] };
            return { ok: true, state: { n: s.n + 1, log: [...s.log, tx.payload.v] } };
          },
          query(state) { return state || { n: 0, log: [] }; },
        };
      `
      const envKeyCount = async (store: BytesStore): Promise<number> =>
        (await store.keys!()).filter(k => k.includes('/enc-env/')).length
      const packKeyCount = async (store: BytesStore): Promise<number> =>
        (await store.keys!()).filter(k => k.startsWith('fact-pack/')).length

      await fc.assert(
        fc.asyncProperty(
          fc.constantFrom<'before-all' | 'inside-first-pack' | 'between-packs'>('before-all', 'inside-first-pack', 'between-packs'),
          fc.integer({ min: 20, max: 24 }),
          async (latePosition, opCount) => {
            const devA = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
            const devB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
            const created = await createLogGenesis({
              creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, reader: true, writer: true, administrator: true },
              members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, reader: true, writer: true }],
              privateLog: true,
              imports: { 'app/pack': PACK_MOD },
              topics: { pack: { module: 'app/pack', initialState: null } },
            })

            const storeA = new MemoryBytesStore()
            let sa = await createApplicationSession({
              device: await openChildDevice(devA, storeA),
              genesis: created.genesisBytes,
              casNodes: created.casNodes,
              epochKeys: new Map([[0, created.epoch0Key!]]),
              fold: FOLD,
            })
            CLEANUPS.push(() => sa.close())

            const sb = await openDeviceSession(created, devB)

            // Author `opCount` encrypted ops (20..24) with timestamps 1000, 1020, 1040, ...
            for (let i = 0; i < opCount; i++) {
              const op = await sa.submit({
                visibility: 'encrypted',
                updates: [{ topic: 'pack', input: { v: i } }],
                authorTimestampMs: BigInt(1_000 + i * 20),
              })
              expect((await op.materialized()).outcome).toBe('accepted')
            }

            // Settle all A ops on B and deliver receipts back to A so A can fold and pack them!
            await sb.mergeFacts(await sa.exportFacts())
            const held = sb.unreceiptedOpIdsByAuthor(devA.identity.publicKey, true)
            expect(held.length).toBe(opCount)
            const retentions = await sb.retainMany(held.map(opId => ({ opId })))
            await sa.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions, evidence: [] })

            // Write one post-retention op so the settled prefix folds & packs on flushMaterializedCache().
            const postOp = await sa.submit({
              visibility: 'encrypted',
              updates: [{ topic: 'pack', input: { v: 999 } }],
              authorTimestampMs: BigInt(1_000 + opCount * 20 + 20),
            })
            expect((await postOp.materialized()).outcome).toBe('accepted')
            await sa.flushMaterializedCache()

            // Verify fact packs were written and per-envelope keys were evicted!
            expect(await packKeyCount(storeA)).toBeGreaterThanOrEqual(2)
            expect(await envKeyCount(storeA)).toBeLessThan(opCount + 1)

            // Cold reopen `sa` from `storeA` (now running in packed mode!).
            await sa.close()
            sa = await createApplicationSession({
              device: await openChildDevice(devA, storeA),
              genesis: created.genesisBytes,
              casNodes: created.casNodes,
              epochKeys: new Map([[0, created.epoch0Key!]]),
              fold: FOLD,
            })
            CLEANUPS.push(() => sa.close())

            // Late backdated op authored by B sorting BEFORE or INSIDE packed history!
            const lateTs = latePosition === 'before-all'
              ? 500n
              : latePosition === 'inside-first-pack'
                ? 1_030n
                : 1_170n
            const lateOp = await sb.submit({
              visibility: 'encrypted',
              updates: [{ topic: 'pack', input: { v: -777 } }],
              authorTimestampMs: lateTs,
            })
            expect((await lateOp.materialized()).outcome).toBe('accepted')

            await sa.mergeFacts(await sb.exportFacts())
            await sa.flushMaterializedCache()

            // Build a fresh replica from genesis receiving all facts from both peers.
            const fresh = await openDeviceSession(created, devB)
            await fresh.mergeFacts(await sb.exportFacts())
            await fresh.mergeFacts(await sa.exportFacts())

            expect(sa.revision().stateRoot).toBe(fresh.revision().stateRoot)
            expect(sa.revision().historyDigest).toBe(fresh.revision().historyDigest)
            expect(sa.revision().digest).toBe(fresh.revision().digest)
            expect((await sa.query('pack')).value).toEqual((await fresh.query('pack')).value)

            // Verify the late op actually landed at its canonical sorted position!
            const q = (await sa.query('pack')).value as { readonly n: number; readonly log: readonly number[] }
            expect(q.n).toBe(opCount + 2)
            if (latePosition === 'before-all') expect(q.log[0]).toBe(-777)
            else if (latePosition === 'inside-first-pack') expect(q.log[2]).toBe(-777)
            else expect(q.log[9]).toBe(-777)
          },
        ),
        { seed: 20261130, numRuns: 4 },
      )
    },
    60_000,
  )
})

describe('Verification Island 8 — Bridge Descriptors, Omitted-Op Replay Proofs, End-to-End Signals & Epoch Op Budgets', () => {
  it('fast-check: vm-json-bridge Object.getOwnPropertyDescriptor matches deep-frozen eager JSON clones across lazy Proxy handles (>64 nodes)', async () => {
    const GOPD_PROBE_REDUCER = `
      function snapshotDesc(d) {
        if (d === undefined) return null;
        return {
          writable: d.writable,
          enumerable: d.enumerable,
          configurable: d.configurable,
          json: JSON.stringify(d.value),
        };
      }

      export default {
        reduce(state, tx) {
          const keys = tx.payload.keys;

          // 1. Pre-fill single-key getOwnPropertyDescriptor on >64 / >256 node lazy objects:
          //    value/writable/enumerable/missing MUST match eager deep-frozen JSON identically.
          //    (Documented VM view rule: pre-fill single-key lookup on lazy object reports configurable: true.)
          //    IMPORTANT: Do NOT call JSON.stringify(state) before this step, or ownKeys fills the lazy Proxy!
          const preRoot = [];
          const preBig = [];
          for (let i = 0; i < Math.min(2, keys.length); i++) {
            const k = keys[i];
            const dView = Object.getOwnPropertyDescriptor(state, k);
            const dBigView = Object.getOwnPropertyDescriptor(state.big, k);
            preRoot.push({ k, view: snapshotDesc(dView), sameIdentity: dView ? dView.value === state[k] : true });
            preBig.push({ k, view: snapshotDesc(dBigView), sameIdentity: dBigView ? dBigView.value === state.big[k] : true });
          }

          // Missing, symbol, and prototype properties on unfilled lazy Proxy handles:
          const missingView = Object.getOwnPropertyDescriptor(state, '__absent__');
          const missingBig = Object.getOwnPropertyDescriptor(state.big, '__absent__');
          const protoView = Object.getOwnPropertyDescriptor(state, 'toString');
          const symView = Object.getOwnPropertyDescriptor(state, Symbol.toStringTag);

          // 2. Lazy array (>64 elements): getOwnPropertyDescriptor triggers fill and matches eager clone 100%!
          const arrIdx0View = Object.getOwnPropertyDescriptor(state.arr, '0');
          const arrLenView = Object.getOwnPropertyDescriptor(state.arr, 'length');

          // 3. Trigger whole-object fill via Object.keys(state) & Object.keys(state.big) and verify
          //    EXACT descriptor equality (including configurable === false) for EVERY inspected key!
          Object.keys(state);
          Object.keys(state.big);
          const postRoot = [];
          const postBig = [];
          for (const k of [...keys, '__absent__']) {
            postRoot.push({
              k,
              view: snapshotDesc(Object.getOwnPropertyDescriptor(state, k)),
            });
            postBig.push({
              k,
              view: snapshotDesc(Object.getOwnPropertyDescriptor(state.big, k)),
            });
          }

          return {
            ok: true,
            state: {
              preRoot,
              preBig,
              missing: [missingView === undefined, missingBig === undefined, protoView === undefined, symView === undefined],
              arrIdx0: snapshotDesc(arrIdx0View),
              arrLen: snapshotDesc(arrLenView),
              postRoot,
              postBig,
            },
          };
        },
      };
    `
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const modHash = await cas.put(utf8(GOPD_PROBE_REDUCER), [], 'public')
    const imports = { 'probe/gopd': `cas:sha256-${modHash}` }
    const sandbox = new QuickJsSandbox({ nativeJets: 'off' })
    CLEANUPS.push(async () => { sandbox.dispose() })

    const leafArb = fc.oneof(fc.constant(null), fc.boolean(), fc.integer({ min: -500, max: 500 }), fc.string({ maxLength: 16 }))
    // Generate >64 top-level keys on `state` AND >64 nested keys on `state.big` AND >64 elements on `state.arr`
    // (covering both 65..256 and >256 node thresholds!).
    const stateArb = fc.tuple(
      fc.integer({ min: 70, max: 280 }),
      fc.array(leafArb, { minLength: 68, maxLength: 80 }),
      fc.array(leafArb, { minLength: 3, maxLength: 5 }),
    ).map(([count, arr, vals]) => {
      const root: Record<string, JsonValue> = {}
      const big: Record<string, JsonValue> = {}
      for (let i = 0; i < count; i++) {
        const k = `k${String(i).padStart(3, '0')}`
        const v = vals[i % vals.length]!
        root[k] = i % 2 === 0 ? v : { a: v, b: i }
        big[k] = { idx: i, val: v }
      }
      root.big = big
      root.arr = arr
      return root
    })

    const deepFreeze = <T>(v: T): T => {
      if (v === null || typeof v !== 'object') return v
      Object.freeze(v)
      if (Array.isArray(v)) {
        for (const item of v) deepFreeze(item)
      } else {
        for (const k of Object.keys(v)) deepFreeze((v as Record<string, unknown>)[k])
      }
      return v
    }
    const hostDesc = (obj: object, k: string | number) => {
      const d = Object.getOwnPropertyDescriptor(obj, k)
      return d === undefined
        ? null
        : { writable: d.writable, enumerable: d.enumerable, configurable: d.configurable, json: JSON.stringify(d.value) }
    }

    await fc.assert(
      fc.asyncProperty(stateArb, async state => {
        const clone = deepFreeze(JSON.parse(JSON.stringify(state)) as Record<string, JsonValue>)
        const probeKeys = ['k000', 'k001', 'k042', 'k069', 'big', 'arr']
        const res = await sandbox.invoke({
          imports,
          builtins: {},
          moduleSpecifier: 'probe/gopd',
          exportName: 'default',
          method: 'reduce',
          logId: '0'.repeat(64),
          state,
          payload: { keys: probeKeys },
          tx: { opId: '1'.repeat(64), author: '2'.repeat(64), authorTimestampMs: 1_000, operationId: 'gopd', visibility: 'public' },
          executionState: null,
          publicOnly: true,
          topics: { probe: state },
          cas,
          casPartition: 'public',
          readOnly: false,
          maxMemoryBytes: 32 * 1024 * 1024,
          maxFuel: 2_000_000,
        })
        if (!res.ok) throw new Error(`GOPD_FAILED:${res.code}`)
        const out = (res.value as {
          ok: boolean
          state: {
            preRoot: { k: string; view: Record<string, JsonValue> | null; sameIdentity: boolean }[]
            preBig: { k: string; view: Record<string, JsonValue> | null; sameIdentity: boolean }[]
            missing: boolean[]
            arrIdx0: Record<string, JsonValue> | null
            arrLen: Record<string, JsonValue> | null
            postRoot: { k: string; view: Record<string, JsonValue> | null }[]
            postBig: { k: string; view: Record<string, JsonValue> | null }[]
          }
        }).state

        expect(out.missing).toEqual([true, true, true, true])
        expect(out.arrIdx0).toEqual(hostDesc(clone.arr as readonly JsonValue[], '0'))
        expect(out.arrLen).toEqual(hostDesc(clone.arr as readonly JsonValue[], 'length'))

        // Pre-fill descriptors match value, writable, enumerable, identity (configurable is true before fill per vm-json-bridge).
        for (const item of out.preRoot) {
          const expected = hostDesc(clone, item.k)
          expect(item.sameIdentity).toBe(true)
          expect(item.view).not.toBeNull()
          expect(expected).not.toBeNull()
          expect(item.view!.writable).toBe(expected!.writable)
          expect(item.view!.enumerable).toBe(expected!.enumerable)
          expect(item.view!.json).toBe(expected!.json)
          expect(item.view!.configurable).toBe(true)
        }
        for (const item of out.preBig) {
          const expected = hostDesc(clone.big as Record<string, JsonValue>, item.k)
          expect(item.sameIdentity).toBe(true)
          expect(item.view).not.toBeNull()
          expect(expected).not.toBeNull()
          expect(item.view!.writable).toBe(expected!.writable)
          expect(item.view!.enumerable).toBe(expected!.enumerable)
          expect(item.view!.json).toBe(expected!.json)
          expect(item.view!.configurable).toBe(true)
        }

        // Post-fill descriptors match eager deep-frozen JSON clones 100% including configurable === false!
        for (const item of out.postRoot) {
          expect(item.view).toEqual(hostDesc(clone, item.k))
        }
        for (const item of out.postBig) {
          expect(item.view).toEqual(hostDesc(clone.big as Record<string, JsonValue>, item.k))
        }
      }),
      { seed: 20261130, numRuns: 20 },
    )
  }, 30_000)

  it(
    'fast-check: replay-steps catches omitted-op chunk mutations via verifyReplayStep and settles them on-log in $builders',
    async () => {
      const COUNTER_SIMPLE = 'export default { reduce(state, tx) { return { ok: true, state: (state || 0) + tx.payload }; } };'

      await fc.assert(
        fc.asyncProperty(
          fc.integer({ min: 7, max: 11 }),
          fc.constantFrom(2, 3),
          fc.integer({ min: 0, max: 100 }),
          async (totalOps, every, stepPick) => {
            const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
            const source = await cas.put(utf8(COUNTER_SIMPLE), [], 'public')
            const genesis: LogGenesis = {
              version: 1,
              privateLog: false,
              salt: new Uint8Array(16).fill(totalOps),
              limits: { maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 500_000, maxTopicStateBytes: 262_144, maxUpdatesPerOp: 32 },
              initialTopics: {
                $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { counter: casRef(source) }, topics: { counter: { module: 'counter' } } },
                counter: 0,
              },
            }
            const key = await generateEd25519KeyPair()
            const signed = new Map<string, SignedOperation>()
            const ops: KernelOperationInput[] = []
            for (let n = 1; n <= totalOps; n++) {
              const core: OperationCore = {
                version: 1,
                logId: genesisLogId(genesis),
                author: key.publicKeyBytes,
                operationId: `inc-${n}`,
                authorTimestampMs: BigInt(n * 10),
                nonce: new Uint8Array(16).fill(n),
                visibility: 'public',
                updates: [{ topic: 'counter', input: n }],
              }
              const s = await signOperationCore(core, key.privateKey)
              const opId = operationIdDigest(core)
              signed.set(bytesToHex(opId), s)
              ops.push({ core, opId })
            }
            const checkpoint = await createReplayCheckpoint({
              genesis,
              cas,
              inputs: ops,
              signedOperation: async id => signed.get(id) ?? null,
            })
            const honest = await createReplaySteps({ cas, derivation: checkpoint.derivation, every })
            // Choose an interior step `badStep` (1 .. honest.leaves.length - 2) so `cur.count` at the last
            // step doesn't immediately trigger `op_count_mismatch` on `badStep`; omitting index 0 leaves `cur.last > skipped`.
            const interiorCount = Math.max(1, honest.leaves.length - 2)
            const badStep = (stepPick % interiorCount) + 1

            // Build forged ReplayStepsRecord where chunk `badStep` omits its first op (`idx 0`)
            // while computing `stateRoot` honestly from the reduced chunk!
            const leaves: string[] = [honest.leaves[0]!]
            const readLeaf = async (ref: string) => decodeRecord<ReplayStepLeaf>((await cas.get(parseCasRef(ref)))!.bytes)
            let state = await readReplayState(cas, (await readLeaf(honest.leaves[0]!)).state)
            let count = 0
            let omittedOpId = ''
            for (let i = 1; i < honest.leaves.length; i++) {
              let chunk = ops.slice((i - 1) * every, i * every)
              if (i === badStep) {
                omittedOpId = bytesToHex(chunk[0]!.opId)
                chunk = chunk.slice(1)
              }
              const chunkSigned = new Map(chunk.map(e => [bytesToHex(e.opId), signed.get(bytesToHex(e.opId))!]))
              state = (await createReplayCheckpoint({
                genesis,
                cas,
                inputs: chunk,
                signedOperation: async id => chunkSigned.get(id) ?? null,
                stateBase: { cache: state, verification: 'admitted' },
              })).cache
              count += chunk.length
              const last = chunk[chunk.length - 1]!
              const leaf = {
                format: REPLAY_STEP_FORMAT,
                index: i,
                count,
                last: [last.core.authorTimestampMs.toString(), bytesToHex(last.core.author), bytesToHex(last.opId)],
                stateRoot: state.stateRoot,
                state: await putReplayState(cas, genesis, state, 'state', 'public'),
                chunk: await putReplayHistory(cas, chunk.map(e => ({ signed: signed.get(bytesToHex(e.opId))! })), 'public'),
              }
              leaves.push(casRef(await cas.put(encodeRecord(leaf), [parseCasRef(leaf.state), parseCasRef(leaf.chunk)], 'public')))
            }
            const output = decodeRecord<Record<string, unknown>>((await cas.get(parseCasRef(checkpoint.derivation.outputRef)))!.bytes)
            const forgedOutputRef = casRef(await cas.put(encodeRecord({ ...output, stateRoot: state.stateRoot }), [], 'public'))
            const hashes = leaves.map(r => parseCasRef(r))
            const listRef = casRef(await cas.put(encodeRecord({ format: 'chronolog-replay-step-list/v1', leaves }), hashes, 'public'))
            const forgedStepsRef = casRef(await cas.put(encodeRecord({
              format: REPLAY_STEPS_FORMAT,
              drvRef: checkpoint.derivation.drvRef,
              outputRef: forgedOutputRef,
              every,
              n: leaves.length,
              root: stepsMerkleRoot(hashes),
              leaves: listRef,
            }), [parseCasRef(checkpoint.derivation.drvRef), parseCasRef(listRef)], 'public'))
            const forgedClaim: ComputationResult = { ...checkpoint.derivation, outputRef: forgedOutputRef }

            const proof = await replayStepProof(cas, forgedStepsRef, badStep)
            // Without `omitted`, step `badStep` looks locally consistent with its reduced chunk:
            expect((await verifyReplayStep({ cas, derivation: forgedClaim, proof })).status).toBe('step-valid')
            // With `omitted: omittedOpId`, verifyReplayStep catches the skipped op!
            expect(await verifyReplayStep({
              cas,
              derivation: forgedClaim,
              proof: { ...proof, omitted: omittedOpId },
            })).toEqual({ status: 'step-invalid', reason: 'chunk_omits_op' })

            // On-log settlement via $builders (`action: 'prove'`): refutes the claim & distrusts sealer!
            const [admin, sealer, challenger] = await Promise.all([createSigningIdentity(), createSigningIdentity(), createSigningIdentity()])
            const m = (pk: string, administrator = false) => [pk, { publicKey: pk, reader: true, writer: true, administrator }]
            const logGen: LogGenesis = {
              version: 1,
              privateLog: false,
              limits: DEFAULT_GENESIS_LIMITS,
              salt: new Uint8Array(16).fill(19),
              initialTopics: {
                $admission: { members: Object.fromEntries([m(admin.publicKey, true), m(sealer.publicKey), m(challenger.publicKey)]), admission: null },
                $builders: { builders: [sealer.publicKey], quorum: 1 },
                $reducers: {
                  runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
                  imports: { ...await seedStandardModules(cas) },
                  topics: {
                    $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
                    $reducers: { module: 'chronolog/builders', export: 'attestedReducers' },
                    $builders: { module: 'chronolog/builders', export: 'attestedBuilders' },
                  },
                },
              },
            }
            const claim: SignedClaim = await signClaim({
              kind: 'checkpoint',
              drvRef: forgedClaim.drvRef,
              outputRef: forgedClaim.outputRef,
              runtime: forgedClaim.runtime,
              steps: forgedStepsRef,
            }, sealer.publicKey, sealer.privateKey)
            const proveCore: OperationCore = {
              version: 1,
              logId: genesisLogId(encodeLogGenesis(logGen)),
              author: hexToBytes(challenger.publicKey),
              operationId: 'prove-omitted',
              authorTimestampMs: 100n,
              nonce: new Uint8Array(16).fill(7),
              visibility: 'public',
              updates: [{
                topic: '$builders',
                input: {
                  action: 'prove',
                  claim: claim as unknown as JsonValue,
                  verify: {
                    kind: 'replay-step',
                    proof: { ...proof, omitted: omittedOpId } as unknown as JsonValue,
                    derivation: forgedClaim as unknown as JsonValue,
                  },
                },
              }],
            }
            const kernel = trackKernel(new TopicKernel({ genesis: logGen, cas }))
            const proveRes = await kernel.materialize([{ opId: operationIdDigest((await signOperationCore(proveCore, challenger.privateKey)).coreBytes), core: proveCore }])
            expect(proveRes.outcomes[0]!.outcome).toBe('accepted')
            expect(await kernel.query('$builders', { kind: 'challenge', id: claimId(claim) })).toMatchObject({
              status: 'claim-refuted',
              proof: { index: badStep, reason: 'chunk_omits_op' },
            })
            expect(await kernel.query('$builders', { kind: 'distrusted' })).toEqual([sealer.publicKey])
            kernel.dispose()
          },
        ),
        { seed: 20261130, numRuns: 8 },
      )
    },
    60_000,
  )

  it(
    'fast-check: end-to-end $admission { kind: "signals", author } with agent, scope:*, wildcard prefixes, and deny-before-allow',
    async () => {
      const [adminDev, agentDev, scopedDev, writerDev, readerDev] = await Promise.all(
        [0, 1, 2, 3, 4].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })),
      )
      const seed = (d: ApplicationDevice, opts: { writer?: boolean; administrator?: boolean; subject?: string; scopes?: readonly string[] } = {}) => ({
        publicKey: d.identity.publicKey,
        wrapKey: d.wrapKey.publicKey,
        reader: true,
        writer: opts.writer ?? true,
        administrator: opts.administrator ?? false,
        ...(opts.subject === undefined ? {} : { subject: opts.subject }),
        ...(opts.scopes === undefined ? {} : { scopes: [...opts.scopes] }),
      })

      const created = await createLogGenesis({
        creator: seed(adminDev!, { administrator: true }),
        members: [
          seed(agentDev!, { subject: 'agent', writer: true }),
          seed(scopedDev!, { writer: false, scopes: ['telemetry', 'ops'] }),
          seed(writerDev!, { writer: true }),
          seed(readerDev!, { writer: false }),
        ],
        privateLog: false,
      })

      const actors = [
        { name: 'admin', dev: adminDev!, caps: new Set(['reader', 'writer', 'administrator', 'scope:telemetry', 'scope:ops']) },
        { name: 'agent', dev: agentDev!, caps: new Set(['reader', 'writer', 'agent']) },
        { name: 'scoped', dev: scopedDev!, caps: new Set(['reader', 'scope:telemetry', 'scope:ops']) },
        { name: 'writer', dev: writerDev!, caps: new Set(['reader', 'writer']) },
        { name: 'reader', dev: readerDev!, caps: new Set(['reader']) },
      ] as const

      const [sAdmin, sAgent, sScoped, sWriter, sReader] = await Promise.all(
        actors.map(a => openDeviceSession(created, a.dev)),
      )
      if (!sAdmin || !sAgent || !sScoped || !sWriter || !sReader) throw new Error('SESSION_OPEN_FAILED')
      const sessions = [sAdmin, sAgent, sScoped, sWriter, sReader] as const

      // Wire bidirectional SignalRoutes between every actor and sAdmin.
      const adminRoutes = new Map<string, SignalRoute>()
      const subStop = new AbortController()
      const adminSub = sAdmin.signals.subscribe({ signal: subStop.signal })[Symbol.asyncIterator]()
      CLEANUPS.push(async () => {
        subStop.abort()
        await adminSub.return?.()
      })

      for (let i = 1; i < sessions.length; i++) {
        const s = sessions[i]!
        const routeFromPeer = sAdmin.signals.attachRoute({ trySend: async () => true })
        s.signals.attachRoute({
          trySend: async frame => {
            await routeFromPeer.receive(frame)
            return true
          },
        })
        adminRoutes.set(actors[i]!.dev.identity.publicKey, routeFromPeer)
      }

      const outsiderId = await generateSignalIdentity()
      const outsiderChan = new SignalChannel({
        scope: sAdmin.applicationId,
        identity: outsiderId,
        localEcho: true,
        authorize: async () => true,
      })
      CLEANUPS.push(async () => { outsiderChan.close() })

      type MatcherSpec =
        | readonly ('agent' | 'writer' | 'reader' | 'scope:telemetry' | 'scope:ops')[]
        | string

      const matcherArb: fc.Arbitrary<MatcherSpec> = fc.oneof(
        fc.constant('*'),
        fc.constant('reader'),
        fc.constant('writer'),
        fc.constant('administrator'),
        fc.constant('agent'),
        fc.constant('scope:telemetry'),
        fc.constant('scope:ops'),
        fc.constant(['agent', 'writer'] as const),
        fc.constant(['scope:telemetry', 'reader'] as const),
        fc.constant(scopedDev!.identity.publicKey),
      )
      const patternArb = fc.constantFrom('*', 'agent/*', 'telemetry/*', 'ops/*', 'chat/*', 'cursor', 'ping')
      const ruleArb = fc.record({
        topicPattern: patternArb,
        effect: fc.constantFrom<'allow' | 'deny'>('allow', 'deny'),
        authors: fc.array(matcherArb, { minLength: 1, maxLength: 3 }),
      })

      const matchesActor = (matcher: MatcherSpec, pk: string, caps: ReadonlySet<string>): boolean => {
        const term = (t: string): boolean => (/^[0-9a-f]{64}$/u.test(t) ? t === pk : caps.has(t))
        if (matcher === '*') return true
        if (Array.isArray(matcher)) return (matcher as readonly string[]).every(term)
        return term(matcher as string)
      }
      const topicMatches = (pat: string, topic: string): boolean =>
        pat === '*' || pat === topic || (pat.endsWith('*') && topic.startsWith(pat.slice(0, -1)))

      const testTopics = ['agent/stream', 'telemetry/cpu', 'ops/restart', 'chat/general', 'cursor', 'ping', 'other'] as const

      let ts = 100n
      await fc.assert(
        fc.asyncProperty(
          fc.array(ruleArb, { minLength: 0, maxLength: 8 }),
          fc.array(fc.tuple(fc.integer({ min: 1, max: 4 }), fc.constantFrom(...testTopics)), { minLength: 4, maxLength: 6 }),
          async (rules, probes) => {
            ts += 10n
            const op = await sAdmin.submit({
              authorTimestampMs: ts,
              awaitMaterialized: true,
              updates: [{ topic: '$admission', input: { action: 'setSignalPolicy', rules: rules as unknown as JsonValue } }],
            })
            expect((await op.materialized()).outcome).toBe('accepted')
            const facts = await sAdmin.exportFacts()
            await Promise.all(sessions.slice(1).map(s => s.mergeFacts(facts)))

            // Query `$admission` `{ kind: 'signals', author }` for all actors and outsider.
            for (const actor of actors) {
              const q = await sAdmin.query('$admission', { kind: 'signals', author: actor.dev.identity.publicKey })
              const res = q.value as {
                readonly rules: readonly { readonly topicPattern: string; readonly effect: string }[]
              }
              const expectedRules = rules
                .filter(r => r.authors.some(m => matchesActor(m, actor.dev.identity.publicKey, actor.caps)))
                .map(r => ({ topicPattern: r.topicPattern, effect: r.effect }))
              expect(res.rules.map(r => ({ topicPattern: r.topicPattern, effect: r.effect }))).toEqual(expectedRules)
            }
            const outsiderQ = await sAdmin.query('$admission', { kind: 'signals', author: bytesToHex(outsiderId.publicKeyBytes) })
            const outsiderRes = outsiderQ.value as {
              readonly rules: readonly { readonly topicPattern: string; readonly effect: string }[]
            }
            expect(outsiderRes.rules.map(r => r.topicPattern)).toEqual(
              rules.filter(r => r.authors.includes('*')).map(r => r.topicPattern),
            )

            // End-to-end send & receive verification against first-match reference semantics!
            for (const [actorIdx, topic] of probes) {
              const actor = actors[actorIdx]!
              const sess = sessions[actorIdx]!
              const resolved = rules.filter(r => r.authors.some(m => matchesActor(m, actor.dev.identity.publicKey, actor.caps)))
              const firstMatch = resolved.find(r => topicMatches(r.topicPattern, topic))
              const expectedAllow = firstMatch?.effect === 'allow'

              if (expectedAllow) {
                const nextDelivered = adminSub.next()
                const sent = await sess.signals.send(topic, { ok: true })
                expect(sent.topic).toBe(topic)
                const delivered = await nextDelivered
                expect(delivered.done).toBe(false)
                expect(delivered.value).toMatchObject({ authorId: actor.dev.identity.publicKey, topic })
              } else {
                await expect(sess.signals.send(topic, { ok: false })).rejects.toThrow('SIGNAL_UNAUTHORIZED')

                // Even if an attacker crafts a validly signed CBOR signal frame bypassing client send(),
                // the receiving session's SignalRoute rejects it fail-closed and increments `unauthorized`!
                const route = adminRoutes.get(actor.dev.identity.publicKey)!
                const beforeUnauth = route.diagnostics.unauthorized
                const nowMs = Date.now()
                const fields = [
                  1n,
                  SIGNAL_DOMAIN,
                  sAdmin.applicationId,
                  hexToBytes(actor.dev.identity.publicKey),
                  null,
                  crypto.getRandomValues(new Uint8Array(32)),
                  BigInt(nowMs),
                  BigInt(nowMs),
                  BigInt(nowMs + 5000),
                  topic,
                  '{"forged":true}',
                ] as const
                const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', actor.dev.identity.privateKey, encodeCanonicalCbor(fields).slice().buffer))
                const forgedFrame = encodeCanonicalCbor([...fields, sig])
                expect(await route.receive(forgedFrame)).toBeNull()
                expect(route.diagnostics.unauthorized).toBe(beforeUnauth + 1)
              }
            }
          },
        ),
        { seed: 20261130, numRuns: 15 },
      )
    },
    60_000,
  )

  it(
    'fast-check: maxOpsPerEpoch triggers epoch_op_budget_exhausted deterministically in canonical order across ApplicationSession replicas',
    async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.integer({ min: 1, max: 3 }),
          fc.array(fc.tuple(fc.boolean(), fc.integer({ min: 100, max: 200 })), { minLength: 4, maxLength: 6 }),
          fc.integer({ min: 0, max: 1_000_000 }),
          async (budget, opSpecs, shuffleSeed) => {
            const [aliceDev, bobDev, charlieDev] = await Promise.all(
              [0, 1, 2].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })),
            )
            const created = await createLogGenesis({
              creator: { publicKey: aliceDev!.identity.publicKey, wrapKey: aliceDev!.wrapKey.publicKey, reader: true, writer: true, administrator: true },
              members: [
                { publicKey: bobDev!.identity.publicKey, wrapKey: bobDev!.wrapKey.publicKey, reader: true, writer: true },
                { publicKey: charlieDev!.identity.publicKey, wrapKey: charlieDev!.wrapKey.publicKey, reader: true, writer: true },
              ],
              privateLog: true,
              keysPolicy: { maxOpsPerEpoch: budget },
              imports: { 'app/counter': COUNTER_MOD },
              topics: { counter: { module: 'app/counter', initialState: { count: 0, values: [] } } },
            })

            const [alice, bob, charlie] = await Promise.all([
              openDeviceSession(created, aliceDev!),
              openDeviceSession(created, bobDev!),
              openDeviceSession(created, charlieDev!),
            ])

            // Seed epoch 0 on log via alice, then sync to bob & charlie so both can author in epoch 0 offline.
            await (await alice.rotateEpoch({ newEpochKey: created.epoch0Key!, authorTimestampMs: 10n })).operation.materialized()
            const initFacts = await alice.exportFacts()
            await bob.mergeFacts(initFacts)
            await charlie.mergeFacts(initFacts)

            // Alice and Bob author encrypted ops offline at arbitrary timestamps in epoch 0.
            const authored: Array<{ readonly opId: string; readonly ts: bigint; readonly author: string; readonly tag: string }> = []
            for (let i = 0; i < opSpecs.length; i++) {
              const [isAlice, rawTs] = opSpecs[i]!
              const writer = isAlice ? alice : bob
              const ts = BigInt(rawTs)
              const tag = `${isAlice ? 'a' : 'b'}-${i}-${rawTs}`
              const op = await writer.submit({
                visibility: 'encrypted',
                authorTimestampMs: ts,
                operationId: tag,
                updates: [{ topic: 'counter', input: { delta: i + 1, tag } }],
              })
              await op.materialized()
              authored.push({
                opId: op.id,
                ts,
                author: (isAlice ? aliceDev : bobDev)!.identity.publicKey,
                tag,
              })
            }

            // Canonical order: (authorTimestampMs, author, opId).
            const canonical = [...authored].sort((x, y) =>
              x.ts < y.ts ? -1 : x.ts > y.ts ? 1 : x.author < y.author ? -1 : x.author > y.author ? 1 : x.opId.localeCompare(y.opId),
            )
            const expectedAcceptedIds = new Set(canonical.slice(0, budget).map(o => o.opId))

            // Deliver facts to Charlie in shuffled order, then sync Alice & Bob in different orders.
            const aliceFacts = await alice.exportFacts()
            const bobFacts = await bob.exportFacts()
            const shuffleArr = <T>(arr: readonly T[], salt: number): T[] => {
              const out = arr.slice()
              let s = (shuffleSeed + salt) >>> 0
              for (let i = out.length - 1; i > 0; i--) {
                s = (Math.imul(s, 1664525) + 1013904223) >>> 0
                const j = s % (i + 1)
                const tmp = out[i]!
                out[i] = out[j]!
                out[j] = tmp
              }
              return out
            }

            await charlie.mergeFacts({
              ...bobFacts,
              encryptedEnvelopes: shuffleArr(bobFacts.encryptedEnvelopes, 1),
            })
            await charlie.mergeFacts({
              ...aliceFacts,
              encryptedEnvelopes: shuffleArr(aliceFacts.encryptedEnvelopes, 2),
            })
            await alice.mergeFacts({
              ...bobFacts,
              encryptedEnvelopes: shuffleArr(bobFacts.encryptedEnvelopes, 3),
            })
            await bob.mergeFacts({
              ...aliceFacts,
              encryptedEnvelopes: shuffleArr(aliceFacts.encryptedEnvelopes, 4),
            })

            // All 3 replicas MUST converge to the exact same stateRoot, historyDigest, and outcomes!
            expect(alice.revision().stateRoot).toBe(charlie.revision().stateRoot)
            expect(bob.revision().stateRoot).toBe(charlie.revision().stateRoot)
            expect(alice.revision().historyDigest).toBe(charlie.revision().historyDigest)
            expect(bob.revision().historyDigest).toBe(charlie.revision().historyDigest)

            for (const o of canonical) {
              const shouldAccept = expectedAcceptedIds.has(o.opId)
              for (const replica of [alice, bob, charlie]) {
                expect(await replica.opOutcome(o.opId)).toBe(shouldAccept ? 'accepted' : 'rejected')
              }
            }
            const rejectedIds = canonical.slice(budget).map(o => o.opId)
            expect(rejectedIds.length).toBeGreaterThan(0)
            for (const replica of [alice, bob, charlie]) {
              const state = replica.topic('counter') as { readonly values: readonly string[] }
              expect(state.values).toEqual(canonical.slice(0, budget).map(o => o.tag))
              // Verify the rejected ops specifically carry `epoch_op_budget_exhausted`.
              for (const id of rejectedIds) {
                const inspected = await replica.inspectOperation(id)
                expect(inspected.materialized?.rejectionCode).toBe('epoch_op_budget_exhausted')
              }
            }

            // Now test late backdated op (t=50n) arriving AFTER epoch-0 budget was already full!
            const lateBackdated = await charlie.submit({
              visibility: 'encrypted',
              authorTimestampMs: 50n,
              operationId: 'late-early',
              updates: [{ topic: 'counter', input: { delta: 100, tag: 'late-early' } }],
            })
            expect((await lateBackdated.materialized()).outcome).toBe('accepted')
            const charlieFacts = await charlie.exportFacts()
            await alice.mergeFacts(charlieFacts)
            await bob.mergeFacts(charlieFacts)

            // The previously `budget`-th op is deterministically evicted to `epoch_op_budget_exhausted` on ALL replicas!
            const evictedId = canonical[budget - 1]!.opId
            for (const replica of [alice, bob, charlie]) {
              expect(await replica.opOutcome(lateBackdated.id)).toBe('accepted')
              expect(await replica.opOutcome(evictedId)).toBe('rejected')
              expect((await replica.inspectOperation(evictedId)).materialized?.rejectionCode).toBe('epoch_op_budget_exhausted')
            }
            expect(alice.revision().stateRoot).toBe(charlie.revision().stateRoot)
            expect(bob.revision().stateRoot).toBe(charlie.revision().stateRoot)

            // Rotate to epoch 1: a fresh epoch-1 op succeeds with a fresh budget, while an offline
            // epoch-0 op rewrapped under epoch 1 STILL hits `epoch_op_budget_exhausted`!
            const bobOfflineE0 = await bob.submit({
              visibility: 'encrypted',
              authorTimestampMs: 250n,
              operationId: 'bob-offline-e0',
              updates: [{ topic: 'counter', input: { delta: 1, tag: 'rewrapped-e0' } }],
            })
            await bobOfflineE0.materialized()
            await (await alice.rotateEpoch({ authorTimestampMs: 300n })).operation.materialized()
            const e1Facts = await alice.exportFacts()
            await bob.mergeFacts(e1Facts) // triggers rewrapPendingLocalOps for bobOfflineE0 into epoch 1 envelope!
            await charlie.mergeFacts(e1Facts)

            const freshE1 = await alice.submit({
              visibility: 'encrypted',
              authorTimestampMs: 310n,
              operationId: 'fresh-e1',
              updates: [{ topic: 'counter', input: { delta: 1, tag: 'fresh-e1' } }],
            })
            expect((await freshE1.materialized()).outcome).toBe('accepted')

            await alice.mergeFacts(await bob.exportFacts())
            await charlie.mergeFacts(await bob.exportFacts())
            await charlie.mergeFacts(await alice.exportFacts())
            await bob.mergeFacts(await alice.exportFacts())

            for (const replica of [alice, bob, charlie]) {
              expect(await replica.opOutcome(freshE1.id)).toBe('accepted')
              expect(await replica.opOutcome(bobOfflineE0.id)).toBe('rejected')
              expect((await replica.inspectOperation(bobOfflineE0.id)).materialized?.rejectionCode).toBe('epoch_op_budget_exhausted')
            }
            expect(alice.revision().stateRoot).toBe(charlie.revision().stateRoot)
            expect(bob.revision().stateRoot).toBe(charlie.revision().stateRoot)
          },
        ),
        { seed: 20261130, numRuns: 5 },
      )
    },
    60_000,
  )
})
