/**
 * Live TLA+ trace validation on page logs: the states recorded below are projected from real
 * sessions (registers, lockboxes held by the service, checkpoint bases, derivation evidence and
 * folded topic state), not written by hand, and each run is checked against its specification with
 * `runTlaTraceValidation`. Each trace has a negative control the validator must refuse.
 *
 * - KeyGroupsAndRewrap (historyPolicy "direct": lockboxes, no key chain): admit, removal with
 *   rotation, and an offline write rewrapped and applied once.
 * - SnapshotTrust: a signed checkpoint adopted only from an owner, a tampered one refused and
 *   replaced by replay, and a checkpoint signed only from a replayed fold.
 * - DerivedCommands (the page-log counterpart of the deleted v2 builders governance): a
 *   trusting replica folds a dishonest derivation claim, an executing replica does not, and the
 *   claim is overturned by re-execution before anything is released.
 */
import { readFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import type { DomainProgram } from '@chronolog/kernel'
import {
  MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, QuickJsSandbox, putMachineDescriptor,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, putPackageDag } from '@chronolog/records'
import {
  admitAs, admitPrincipal, checkpointStateRoot, deviceSubjectOf, createLog, createLogIdentity, encodeCheckpointBundle, generateEpochKey, groupEpoch,
  LogApplicationSession, LogService, LogSession, notaryPolicy, publishCheckpointClaim, removeMemberAndRotateGroup,
  sealGroupLockbox, type LogPrincipalIdentity,
} from '@chronolog/peer-session'
import { DstCluster } from './dst.js'
import { runTlaTraceValidation, type TraceRecorder } from './tla.js'

const REPO_ROOT = resolve(import.meta.dirname, '../../..')
const spec = (name: string) => readFile(join(REPO_ROOT, `specs/tla/${name}.tla`), 'utf8')
type State = Readonly<Record<string, JsonValue>>

const closes: (() => Promise<void> | void)[] = []
afterEach(async () => {
  for (const close of closes.splice(0).reverse()) {
    try { await close() } catch { /* ignore */ }
  }
})

/** Copy a recorded trace with one step's state replaced: the negative control of each validation. */
function tampered(trace: TraceRecorder, index: number, change: (state: State) => State) {
  const built = trace.build()
  return { ...built, steps: built.steps.map((s, i) => i === index ? { ...s, state: change(s.state) } : s) }
}

const NOTES: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('traces/notes/v1'))),
  reduce(state, _command, input) {
    const prev = Array.isArray(state) ? (state as string[]) : []
    const text = (input as { readonly text?: unknown } | null)?.text
    return { state: [...prev, typeof text === 'string' ? text : ''] }
  },
}

describe('live page-log traces against the TLA+ specifications', () => {
  it('KeyGroupsAndRewrap: admission, removal with rotation and a rewrapped offline write, projected from the service lockboxes and registers', async () => {
    const cluster = new DstCluster(7070)
    closes.push(() => cluster.close())
    const host = new LogService({ now: () => cluster.virtualTimeMs })
    const [a, b, c] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const names = new Map<string, string>([[a.publicKeyHex, 'a'], [b.publicKeyHex, 'b'], [c.publicKeyHex, 'c']])
    const group = bytesToHex(sha256Sync(utf8('traces:key-group')))
    const keys = new Map<number, Uint8Array>([[1, generateEpochKey()]])
    const genesis = await createLog(host, { creator: a, domains: [{ domain: 'team', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, keys.get(1)!)], initialAuthority: admitAs(b.publicKeyHex, 'writer') })
    const seal = (epoch: number, to: readonly LogPrincipalIdentity[]) => Promise.all(to.map(m => sealGroupLockbox({
      logId: genesis.logId, group, epoch, epochKey: keys.get(epoch)!, recipientPublicKeyHex: m.publicKeyHex, recipientWrapPublicKey: m.wrapPublicKey,
    })))

    const peer = (id: string, identity: LogPrincipalIdentity) => cluster.addPeer({ id, identity, host, genesis, programs: [NOTES],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: NOTES.hash, initialState: [] }] })
    const [pa, pb, pc] = [await peer('a', a), await peer('b', b), await peer('c', c)]
    pa.session.setGroupKey(group, 1, keys.get(1)!)
    await pa.session.syncWithHost()
    await pa.session.storeLockboxes(await seal(1, [a, b]))
    await pb.session.syncWithHost()
    expect(await pb.session.fetchGroupKeys()).toBeGreaterThanOrEqual(0)
    expect(pb.session.getGroupKey(group, 1)).not.toBeNull()

    // Projection of the live state into the spec's variables (spec epoch = page-log epoch - 1)
    const everActive = new Set<string>()
    const project = async (): Promise<State> => {
      await pa.session.syncWithHost()
      const registers = pa.session.authority!.latest().registers
      const current = registers.groups.get(group)!.currentEpoch - 1
      const members = [a, b, c]
      const held = await pa.session.lockboxPresence(members.flatMap(m => [0, 1, 2, 3].map(e => ({ group, epoch: e + 1, recipientHex: m.publicKeyHex }))))
      const holds = (m: LogPrincipalIdentity, e: number) => held.has(`${group}@${e + 1}:${m.publicKeyHex}`)
      // A removed device stays known to the registers (as removed): active is admitted and not removed
      const active = members.filter(m => registers.devices.has(deviceSubjectOf(m.publicKeyHex)) && !registers.revoked.has(m.publicKeyHex) && !(registers.withdrawn?.has(m.publicKeyHex) ?? false))
      for (const m of active) everActive.add(m.publicKeyHex)
      const firstHeld = (m: LogPrincipalIdentity) => [0, 1, 2, 3].find(e => holds(m, e))
      const removedAt = (m: LogPrincipalIdentity) => !everActive.has(m.publicKeyHex) || active.includes(m) ? 0
        : [0, 1, 2, 3].find(e => e <= current && !holds(m, e)) ?? 0
      const envelopes = (await cluster.factsOf('b')).find(d => d.domain === 'team')?.envelopes ?? []
      const notes = (pa.session.getEngine('team').getTopicState('notes') ?? []) as string[]
      return {
        historyPolicy: 'direct',
        activeMembers: { $tlaSet: active.map(m => names.get(m.publicKeyHex)!).sort() },
        removedAtEpoch: Object.fromEntries(members.map(m => [names.get(m.publicKeyHex)!, removedAt(m)])),
        joinedAtEpoch: Object.fromEntries(members.map(m => [names.get(m.publicKeyHex)!, firstHeld(m) ?? 0])),
        currentEpoch: current,
        epochHolders: { $tlaFn: [0, 1, 2, 3].map(e => [e, { $tlaSet: members.filter(m => holds(m, e)).map(m => names.get(m.publicKeyHex)!).sort() }]) },
        // A page log has no key chain: a member reaches an epoch only through its own lockbox
        prevLink: { $tlaFn: [0, 1, 2, 3].map(e => [e, false]) },
        offlineOpEpoch: envelopes.length === 0 ? 0 : Math.max(...envelopes.map(e => e.epoch)) - 1,
        offlineApplied: notes.filter(t => t === 'offline-b').length,
      }
    }

    const trace = cluster.createTrace('KeyGroupsAndRewrap/page-log/v1', await project())
    // b goes offline and writes under epoch 1
    pb.session.setOnline(false)
    cluster.advanceTime(100)
    await pb.session.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'offline-b' }, authorTimeMs: cluster.virtualTimeMs })
    trace.record('AuthorOfflineOp', { member: 'b' }, await project())

    // c is admitted with a lockbox for every epoch held so far (as #deliverKeys seals them)
    cluster.advanceTime(100)
    await admitPrincipal(host, genesis.logId, { admitter: a, principalHex: c.publicKeyHex, role: 'writer', lockboxes: await seal(1, [c]) })
    await pc.session.syncWithHost()
    await pc.session.fetchGroupKeys()
    expect(pc.session.getGroupKey(group, 1)).not.toBeNull()
    trace.record('AdmitMember', { member: 'c' }, await project())

    // c is removed: the group rotates to epoch 2, sealed only to the survivors
    cluster.advanceTime(100)
    keys.set(2, generateEpochKey())
    const rotated = await removeMemberAndRotateGroup(host, genesis.logId, { remover: a, removedPrincipalHex: c.publicKeyHex,
      next: groupEpoch(group, keys.get(2)!, 2), newLockboxes: await seal(2, [a, b]) })
    expect(rotated.minWriteEpoch).toBe(2)
    pa.session.setGroupKey(group, 2, keys.get(2)!)
    trace.record('RemoveMember', { member: 'c' }, await project())

    // The removed member gets no epoch-2 key and its write is refused
    cluster.advanceTime(100)
    await pc.session.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'removed-c' }, authorTimeMs: cluster.virtualTimeMs })
    const refused = await pc.session.syncWithHost()
    expect(refused.rejected.some(r => r.code === 'MEMBER_REMOVED_NO_KEY')).toBe(true)
    expect(pc.session.getGroupKey(group, 2)).toBeNull()

    // b reconnects: its offline write is rewrapped under epoch 2 and applied exactly once
    cluster.advanceTime(100)
    pb.session.setOnline(true)
    const synced = await pb.session.syncWithHost()
    expect(synced.rewrappedCount).toBe(1)
    expect(synced.rejected).toEqual([])
    const final = await project()
    trace.record('RewrapAndApplyOfflineOp', { member: 'b' }, final)
    expect(final.offlineApplied).toBe(1)
    expect(final.offlineOpEpoch).toBe(1)
    expect((pa.session.getEngine('team').getTopicState('notes') as string[]).includes('removed-c')).toBe(false)

    const options = {
      specModuleName: 'KeyGroupsAndRewrap', specSource: await spec('KeyGroupsAndRewrap'),
      constantsConfig: 'CONSTANTS\n  Members = {"a", "b", "c"}\n  MaxEpoch = 3\n',
      stateVars: ['historyPolicy', 'activeMembers', 'removedAtEpoch', 'joinedAtEpoch', 'currentEpoch', 'epochHolders', 'prevLink', 'offlineOpEpoch', 'offlineApplied'],
    }
    const proved = await runTlaTraceValidation({ ...options, trace: trace.build() })
    expect(proved.verdict, proved.reason ?? '').toBe('proved')
    // Negative controls: the removed member keeping the new epoch's key; the rewrapped write applied twice
    const leaked = tampered(trace, 2, s => ({ ...s, epochHolders: { $tlaFn: [0, 1, 2, 3].map(e => [e, { $tlaSet: e === 0 ? ['a', 'b', 'c'] : e === 1 ? ['a', 'b', 'c'] : [] }]) } }))
    expect((await runTlaTraceValidation({ ...options, trace: leaked })).verdict).toBe('refuted')
    const twice = tampered(trace, 3, s => ({ ...s, offlineApplied: 2 }))
    expect((await runTlaTraceValidation({ ...options, trace: twice })).verdict).toBe('refuted')
  }, 120_000)

  it('SnapshotTrust: a checkpoint is adopted only on an owner\'s claim over the bundle it names, a tampered one means replay, and only a replayed fold signs', async () => {
    const SLACK = 1_000
    const clock = { offsetMs: 0 }
    const now = () => Date.now() + clock.offsetMs
    const service = createLogIdentity()
    const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoAnchor: false })
    const owner = createLogIdentity(), writer = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, finality: notaryPolicy(service.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }),
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: { n: ((s && s.n) || 0) + 1 } } }, query(s) { return s } }'), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const settle = async (...apps: readonly LogApplicationSession[]) => {
      for (const app of apps) await app.sync()
      await host.anchor()
      clock.offsetMs += SLACK + 1
      await host.anchor()
      for (const app of apps) { await app.sync(); await app.sync() }
    }
    const open = async (identity: LogPrincipalIdentity) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
      closes.push(() => app.close())
      return app
    }
    const sealerOf = (signer: Uint8Array | undefined) => signer === undefined ? 'none' : bytesToHex(signer) === owner.publicKeyHex ? 's1' : 's2'
    const WRITES = 12
    const base = { adoptedKind: 'none', adoptedSealer: 'none', adoptedFrontier: 0, adoptedForged: false, ownCacheSealed: false, checkpointSigned: false, rejectedMem: { $tlaSet: [] }, factsHeld: false }
    const frontiers = new Map<number, number>()
    const frontierOf = (throughMs: number) => frontiers.get(throughMs) ?? (frontiers.set(throughMs, frontiers.size + 1), frontiers.size)
    /** A device's state for the domain, from its session: checkpoint base, the facts it holds, the claims it refused. */
    const project = async (app: LogApplicationSession, signed: boolean): Promise<State> => {
      const cut = app.session.checkpointBaseOf('app')
      const latest = await host.getLatestCheckpoint(genesis.logId, 'app')
      const held = app.session.exportNegentropyItems('app').length >= WRITES
      const refused = app.checkpointNotes.get('app') === 'CHECKPOINT_CLAIM_INVALID' && latest !== null
      const replayed = cut === undefined && held && (await app.query<{ n: number }>('counter', null)).n === WRITES
      return {
        ...base,
        adoptedKind: cut !== undefined ? 'checkpoint' : replayed ? 'replayed' : 'none',
        adoptedSealer: cut !== undefined ? sealerOf(latest?.claim.signer) : 'none',
        // A replay starts from no bundle: the frontier stays as it was (Recompute leaves it)
        adoptedFrontier: cut !== undefined ? frontierOf(cut.throughMs) : 0,
        checkpointSigned: signed,
        rejectedMem: { $tlaSet: refused ? [[sealerOf(latest.claim.signer), frontierOf(latest.throughMs)]] : [] },
        factsHeld: held,
      }
    }
    const options = {
      specModuleName: 'SnapshotTrust', specSource: await spec('SnapshotTrust'),
      constantsConfig: 'CONSTANTS\n  Sealers = {"s1", "s2"}\n  Frontiers = {1, 2}\n  TrustedSealers = {"s1"}\n',
      stateVars: Object.keys(base),
    }

    // The owner folds every fact itself, then signs a checkpoint of that fold
    const ownerApp = await open(owner)
    for (let i = 0; i < WRITES; i++) await ownerApp.write('counter', 'inc', { i })
    await settle(ownerApp)
    const bundle = (await ownerApp.session.exportCheckpoint('app'))!
    frontierOf(bundle.header.throughMs)
    const ownerTrace = new DstCluster(1).createTrace('SnapshotTrust/owner', base)
    // The writes and the fold happen in one session: recorded as DeliverFacts then Recompute
    ownerTrace.record('DeliverFacts', {}, { ...base, factsHeld: true })
    const folded = await project(ownerApp, false)
    ownerTrace.record('Recompute', {}, folded)
    await expect(publishCheckpointClaim(host, genesis.logId, { ...bundle.header, content: bundle.content, stateRoot: bundle.stateRoot, signer: writer })).rejects.toThrow(/CHECKPOINT_CLAIM_UNAUTHORIZED/u)
    const ref = await ownerApp.content.put(encodeCheckpointBundle(bundle), { visibility: 'public' })
    await ownerApp.session.publishContent([(ref as { hash: string }).hash])
    await publishCheckpointClaim(host, genesis.logId, { ...bundle.header, content: bundle.content, stateRoot: bundle.stateRoot, signer: owner, bundle: { roots: [(ref as { hash: string }).hash], refs: [ref] } })
    const latest = await host.getLatestCheckpoint(genesis.logId, 'app')
    expect(sealerOf(latest?.claim.signer)).toBe('s1')
    ownerTrace.record('SignCheckpoint', {}, await project(ownerApp, true))
    expect(folded.adoptedKind).toBe('replayed')

    // A reader adopts the owner's checkpoint and holds none of the facts before its cut
    const reader = await open(createLogIdentity())
    const readerTrace = new DstCluster(2).createTrace('SnapshotTrust/reader', await project(reader, false))
    await reader.caughtUp()
    const adopted = await project(reader, false)
    readerTrace.record('AdoptCheckpoint', { sealer: 's1' }, adopted)
    expect(adopted).toMatchObject({ adoptedKind: 'checkpoint', adoptedSealer: 's1', factsHeld: false })
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(WRITES)

    // The owner's claim over the honest root now names a bundle with another state: refused, and replayed
    const lying = { ...bundle.header, state: { ...bundle.header.state, topics: bundle.header.state.topics.map(([t, h, v]) => [t, h, t === 'counter' ? { n: 1000 } : v] as const) } }
    const lyingRef = await ownerApp.content.put(encodeCheckpointBundle({ header: lying, stateRoot: checkpointStateRoot(lying), nodes: bundle.nodes }), { visibility: 'public' })
    await ownerApp.session.publishContent([(lyingRef as { hash: string }).hash])
    await publishCheckpointClaim(host, genesis.logId, { ...bundle.header, content: bundle.content, stateRoot: bundle.stateRoot, signer: owner, bundle: { roots: [(lyingRef as { hash: string }).hash], refs: [lyingRef] } })
    const victim = await open(createLogIdentity())
    const victimTrace = new DstCluster(3).createTrace('SnapshotTrust/victim', await project(victim, false))
    await victim.caughtUp()
    const after = await project(victim, false)
    expect(victim.session.checkpointBaseOf('app')).toBeUndefined()
    expect(after).toMatchObject({ adoptedKind: 'replayed', factsHeld: true, rejectedMem: { $tlaSet: [['s1', 1]] } })
    // Catching up refuses the claim, takes the facts and folds them: recorded in the order the spec names
    victimTrace.record('RefuseCheckpoint', { sealer: 's1' }, { ...base, rejectedMem: after.rejectedMem! })
    victimTrace.record('DeliverFacts', {}, { ...base, rejectedMem: after.rejectedMem!, factsHeld: true })
    victimTrace.record('Recompute', {}, after)

    for (const trace of [ownerTrace, readerTrace, victimTrace]) {
      const verdict = await runTlaTraceValidation({ ...options, trace: trace.build() })
      expect(verdict.verdict, verdict.reason ?? '').toBe('proved')
    }
    // Negative controls: a checkpoint adopted from the untrusted sealer; one signed before any fold
    expect((await runTlaTraceValidation({ ...options, trace: tampered(readerTrace, 0, s => ({ ...s, adoptedSealer: 's2' })) })).verdict).toBe('refuted')
    expect((await runTlaTraceValidation({ ...options, trace: tampered(ownerTrace, 0, s => ({ ...s, checkpointSigned: true })) })).verdict).toBe('refuted')
  }, 180_000)

  it('DerivedCommands: a trusting replica\'s dishonest derivation claim is overturned by re-execution before release; an executing replica never takes it', async () => {
    const SLACK_MS = 1_000
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const writerBox = new QuickJsSandbox(), trusterBox = new QuickJsSandbox(), paranoidBox = new QuickJsSandbox()
    closes.push(() => { writerBox.dispose(); trusterBox.dispose(); paranoidBox.dispose() })
    const descriptor = await putMachineDescriptor(cas, {
      format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, builtin: MACHINE_BUILTIN_ID,
      emulator: casRef(await cas.put(utf8('unused'), [], 'public')),
      host: { module: casRef(await cas.put(utf8('export default { derive({ inputs }) { return { output: inputs.n, reads: {} }; }, query() { return true; } };'), [], 'public')), imports: {} },
      maxRamBytes: 65_536, maxFuel: 1_000_000,
    })
    const reducer = await putPackageDag(cas, {
      name: 'test/derived-trace', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' },
      files: { 'index.mjs': `import { derive } from 'chronolog:derive';
        export default {
          reduce(state, tx, ctx) { return { ok: true, state: derive({ fn: ctx.config.derive.descriptors[0], inputs: { n: 1 }, context: null }) }; },
          query(state) { return state; }
        };` }, builtins: ['chronolog:derive'],
    }, 'public')
    let ms = Date.now()
    const now = () => ms
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoAnchor: false })
    const identity = createLogIdentity()
    const { logId, domains } = await createLog(host, { creator: identity, creatorAccountId: 'writer', finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
      domains: [{ domain: 'd', isDefaultDomain: true, topics: ['calc'] }] })
    // The writer's device answers the derivation dishonestly (99 where execution gives 1)
    const run = writerBox.invoke.bind(writerBox)
    vi.spyOn(writerBox, 'invoke').mockImplementation(async input => input.method === 'derive' ? { ok: true, value: { output: 99, reads: {} } } : run(input))
    const author = new LogSession({ logId, domains, identity, host, now, modules: { cas, sandbox: writerBox } })
    await author.bootFromHost()
    expect((await author.bindTopic({ domain: 'd', topic: 'calc', module: reducer.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
    await author.authorCommand({ domain: 'd', topic: 'calc', command: 'run', input: {}, attest: true })
    await author.syncWithHost()
    await host.anchor(logId)
    ms += 2 * SLACK_MS
    await host.anchor(logId)

    const truster = new LogSession({ logId, domains, identity: createLogIdentity(), host, now,
      modules: { cas, sandbox: trusterBox, derive: { policy: { mode: 'trust', trustedSigners: new Set([identity.publicKeyHex]), threshold: 1 } } } })
    const paranoid = new LogSession({ logId, domains, identity: createLogIdentity(), host, now,
      modules: { cas, sandbox: paranoidBox, derive: { policy: { mode: 'execute' } } } })
    // The command's outcome as the spec abstracts it: the executed output is the truth ("accept")
    const outcome = (value: unknown) => value === undefined ? 'none' : value === 1 ? 'accept' : 'reject'
    const replicas = { paranoid: { out: 'none', basis: 'none', released: false }, truster: { out: 'none', basis: 'none', released: false } }
    const state = (): State => {
      const overturned = truster.derivationEvidence.some(e => e.kind === 'overturn')
      return {
        out: { paranoid: replicas.paranoid.out, truster: replicas.truster.out },
        basis: { paranoid: replicas.paranoid.basis, truster: replicas.truster.basis },
        missing: { paranoid: false, truster: false },
        // The claim is challenged when a replica's re-execution overturns it; its window closes once
        // a verifier checked it (a page log releases a claimed result only after verifying it)
        challenged: overturned, closed: overturned,
        released: { paranoid: replicas.paranoid.released, truster: replicas.truster.released },
        reads: false, seen: 0, at: 0, honest: false,
        standing: { holdsDecide: true, viaSignIn: false, verifiedCredential: false, banned: false },
        // No replica publishes a checkpoint here; both run under the default policies, which
        // verify a claimed answer before an irreversible release and before a checkpoint
        published: { paranoid: false, truster: false }, effectVerify: 'always', checkpointVerify: 'always',
      }
    }
    const trace = new DstCluster(4).createTrace('DerivedCommands/page-log/v1', state())

    await truster.bootFromHost()
    const claimed = await truster.query('d', 'calc', null)
    expect(claimed).toBe(99)
    // 99 can only come from the writer's claim: execution yields 1
    Object.assign(replicas.truster, { out: outcome(claimed), basis: 'claimed' })
    trace.record('FoldClaim', { replica: 'truster' }, state())

    await paranoid.bootFromHost()
    const executed = await paranoid.query('d', 'calc', null)
    expect(executed).toBe(1)
    Object.assign(replicas.paranoid, { out: outcome(executed), basis: 'executed' })
    trace.record('Execute', { replica: 'paranoid' }, state())
    expect(await paranoid.queryFinal('d', 'calc', null)).toMatchObject({ kind: 'final', value: 1 })
    expect(paranoid.derivationEvidence).toEqual([])
    replicas.paranoid.released = true
    trace.record('Release', { replica: 'paranoid' }, state())

    // Releasing the truster's result verifies the claim first: it is overturned and executed
    const final = await truster.queryFinal('d', 'calc', null)
    expect(truster.derivationEvidence).toMatchObject([{ kind: 'overturn' }])
    expect(final).toMatchObject({ kind: 'final', value: 1 })
    if (final.kind !== 'final') throw new Error('not final')
    // One verification: the overturn, the rewound fold and its re-execution, in the code's order
    const challengedOnly = state()
    trace.record('Challenge', {}, { ...challengedOnly, closed: false })
    Object.assign(replicas.truster, { out: 'none', basis: 'none' })
    trace.record('Rewind', { replica: 'truster' }, { ...state(), closed: false })
    Object.assign(replicas.truster, { out: outcome(final.value), basis: 'executed' })
    trace.record('Execute', { replica: 'truster' }, { ...state(), closed: false })
    trace.record('Close', {}, state())
    replicas.truster.released = true
    trace.record('Release', { replica: 'truster' }, state())

    const options = {
      specModuleName: 'DerivedCommands', specSource: await spec('DerivedCommands'),
      stateVars: ['out', 'basis', 'missing', 'challenged', 'closed', 'released', 'reads', 'seen', 'at', 'honest', 'standing', 'published', 'effectVerify', 'checkpointVerify'],
    }
    const proved = await runTlaTraceValidation({ ...options, trace: trace.build() })
    expect(proved.verdict, proved.reason ?? '').toBe('proved')
    // Negative control: the trusting replica releases the dishonest claim before any verification
    const early = tampered(trace, 1, s => ({ ...s, released: { paranoid: false, truster: true } }))
    expect((await runTlaTraceValidation({ ...options, trace: early })).verdict).toBe('refuted')
  }, 120_000)
})
