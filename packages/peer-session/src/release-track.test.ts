import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { encodeProllyProof, encodeProllyRangeProof } from '@chronolog/prolly'
import { MemoryBytesStore } from '@chronolog/records'
import {
  admitPrincipal,
  buildLogGenesis,
  computeImportChunkDigest,
  admitKeyringAs,
  createAuthorityEntry,
  createLog,
  createLogIdentity,
  defaultTrackRule,
  evaluateTrackedEntryActivation,
  LogApplicationSession,
  LogService,
  signExportedViewCut,
  signExportedViewCutQuorum,
  signHostRequest,
  signQuorumRotationCert,
  verifyExportedViewCutQuorum,
  verifyPrivateChannelTrackPayload,
  type ImportProofBundle,
  type ReleaseChannelEntry,
} from './index.js'
import { certifyDomain, collectReleaseEvidence, putReleaseObservationCertificate, RELEASE_OBSERVATION_FORMAT, verifyReleaseObservation } from './proofs.js'
import { deriveInitialQuorumFromGenesis } from './release-track.js'
import { putWasiProcV3Descriptor } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, parseCasRef, putBlobDag } from '@chronolog/records'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'
import { votesFor } from './votes.fixture.js'
import { handIn } from './entries.fixture.js'

const jsonBytes = (v: unknown) => utf8(JSON.stringify(v))

/** The migration of `fixtures/track-migration.mjs` (a one-digit state plus two) as a `wasi-proc-v3` command. Its descriptor's hash. */
async function putCommandMigration(cas: ContentAddressedStore): Promise<string> {
  const before = '{"fromSchemaVersion":"1","state":'
  const program = wat(`(module
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 64) "{\\22passed\\22:true,\\22state\\22:?}")
    (func (export "_start")
      (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 1024))
      (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (i32.store8 (i32.const 87) (i32.add (i32.load8_u (i32.const ${1024 + before.length})) (i32.const 2)))
      (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 25))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
  return parseCasRef(await putWasiProcV3Descriptor(cas, {
    format: 'chronolog-wasi-process-descriptor/v4', profile: 'wasi-proc-v3', program: casRef((await putBlobDag(cas, program, 'public')).hash),
    maxMemoryBytes: 65_536, maxFuel: 1_000_000,
  }))
}

describe('Workstream A: Quorum cuts, selective Prolly import, pending chunks, and governed track', () => {
  it('verifies M-of-N quorum cuts, contiguous rotation chains across skipped rotations, and rejects tampered/stale chains', async () => {
    const m1 = createLogIdentity()
    const m2 = createLogIdentity()
    const m3 = createLogIdentity()
    const m4 = createLogIdentity()
    const rogue = createLogIdentity()
    const { genesis } = buildLogGenesis({
      creator: m1,
      domains: [{ domain: 'release', isDefaultDomain: true, topics: ['source', 'builders', 'packages', 'releases'] }],
    })
    const initial = { authoritySeq: 0, signers: [m1.id, m2.id, m3.id].sort(), threshold: 2 }

    // Rotation 0 -> 1: replace m3 with m4 (signed by m1 & m2)
    const rot1 = signQuorumRotationCert([m1, m2], {
      logId: genesis.logId,
      authoritySeq: 1,
      nextSigners: [m1.id, m2.id, m4.id],
      nextThreshold: 2,
      effectiveAtMs: 1_000,
    })
    // Rotation 1 -> 2: drop m2, threshold 2-of-2 with [m1, m4] (signed by m1 & m4)
    const rot2 = signQuorumRotationCert([m1, m4], {
      logId: genesis.logId,
      authoritySeq: 2,
      nextSigners: [m1.id, m4.id],
      nextThreshold: 2,
      effectiveAtMs: 2_000,
    })

    const viewRoot = 'a'.repeat(64)
    // Cut signed at authoritySeq=2 carrying the full rotationChain [rot1, rot2] for offline followers at seq 0
    const cut = signExportedViewCutQuorum([m1, m4], {
      logId: genesis.logId,
      domain: 'release',
      viewName: 'channel/production',
      cutTimeMs: 3_000,
      viewRoot,
      authoritySeq: 2,
      rotationChain: [rot1, rot2],
    })

    // Offline follower at seq 0 verifies contiguous chain 0 -> 1 -> 2
    const okOffline = verifyExportedViewCutQuorum(cut, initial)
    expect(okOffline.ok).toBe(true)
    if (okOffline.ok) {
      expect(okOffline.state.authoritySeq).toBe(2)
      expect(okOffline.state.signers).toEqual([m1.id, m4.id].sort())
    }

    // Follower already bootstrapped at seq 1 skips rot1 and applies rot2 cleanly
    const okFrom1 = verifyExportedViewCutQuorum(cut, { authoritySeq: 1, signers: [m1.id, m2.id, m4.id].sort(), threshold: 2 })
    expect(okFrom1.ok).toBe(true)

    // Mutation 1: Missing intermediate rotation (rot1 omitted) fails closed
    const skippedCut = signExportedViewCutQuorum([m1, m4], {
      logId: genesis.logId,
      domain: 'release',
      viewName: 'channel/production',
      cutTimeMs: 3_000,
      viewRoot,
      authoritySeq: 2,
      rotationChain: [rot2],
    })
    expect(verifyExportedViewCutQuorum(skippedCut, initial).ok).toBe(false)

    // Mutation 2: Single signature below 2-of-3 threshold fails closed
    const singleSig = signExportedViewCutQuorum([m1], {
      logId: genesis.logId,
      domain: 'release',
      viewName: 'channel/production',
      cutTimeMs: 3_000,
      viewRoot,
      authoritySeq: 0,
    })
    expect(verifyExportedViewCutQuorum(singleSig, initial).ok).toBe(false)

    // Mutation 3: Rogue signer not in quorum fails closed
    const rogueCut = signExportedViewCutQuorum([m1, rogue], {
      logId: genesis.logId,
      domain: 'release',
      viewName: 'channel/production',
      cutTimeMs: 3_000,
      viewRoot,
      authoritySeq: 0,
    })
    expect(verifyExportedViewCutQuorum(rogueCut, initial).ok).toBe(false)
  })

  it.each(['wasi', 'fail', 'missing'])('migration %s enforces governed track alias pinning, Prolly range completeness, chunked pending-import assembly, chunk-aware coalescing, soak activation, and rebind auto-detach', async (scenario) => {
    const fail = scenario === 'fail'
    let clock = 10_000
    const serviceKey = createLogIdentity()
    const host = new LogService({ identity: serviceKey, store: new MemoryBytesStore(), now: () => clock })

    // 1. Create Release Channel Log with 2-of-3 maintainer quorum
    const m1 = createLogIdentity()
    const m2 = createLogIdentity()
    const m3 = createLogIdentity()
    const channelGenesis = await createLog(host, {
      creator: m1,
      finality: { signers: { keys: [m1.id, m2.id, m3.id] }, quorum: 2, slackMs: 5_000, intervalMs: 0 },
      domains: [{ domain: 'release', isDefaultDomain: true, topics: ['source', 'builders', 'packages', 'releases'] }],
    })

    // Publish cut 1 on `channel/production` with `std/*`, `advisory/*`, and `template/notes`
    const modules = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const upgraded = await modules.put(utf8('export default { reduce(s) { return { ok:true, state:s+10 } }, query(s) { return s } }'), [], 'public')
    // `wasi`: the same migration as a command that reads the state from its standard input, checked by a second run of itself
    const command = scenario === 'wasi'
    const migration = command ? await putCommandMigration(modules)
      : await modules.put(await readFile(new URL('./fixtures/track-migration.mjs', import.meta.url)), [], 'public')
    const migrationNodes = await modules.collectSubgraph([migration], { allowedPartition: 'public' })
    const stdEntry: ReleaseChannelEntry = { version: '1.0.0', seq: 1, pkgRef: `cas:sha256-${upgraded}`,
      stateSchemaVersion: fail ? 'bad' : '2', migration: 'auto-drv', migrationProgram: {
        pkgRef: `cas:sha256-${migration}`, ...(command ? { profile: 'wasi-proc-v3' as const, testPkgRef: `cas:sha256-${migration}` } : { profile: 'quickjs-inline' as const }), fromSchemaVersions: ['1'], toSchemaVersion: fail ? 'bad' : '2',
      }, security: 'normal', publishedAtMs: 10_100, revoked: false }
    const advEntry: ReleaseChannelEntry = { version: '1.0.0', seq: 1, security: 'critical', publishedAtMs: 10_100, revoked: false }
    const tplEntry: ReleaseChannelEntry = { version: '1.0.0', seq: 1, treeRoot: `cas:sha256-${'2'.repeat(64)}`, security: 'normal', publishedAtMs: 10_100, revoked: false }

    const body1 = {
      domain: 'release',
      viewName: 'channel/production',
      keyMode: 'order-keyed' as const,
      entries: [
        ['advisory/adv-1', jsonBytes(advEntry)],
        ['std/notes', jsonBytes(stdEntry)],
        ['template/notes', jsonBytes(tplEntry)],
      ] as [string, Uint8Array][],
    }
    clock = 10_100
    const draft1 = await host.draftExportedView(channelGenesis.logId, signHostRequest({ to: host.address, logId: channelGenesis.logId, action: 'publish_export', body: body1, signer: m1, issuedAtMs: clock }))
    const cut1 = signExportedViewCutQuorum([m1, m2], {
      logId: channelGenesis.logId,
      domain: 'release',
      viewName: 'channel/production',
      cutTimeMs: clock,
      viewRoot: draft1.viewRoot,
      authoritySeq: 0,
    })
    await host.publishExportedView(channelGenesis.logId, signHostRequest({ to: host.address, logId: channelGenesis.logId, action: 'publish_export', body: { ...body1, cut: cut1 }, signer: m1, issuedAtMs: clock }))

    const stdRange1 = await host.proveExportedViewRange(channelGenesis.logId, 'channel/production', { prefix: utf8('std/') })
    const advRange1 = await host.proveExportedViewRange(channelGenesis.logId, 'channel/production', { prefix: utf8('advisory/') })
    const tplLookup1 = await host.proveExportedViewLookup(channelGenesis.logId, 'channel/production', utf8('template/notes'))

    // 2. Create a downstream page log with owner (govern), admin (bind), and reader (read)
    const owner = createLogIdentity()
    const admin = createLogIdentity()
    const reader = createLogIdentity()
    const passkey = createLogIdentity()
    const pageGenesis = await createLog(host, {
      creator: owner,
      signers: { proofs: { [passkey.id]: 'passkey' } },
      finality: { signers: { keys: [owner.id] }, quorum: 1, slackMs: 50, intervalMs: 0 },
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })
    await admitPrincipal(host, pageGenesis.logId, { admitter: owner, principalHex: admin.id, role: 'admin' })
    await admitPrincipal(host, pageGenesis.logId, { admitter: owner, principalHex: reader.id, role: 'reader' })

    const open = () => LogApplicationSession.open({ genesis: pageGenesis, identity: owner, host, now: () => clock, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const app = await open()
    const original = await app.cas.put(utf8('export default { reduce(s) { return { ok:true, state:s+1 } }, query(s) { return s } }'), [], 'public')
    await app.cas.putManyVerified([{ hash: upgraded, bytes: (await modules.get(upgraded, 'public'))!.bytes, partition: 'public' }])
    if (scenario !== 'missing') await app.cas.putManyVerified(migrationNodes)
    await app.session.publishContent(scenario === 'missing' ? [original, upgraded] : [original, upgraded, ...migrationNodes.map(node => node.hash)])
    clock += 10
    expect((await app.session.bindTopic({ topic: 'notes', domain: 'app', module: `cas:sha256-${original}`, config: { stateSchemaVersion: '1' }, initialState: 0 })).ok).toBe(true)

    // Owner installs governed `track` rule (auto for everything, with 5000ms soak to test soak + track_activate)
    const rule = defaultTrackRule({
      alias: 'release',
      sourceLogId: channelGenesis.logId,
      sourceDomain: 'release',
      viewName: 'channel/production',
      keys: ['std/*', 'advisory/*', 'template/notes'],
      delayMs: 5_000,
    })
    clock = 10_200
    const trackRes = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: owner,
      authorTimeMs: clock,
      assertions: [{ relation: 'track', id: 'main', rule }],
    }) })
    expect(trackRes.ok).toBe(true)

    clock += 1
    // From here on what runs changes only with an approval (docs/APPROVALS.md), and what comes along the line it follows still does by itself
    const guarded = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId, author: owner, authorTimeMs: clock,
      assertions: [...admitKeyringAs(passkey.id, 'owner', 'approval', false), { relation: 'approval', approval: { origin: 'https://home.example', on: ['topic:notes'] } }],
    }) })
    expect(guarded.ok).toBe(true)
    const otherLine = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId, author: owner, authorTimeMs: clock, assertions: [{ relation: 'track', id: 'main', rule: { ...rule, delayMs: 0 } }],
    }) })
    expect(otherLine).toMatchObject({ ok: false, code: 'APPROVAL_REQUIRED' })

    // Guard 1: Admin (`bind`, NOT `govern`) tries to redirect tracked alias to `channel/dev` -> REJECTED!
    const rogueCut = signExportedViewCut(m1, { logId: channelGenesis.logId, domain: 'release', viewName: 'channel/dev', cutTimeMs: clock, viewRoot: draft1.viewRoot })
    const redirectRes = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: admin,
      authorTimeMs: clock + 1,
      assertions: [{ relation: 'import', alias: 'release', sourceLogId: channelGenesis.logId, viewName: 'channel/dev', sourceGenesis: channelGenesis, cut: rogueCut }],
    }) })
    expect(redirectRes.ok).toBe(false)
    if (!redirectRes.ok) expect(redirectRes.code).toBe('AUTHORITY_TRACK_PINNED')

    // Guard 2: a single creator signature cannot satisfy a two-signer quorum
    const singleCut = signExportedViewCut(m1, { logId: channelGenesis.logId, domain: 'release', viewName: 'channel/production', cutTimeMs: clock, viewRoot: draft1.viewRoot })
    const singleRes = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: admin,
      authorTimeMs: clock + 2,
      assertions: [{ relation: 'import', alias: 'release', sourceLogId: channelGenesis.logId, viewName: 'channel/production', sourceGenesis: channelGenesis, cut: singleCut }],
    }) })
    expect(singleRes.ok).toBe(false)
    if (!singleRes.ok) expect(singleRes.code).toBe('AUTHORITY_MALFORMED')

    // Guard 3: Missing `advisory/*` range proof rejected (`AUTHORITY_IMPORT_INCOMPLETE`)
    const incompleteBundle: ImportProofBundle = {
      entries: [{ key: 'template/notes', proof: encodeProllyProof(tplLookup1.proof) }],
      ranges: [{ prefix: 'std/', proof: encodeProllyRangeProof(stdRange1.proof) }],
    }
    const incRes = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: admin,
      authorTimeMs: clock + 3,
      assertions: [{ relation: 'import', alias: 'release', sourceLogId: channelGenesis.logId, viewName: 'channel/production', sourceGenesis: channelGenesis, cut: cut1, proofs: incompleteBundle }],
    }) })
    expect(incRes.ok).toBe(false)
    if (!incRes.ok) expect(incRes.code).toBe('AUTHORITY_IMPORT_INCOMPLETE')

    // 3. Chunked pending-import assembly (2 chunks) + chunk-aware ingress coalescing
    const chunk0Payload = { ranges: [{ prefix: 'std/', proof: encodeProllyRangeProof(stdRange1.proof) }] }
    const chunk0Digest = computeImportChunkDigest(chunk0Payload)
    const chunk1Payload = {
      entries: [{ key: 'template/notes', proof: encodeProllyProof(tplLookup1.proof) }],
      ranges: [{ prefix: 'advisory/', proof: encodeProllyRangeProof(advRange1.proof) }],
    }
    const chunk1Digest = computeImportChunkDigest(chunk1Payload)

    // Submit chunk 0 (partial: true)
    const c0Res = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: admin,
      authorTimeMs: clock + 10,
      assertions: [{
        relation: 'import',
        alias: 'release',
        sourceLogId: channelGenesis.logId,
        viewName: 'channel/production',
        sourceGenesis: channelGenesis,
        cut: cut1,
        proofs: { ...chunk0Payload, chunk: { chunkIndex: 0, chunkCount: 2, chunkDigest: chunk0Digest, partial: true } },
      }],
    }) })
    expect(c0Res.ok).toBe(true)

    // Duplicate chunk 0 from same author coalesces cleanly without failing
    const c0Dup = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: admin,
      authorTimeMs: clock + 11,
      assertions: [{
        relation: 'import',
        alias: 'release',
        sourceLogId: channelGenesis.logId,
        viewName: 'channel/production',
        cut: cut1,
        proofs: { ...chunk0Payload, chunk: { chunkIndex: 0, chunkCount: 2, chunkDigest: chunk0Digest, partial: true } },
      }],
    }) })
    expect(c0Dup.ok).toBe(true)
    if (c0Dup.ok) expect(c0Dup.deduplicated).toBe(true)

    // Completing chunk 1 MUST NOT be dropped by deduplication — commits atomically!
    const c1Res = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: admin,
      authorTimeMs: clock + 12,
      assertions: [{
        relation: 'import',
        alias: 'release',
        sourceLogId: channelGenesis.logId,
        viewName: 'channel/production',
        cut: cut1,
        proofs: { ...chunk1Payload, chunk: { chunkIndex: 1, chunkCount: 2, chunkDigest: chunk1Digest, partial: false } },
      }],
    }) })
    expect(c1Res.ok).toBe(true)
    if (c1Res.ok) expect(c1Res.deduplicated).toBeUndefined()

    // Duplicate complete relay from reader coalesces cleanly (`deduplicated: true`)
    const fullRelay = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: reader,
      authorTimeMs: clock + 15,
      assertions: [{
        relation: 'import',
        alias: 'release',
        sourceLogId: channelGenesis.logId,
        viewName: 'channel/production',
        cut: cut1,
        proofs: {
          entries: [{ key: 'template/notes', proof: encodeProllyProof(tplLookup1.proof) }],
          ranges: [
            { prefix: 'std/', proof: encodeProllyRangeProof(stdRange1.proof) },
            { prefix: 'advisory/', proof: encodeProllyRangeProof(advRange1.proof) },
          ],
        },
      }],
    }) })
    expect(fullRelay.ok).toBe(true)
    if (fullRelay.ok) expect(fullRelay.deduplicated).toBe(true)

    // 4. Soak activation: `advisory/adv-1` (critical) activated immediately; `std/notes` is soaking until 15_100
    // Premature `track_activate` at 10_300 is rejected (`TRACK_SOAK_NOT_ELAPSED`)
    clock = 10_300
    const earlyAct = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: reader,
      authorTimeMs: clock,
      assertions: [{ relation: 'track_activate', trackId: 'main', key: 'std/notes', seq: 1 }],
    }) })
    expect(earlyAct.ok).toBe(false)
    if (!earlyAct.ok) expect(earlyAct.code).toBe('TRACK_SOAK_NOT_ELAPSED')

    await app.sync()
    await app.session.publishVotes()
    clock = 15_200
    const noProof = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId, author: reader, authorTimeMs: clock,
      assertions: [{ relation: 'track_activate', trackId: 'main', key: 'std/notes', seq: 1 }],
    }) })
    expect(noProof.ok).toBe(false)
    await app.session.publishVotes()
    const anchor = await certifyDomain(modules, {
      genesis: pageGenesis, domain: 'authority', authorityFacts: app.session.heldEntries('authority')!,
      facts: [], ...await votesFor(app.session, 'authority'),
    })
    const finality = await collectReleaseEvidence(modules, anchor.ref)
    const okAct = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: reader,
      authorTimeMs: clock,
      assertions: [{ relation: 'track_activate', finality, trackId: 'main', key: 'std/notes', seq: 1 }],
    }) })
    expect(okAct).toMatchObject({ ok: true })
    clock += 10
    await app.sync()
    if (scenario === 'missing') {
      expect(app.session.interruptedFolds.get('app')?.message).toContain('TRACK_CONTENT_MISSING')
      await app.cas.putManyVerified(migrationNodes)
      await app.session.publishContent([migration])
      await app.sync()
      expect(app.session.interruptedFolds.has('app')).toBe(false)
    }
    if (fail) {
      expect(app.session.interruptedFolds.get('app')?.message).toContain('TRACK_MIGRATION_FAILED')
      await app.close()
      return
    }
    expect(app.session.bindings().find(b => b.topics.includes('notes'))?.module).toBe(stdEntry.pkgRef)
    expect((await (await app.submit({ updates: [{ topic: 'notes', command: 'add', input: {} }] })).materialized()).outcome).toBe('accepted')
    expect(await app.query('notes', {})).toBe(12)
    await app.sync()
    const replica = await open()
    await replica.sync()
    expect(await replica.query('notes', {})).toBe(12)
    await replica.close()
    await app.close()

    // Duplicate `track_activate` coalesces cleanly
    const dupAct = await handIn(host, pageGenesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: pageGenesis.logId,
      author: admin,
      authorTimeMs: clock + 1,
      assertions: [{ relation: 'track_activate', trackId: 'main', key: 'std/notes', seq: 1 }],
    }) })
    expect(dupAct.ok).toBe(true)
    if (dupAct.ok) expect(dupAct.deduplicated).toBe(true)
  })

  it('derives a channel quorum by count from a key committee only: a weighted committee goes to the creator, as a roles-only policy does', () => {
    const [owner, m1, m2, m3] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const genesis = (keys: readonly unknown[]) => ({ creator: owner.id, settlement: { signers: { keys }, quorum: 2 } })
    const keys = [m1, m2, m3].map(m => m.id)
    expect(deriveInitialQuorumFromGenesis(genesis(keys), 'channel/main')).toEqual({ authoritySeq: 0, signers: [m1.id, m2.id, m3.id].sort(), threshold: 2 })
    // One key weighs 3: two of three by count is not this committee's quorum
    expect(deriveInitialQuorumFromGenesis(genesis([{ key: keys[0], weight: 3 }, keys[1], keys[2]]), 'channel/main'))
      .toEqual({ authoritySeq: 0, signers: [owner.id], threshold: 1 })
  })

  it('enforces private-channel confidentiality boundary and schema-safe migration / rollback decisions', () => {
    const publicRule = defaultTrackRule({ sourceLogId: 'a'.repeat(64) })

    // Private channel targeting public destination without declassify is refused
    const privLeak = verifyPrivateChannelTrackPayload({
      committedViewRoot: 'b'.repeat(64),
      viewName: 'channel/production',
      rule: publicRule,
      bundle: {},
    })
    expect(privLeak.ok).toBe(false)
    if (!privLeak.ok) expect(privLeak.reason).toContain('TRACK_PRIVATE_TO_PUBLIC_FORBIDDEN')

    expect(evaluateTrackedEntryActivation({
      rule: { ...publicRule, delayMs: 2000 }, entry: {
        version: '2.0.0', seq: 1, security: 'normal', publishedAtMs: 1000, revoked: false, migration: 'manual',
      }, currentSeq: 0, authorityFinalThroughMs: 1000, isSealed: false, isDetached: false,
    })).toMatchObject({ action: 'hold', code: 'TRACK_MIGRATION_REQUIRED' })

    // Schema-incompatible emergency rollback without reverse migrationProgram holds (`TRACK_ROLLBACK_MIGRATION_REQUIRED`)
    const rollbackEntry: ReleaseChannelEntry = {
      version: '1.0.0',
      seq: 3,
      stateSchemaVersion: '1',
      compatibleSchemaVersions: ['1'],
      migration: 'none',
      security: 'critical',
      publishedAtMs: 1_000,
      revoked: false,
    }
    expect(evaluateTrackedEntryActivation({
      rule: publicRule,
      entry: rollbackEntry,
      currentSeq: 2,
      currentSchemaVersion: '2',
      authorityFinalThroughMs: 1_000,
      isSealed: false,
      isDetached: false,
    })).toEqual({ action: 'hold', code: 'TRACK_ROLLBACK_MIGRATION_REQUIRED' })

    // Same rollback WITH a matching reverse migrationProgram activates as `auto-drv`!
    const rollbackWithReverse: ReleaseChannelEntry = {
      ...rollbackEntry,
      migration: 'auto-drv',
      migrationProgram: {
        pkgRef: `cas:sha256-${'9'.repeat(64)}`,
        profile: 'quickjs-inline',
        fromSchemaVersions: ['2'],
        toSchemaVersion: '1',
      },
    }
    expect(evaluateTrackedEntryActivation({
      rule: publicRule,
      entry: rollbackWithReverse,
      currentSeq: 2,
      currentSchemaVersion: '2',
      authorityFinalThroughMs: 1_000,
      isSealed: false,
      isDetached: false,
    })).toEqual({ action: 'activate', mode: 'auto-drv', seq: 3 })
  })

  it('replays the finalized release stream and rejects a substituted root', async () => {
    let clock = 5000
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner, finality: { signers: { keys: [owner.id] }, quorum: 1, slackMs: 50, intervalMs: 0 },
      domains: [{ domain: 'release', isDefaultDomain: true, topics: ['releases'] }],
    })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, now: () => clock, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      const { QuickJsSandbox, seedStandardModules } = await import('@chronolog/materializer')
      const { createPageObservation, pageObservationId } = await import('./page-observation.js')
      const { releaseProjectionRef, verifyReleaseEvidence } = await import('./release-observation.js')
      const { buildProllyTree, proveProllyRange } = await import('@chronolog/prolly')
      const cas = app.cas
      const module = (await seedStandardModules(cas))['chronolog/release-channel']!
      const viewName = 'channel/production'
      const domain = 'release'
      const initialState = { streams: { [viewName]: { 'std/example': { seq: 1 } } } }
      expect((await app.session.bindTopic({ topic: 'releases', domain, module, initialState })).ok).toBe(true)
      await app.sync()
      await app.session.publishVotes()
      clock += 500
      await app.session.publishVotes()
      const authority = app.session.heldEntries('authority')!
      const facts = app.session.heldEntries(domain) ?? []
      const final = await certifyDomain(cas, { genesis, domain, authorityFacts: authority, facts,
        ...await votesFor(app.session, domain) })
      const projection = { kind: 'query', topic: 'releases', input: { kind: 'stream', stream: viewName } } as const
      const packet = await createPageObservation({ genesis, domain, authority, facts, projection, programCas: cas, sandbox: new QuickJsSandbox() })
      await cas.putManyVerified(packet.nodes.map(n => ({ ...n, partition: 'public' as const })))
      const root = await buildProllyTree(cas, [{ key: utf8('std/example'), value: jsonBytes({ seq: 1 }) }], { keyMode: 'order-keyed', domain: 'export:' + viewName })
      const cutTimeMs = app.session.finality(domain).finalThroughMs!
      const destination = await createLog(host, {
        creator: owner, track: { sourceLogId: genesis.logId, authPolicy: 'observation', keys: ['std/*'] },
      })
      const range = await proveProllyRange(cas, root, { prefix: utf8('std/') })
      for (const viewRoot of [root, 'd'.repeat(64)]) {
        const { certificateRef, cut } = await putReleaseObservationCertificate(cas, {
          format: RELEASE_OBSERVATION_FORMAT, sourceLogId: genesis.logId, domain, viewName, viewRoot, cutTimeMs,
          profile: 'release-replay/v1', finalityCertRef: final.ref, observationCertRef: pageObservationId(packet.certificate),
          projectionProgramRef: releaseProjectionRef(projection), authorityCutThroughMs: app.session.finality('authority').finalThroughMs!,
          domainCutThroughMs: cutTimeMs, coverageCount: final.accepted.size, acceptedFactsRoot: final.certificate.decided.accepted,
        })
        const result = await verifyReleaseObservation(cas, certificateRef)
        expect(result.valid, result.reason).toBe(viewRoot === root)
        const evidence = await collectReleaseEvidence(cas, certificateRef)
        expect(await verifyReleaseEvidence(evidence, genesis.logId, cut)).toBe(viewRoot === root ? cutTimeMs : null)
        if (viewRoot === root) {
          const relay = (includeEvidence: boolean) => handIn(host, destination.logId, { domain: 'authority', ...createAuthorityEntry({
            logId: destination.logId, author: owner, authorTimeMs: ++clock,
            assertions: [{ relation: 'import', alias: 'release', sourceLogId: genesis.logId, sourceGenesis: { ...genesis }, viewName, cut,
              proofs: { ranges: [{ prefix: 'std/', proof: encodeProllyRangeProof(range) }], ...(includeEvidence ? { observation: evidence } : {}) } }],
          }) })
          expect(await relay(false)).toMatchObject({ ok: false, code: 'AUTHORITY_TRACK_AUTH_POLICY' })
          expect(await relay(true)).toMatchObject({ ok: true })
        }
      }
    } finally { await app.close() }
  })

  it('refuses a release observation of another log, and a manual rebind detaches a tracked topic', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const dummyRef = `cas:sha256-${await cas.put(utf8('{}'), [], 'public')}`
    const sourceLogId = 'c'.repeat(64)
    const { certificateRef, cut } = await putReleaseObservationCertificate(cas, {
      format: RELEASE_OBSERVATION_FORMAT,
      sourceLogId,
      domain: 'release',
      viewName: 'channel/production',
      viewRoot: 'd'.repeat(64),
      cutTimeMs: 2_000,
      profile: 'release-replay/v1',
      finalityCertRef: dummyRef,
      observationCertRef: dummyRef,
      projectionProgramRef: dummyRef,
      authorityCutThroughMs: 2_000,
      domainCutThroughMs: 2_000,
      coverageCount: 1,
      acceptedFactsRoot: dummyRef,
    })
    // Mismatched sourceLogId fails closed before replay
    const mismatch = await verifyReleaseObservation(cas, certificateRef, { expectedSourceLogId: 'e'.repeat(64) })
    expect(mismatch.valid).toBe(false)
    expect(mismatch.reason).toContain('sourceLogId mismatch')
    // Dummy finality cert fails closed at finality verification
    const badFinality = await verifyReleaseObservation(cas, certificateRef, { expectedCut: cut })
    expect(badFinality.valid).toBe(false)

    // Rebind auto-detach: manually rebinding a tracked topic marks it detached (`policy: 'manual'`)
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })
    const rule = defaultTrackRule({
      sourceLogId,
      keys: ['std/notes'],
    })
    const tRes = await handIn(host, genesis.logId, { domain: 'authority', ...createAuthorityEntry({
      logId: genesis.logId,
      author: owner,
      authorTimeMs: Date.now(),
      assertions: [{ relation: 'track', id: 'main', rule }],
    }) })
    expect(tRes.ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await app.sync()
      const mod1 = await app.cas.put(utf8('export default { reduce(s) { return { ok: true, state: s } } } // 1'), [], 'public')
      const mod2 = await app.cas.put(utf8('export default { reduce(s) { return { ok: true, state: s } } } // 2'), [], 'public')
      await app.session.publishContent([mod1, mod2])
      await app.session.bindTopic({ domain: 'app', topic: 'notes', module: `cas:sha256-${mod1}`, exportName: 'default' })
      await app.session.rebindTopic({ topic: 'notes', module: `cas:sha256-${mod2}`, exportName: 'default' })
      await app.sync()
      expect(app.session.authority?.latest().registers.tracks?.get('main')?.detachedTargets.has('topic:notes')).toBe(true)
    } finally {
      await app.close()
    }
  })
})
