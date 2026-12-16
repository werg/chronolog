import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, encodeGitCommitPayload, MemoryBytesStore, sha1Hex } from '@chronolog/records'
import {
  signQuorumRotationCert,
  admitPrincipal,
  ChannelFollowerPool,
  createLog,
  createLogIdentity,
  defaultTrackRule,
  LogApplicationSession,
  LogService,
  notaryPolicy,
} from '@chronolog/peer-session'
import {
  chunkCommitsForPush,
  createGitRemoteState,
  createReleaseChannelLog,
  handleGitRemoteControlLine,
  instantiateLocalMigrationDerivation,
  parseChronologGitUrl,
  parseGitRemotePushOptions,
  planGitMirror,
  publishPinnedSdkTree,
  RELEASE_STREAMS,
  ReleaseChannelClient,
  runCli,
  runDeterministicThreeWayMerge,
  verifyOuterShellArtifact,
} from './index.js'

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64')

describe('Workstreams C & D: Chronolog-as-Git dev -> staging -> production, upgrade planner, and VM upgrade runners', () => {
  it('changes an enrolled release roster only with a contiguous outgoing quorum certificate', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const devices = Array.from({ length: 4 }, () => createLogIdentity())
    const keys = devices.map(device => device.publicKeyHex)
    const creator = devices[0]!
    const genesis = await createReleaseChannelLog(host, { creator })
    for (const principalHex of keys.slice(1)) await admitPrincipal(host, genesis.logId, { admitter: creator, principalHex, role: 'admin' })
    const session = await LogApplicationSession.open({ genesis, identity: creator, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      const client = await ReleaseChannelClient.bind(session)
      await client.configure({ maintainers: keys.slice(0, 3), quorumThreshold: 2 })
      await expect(client.configure({ quorumThreshold: 1 })).rejects.toThrow('rotation_required')
      const body = { logId: genesis.logId, authoritySeq: 1, nextSigners: [keys[0]!, keys[1]!, keys[3]!].sort(), nextThreshold: 2, effectiveAtMs: Date.now() }
      const cert = signQuorumRotationCert(devices.slice(0, 2), body)
      const signatures = cert.signatures.map(s => ({ key: s.key, signature: bytesToHex(s.signature) }))
      const rotate = async (input: unknown) => (await (await session.submit({ updates: [{ topic: 'releases', command: 'rotate', input }] })).materialized()).outcome
      expect(await rotate({ ...body, signatures: [signatures[0], signatures[0]] })).toBe('rejected')
      expect(await rotate({ ...body, signatures, effectiveAtMs: body.effectiveAtMs - 1 })).toBe('rejected')
      expect(await rotate({ ...body, signatures })).toBe('accepted')
      expect(await rotate({ ...body, signatures })).toBe('rejected')
      expect(await session.query('releases', { kind: 'config' })).toMatchObject({ config: { maintainers: body.nextSigners, authoritySeq: 1 }, rotationChain: [{ ...body, signatures }] })
    } finally { await session.close() }
  }, 30000)

  it('runs the full dev -> staging -> production pipeline on one co-located domain, publishes quorum cuts, plans upgrades, and performs schema-safe emergency roll-forward yank', async () => {
    const svcId = createLogIdentity()
    const host = new LogService({ identity: svcId, store: new MemoryBytesStore() })
    const finality = notaryPolicy(svcId.publicKeyHex, { slackMs: 500, intervalMs: 0 })

    const m1 = createLogIdentity()
    const m2 = createLogIdentity()
    const builder1 = createLogIdentity()
    const builder2 = createLogIdentity()
    const stagingVerifier = createLogIdentity()

    const channelFinality = { signers: { keys: [m1.publicKeyHex, m2.publicKeyHex] }, quorum: 2, slackMs: 500, intervalMs: 0 }
    const channelGenesis = await createReleaseChannelLog(host, { creator: m1, finality: channelFinality })
    await admitPrincipal(host, channelGenesis.logId, { admitter: m1, principalHex: m2.publicKeyHex, role: 'admin' })
    await admitPrincipal(host, channelGenesis.logId, { admitter: m1, principalHex: builder1.publicKeyHex, role: 'writer' })
    await admitPrincipal(host, channelGenesis.logId, { admitter: m1, principalHex: builder2.publicKeyHex, role: 'writer' })
    await admitPrincipal(host, channelGenesis.logId, { admitter: m1, principalHex: stagingVerifier.publicKeyHex, role: 'writer' })

    const open = (id: ReturnType<typeof createLogIdentity>) =>
      LogApplicationSession.open({ genesis: channelGenesis, identity: id, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })

    const [sM1, sM2, sB1, sB2, sVer] = await Promise.all([open(m1), open(m2), open(builder1), open(builder2), open(stagingVerifier)])
    try {
      const cM1 = await ReleaseChannelClient.bind(sM1)
      await Promise.all([sM2.sync(), sB1.sync(), sB2.sync(), sVer.sync()])
      const cM2 = new ReleaseChannelClient(sM2)
      const cB1 = new ReleaseChannelClient(sB1)
      const cB2 = new ReleaseChannelClient(sB2)
      const cVer = new ReleaseChannelClient(sVer)

      // 1. Configure 2-of-2 maintainer quorum, >=2 independent builders, and required staging verifier
      await cM1.configure({
        maintainers: [m1.publicKeyHex, m2.publicKeyHex],
        quorumThreshold: 2,
        minBuilders: 2,
        builders: [builder1.publicKeyHex, builder2.publicKeyHex],
        requiredStagingVerifiers: [stagingVerifier.publicKeyHex],
      })

      // 2. Push a lossless Git commit to `refs/heads/main` and a proposal to `refs/proposals/p1` + note to `refs/notes/derivations`
      const treeBlob = await sM1.cas.put(utf8('tree:v1'), [], 'public')
      await sM1.session.publishContent([treeBlob])
      const who = { name: 'Maintainer', email: 'm@chronolog.dev', timestampSec: 1_760_000_000, tzOffset: '+0000' }
      const rawCommit = encodeGitCommitPayload({ treeSha: sha1Hex(utf8('tree:v1')), parents: [], author: who, committer: who, message: 'Release 1.0.0\n' })
      const commitSha = sha1Hex(new Uint8Array([...utf8(`commit ${rawCommit.byteLength}\0`), ...rawCommit]))
      const item = {
        sha: commitSha,
        raw: b64(rawCommit),
        treeHash: '1'.repeat(64),
        files: 1,
        bytes: 7,
        treeRef: { profile: 'chronolog-blob-v2', visibility: 'public', hash: treeBlob, bytes: 7, mediaType: 'application/vnd.chronolog.source-tree+json' },
      }
      for (const ref of ['refs/heads/main', 'refs/proposals/p1', 'refs/notes/derivations']) {
        const pushRes = await (await sM1.submit({
          updates: [{ topic: 'source', input: { action: 'push', ref, expectedOldSha: null, newSha: commitSha, commits: [item] } }],
        })).materialized()
        expect(pushRes.outcome).toBe('accepted')
      }
      await sM1.sync()

      // 3. Stage v1.0.0 onto `channel/staging` (direct stage to `channel/production` is refused under quorum!)
      const binaryBytes = utf8('tendril-binary-v1.0.0')
      const binarySha256 = bytesToHex(sha256Sync(binaryBytes))
      const pkg1Hash = await sM1.cas.put(utf8('export default { reduce(s) { return { ok: true, state: s } } } // v1.0.0'), [], 'public')
      const pkg2Hash = await sM1.cas.put(utf8('export default { reduce(s) { return { ok: true, state: s } } } // v1.1.0'), [], 'public')
      await sM1.session.publishContent([pkg1Hash, pkg2Hash])

      await expect(cM1.stage(RELEASE_STREAMS.production, [{ key: 'std/notes', version: '1.0.0', commitSha }])).rejects.toThrow('release:production_requires_quorum_promote')

      await cM1.stage(RELEASE_STREAMS.staging, [
        { key: 'std/notes', version: '1.0.0', commitSha, pkgRef: `cas:sha256-${pkg1Hash}`, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'] },
        { key: 'shell/tendril-cli/linux-x64', version: '1.0.0', commitSha, sha256: binarySha256, urls: ['https://mirror.example/tendril-1.0.0.tar.gz'] },
      ])
      await Promise.all([sM2.sync(), sB1.sync(), sB2.sync(), sVer.sync()])

      // 4. Two independent builders attest matching artifact hashes + staging verifier posts `pass`
      await expect(cM1.recordBuild({ commitSha, key: 'std/notes', artifactHash: pkg1Hash })).rejects.toThrow('release:not_a_builder')
      const bypass = await sM1.submit({ updates: [{ topic: 'packages', command: 'publish',
        input: { action: 'publish', name: 'std/notes', version: '1.0.0', pkgRef: 'cas:sha256-' + pkg2Hash } }] })
      expect((await bypass.materialized()).rejectionCode).toBe('registry:promotion_required')
      await expect(cB1.recordBuild({ commitSha, key: 'std/notes', artifactHash: pkg2Hash })).rejects.toThrow('release:artifact_mismatch')
      for (const builder of [cB1, cB2]) await builder.recordBuild({ commitSha, key: 'std/notes', artifactHash: pkg1Hash })
      await cB1.recordBuild({ commitSha, key: 'shell/tendril-cli/linux-x64', artifactHash: binarySha256 })
      await cB2.recordBuild({ commitSha, key: 'shell/tendril-cli/linux-x64', artifactHash: binarySha256 })
      await cVer.recordAudit({ commitSha, verdict: 'pass', stream: RELEASE_STREAMS.staging, notes: '24h soak green' })
      await Promise.all([sM1.sync(), sM2.sync()])

      // 5. Maintainer 1 approves (1/2 -> not eligible yet), Maintainer 2 approves (2/2 -> auto-promotes to `channel/production`!)
      const st1 = await cM1.approve({ commitSha })
      expect(st1.quorumMet).toBe(false)
      expect(st1.promotionEligible).toBe(false)

      await sM2.sync()
      const st2 = await cM2.approve({ commitSha })
      expect(await sM2.query('source', { kind: 'resolve', ref: 'refs/heads/production' })).toMatchObject({ sha: commitSha })
      expect(await sM2.query('packages', { query: 'resolve', name: 'std/notes', version: '1.0.0' }))
        .toMatchObject({ pkgRef: 'cas:sha256-' + pkg1Hash })
      expect(st2.quorumMet).toBe(true)
      expect(st2.buildersMet).toBe(true)
      expect(st2.auditsMet).toBe(true)
      expect(st2.promotionEligible).toBe(true)

      await sM1.sync()
      await cM1.publishAdvisory({
        id: 'sec-2026-01',
        kind: 'security',
        severity: 'critical',
        title: 'Upgrade to 1.0.0',
        summary: 'Critical fix',
        action: 'tendril upgrade',
      })

      // 6. Publish quorum-signed `ExportedViewCut` for `channel/production`
      const { published } = await cM1.publishStreamCutQuorum(host, {
        stream: RELEASE_STREAMS.production,
        publisher: m1,
        approvers: [m1, m2],
      })
      expect(published.cut.v).toBe(2)

      // 7. Outer-shell binary verification against the quorum-settled `shell/tendril-cli/linux-x64` entry
      const prodEntries = Object.fromEntries(await cM1.streamEntries(RELEASE_STREAMS.production))
      expect(Object.keys(prodEntries)).toContain('shell/tendril-cli/linux-x64')
      expect(verifyOuterShellArtifact(binaryBytes, prodEntries['shell/tendril-cli/linux-x64']!).ok).toBe(true)
      expect(verifyOuterShellArtifact(utf8('tampered'), prodEntries['shell/tendril-cli/linux-x64']!).ok).toBe(false)

      // 8. Run `chronolog/upgrade-planner` on a downstream page log to produce canonical `UpgradePlan`
      const dstOwner = createLogIdentity()
      const dstGenesis = await createLog(host, {
        creator: dstOwner,
        finality,
        domains: [{ domain: 'app', isDefaultDomain: true, topics: ['planner'] }],
      })
      const dstApp = await LogApplicationSession.open({ genesis: dstGenesis, identity: dstOwner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      try {
        const { seedStandardModules } = await import('@chronolog/peer-session/kernel')
        const imports = await seedStandardModules(dstApp.cas)
        await dstApp.session.bindTopic({
          domain: 'app',
          topic: 'planner',
          module: imports['chronolog/upgrade-planner']!,
          exportName: 'upgradePlanner',
          imports,
        })
        const pool = new ChannelFollowerPool()
        const handle = pool.followTrack(defaultTrackRule({ sourceLogId: channelGenesis.logId, keys: ['std/*', 'shell/*', 'advisory/*'] }), {
          host,
          sourceGenesis: channelGenesis,
        })
        const snap = await handle.checkNow()
        const importedObj: Record<string, unknown> = {}
        for (const [, m] of snap.ranges) {
          for (const [k, v] of m) importedObj[k] = JSON.parse(new TextDecoder().decode(v))
        }
        const plan = await dstApp.query<{
          hasUpdates: boolean
          autoApply: { key: string }[]
          advisories: { id: string }[]
          shellUpdate: { to: string; sha256: string } | null
        }>('planner', {
          channel: RELEASE_STREAMS.production,
          importedEntries: importedObj,
          schemaVersions: { 'std/notes': '1' },
          shellPlatform: 'linux-x64',
          installedShellVersion: '0.9.0',
        })
        expect(plan.hasUpdates).toBe(true)
        expect(plan.autoApply.map(a => a.key)).toContain('std/notes')
        expect(plan.advisories.map(a => a.id)).toContain('sec-2026-01')
        expect(plan.shellUpdate?.to).toBe('1.0.0')
        expect(plan.shellUpdate?.sha256).toBe(binarySha256)
        await pool.close()
      } finally {
        await dstApp.close()
      }

      // 9. Stage v1.1.0, promote, then yank back to v1.0.0 monotonically (seq increases!)
      await cM1.stage(RELEASE_STREAMS.staging, [
        { key: 'std/notes', version: '1.1.0', commitSha, pkgRef: `cas:sha256-${pkg2Hash}`, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'] },
      ])
      expect((await cM1.candidateStatus(commitSha)).promotionEligible).toBe(false)
      await expect(cM1.approve({ commitSha, candidateId: st2.candidateId })).rejects.toThrow('release:stale_candidate')
      await Promise.all([sB1.sync(), sB2.sync(), sVer.sync()])
      for (const builder of [cB1, cB2]) {
        await builder.recordBuild({ commitSha, key: 'std/notes', artifactHash: pkg2Hash })
        await builder.recordBuild({ commitSha, key: 'shell/tendril-cli/linux-x64', artifactHash: binarySha256 })
      }
      await cVer.recordAudit({ commitSha, verdict: 'pass' })
      await Promise.all([sM1.sync(), sM2.sync()])
      await cM1.approve({ commitSha })
      await sM2.sync()
      await cM2.approve({ commitSha })
      await sM1.sync()
      await cM1.yank({ stream: RELEASE_STREAMS.production, key: 'std/notes', rollbackToVersion: '1.0.0' })
      const afterYank = Object.fromEntries(await cM1.streamEntries(RELEASE_STREAMS.production))
      expect(afterYank['std/notes']!.version).toBe('1.0.0')
      expect(afterYank['std/notes']!.security).toBe('critical')
      expect(afterYank['std/notes']!.seq).toBeGreaterThan(2)
    } finally {
      await Promise.all([sM1.close(), sM2.close(), sB1.close(), sB2.close(), sVer.close()])
    }
  }, 60_000)

  it('supports git-remote-chronolog URLs, blob:none partial clones, >64-commit chunking, local migration instantiation, 3-way merges, and CAS-pinned SDK trees', async () => {
    const id = 'a'.repeat(64)
    expect(parseChronologGitUrl(`chronolog://${id}`)).toEqual({ transport: 'local', logId: id, hostUrl: null, branch: null })
    expect(parseChronologGitUrl(`chronolog+peer://${id}/staging`)).toEqual({ transport: 'peer', logId: id, hostUrl: null, branch: 'staging' })
    expect(parseChronologGitUrl(`chronolog+https://chronolog.dev/logs/${id}`)).toEqual({ transport: 'https', logId: id, hostUrl: 'https://chronolog.dev', branch: null })

    const pushOpts = parseGitRemotePushOptions(['ci', 'propose', 'stage=staging', 'publish'])
    expect(pushOpts).toMatchObject({ ci: true, propose: true, stageStream: 'channel/staging', publish: true })

    const state = createGitRemoteState()
    expect(handleGitRemoteControlLine('capabilities', state)).toContain('filter')
    expect(handleGitRemoteControlLine('option filter blob:none', state)).toEqual(['ok'])
    expect(state.filterBlobNone).toBe(true)

    const chunks = chunkCommitsForPush(Array.from({ length: 130 }, (_, i) => i), 'refs/heads/main', null, 'b'.repeat(40))
    expect(chunks).toHaveLength(3)
    expect(chunks[0]!.moveRef).toBe(false)
    expect(chunks[1]!.moveRef).toBe(false)
    expect(chunks[2]!.moveRef).toBe(true)

    const mirrorPlan = planGitMirror(
      { 'refs/heads/main': '1'.repeat(40), 'refs/heads/production': '2'.repeat(40) },
      { 'refs/heads/main': '1'.repeat(40), 'refs/heads/old': '3'.repeat(40) },
      { prune: true },
    )
    expect(mirrorPlan.inSync).toEqual(['refs/heads/main'])
    expect(mirrorPlan.pushRefs).toEqual([{ ref: 'refs/heads/production', sha: '2'.repeat(40) }])
    expect(mirrorPlan.deleteRefs).toEqual(['refs/heads/old'])

    // Locally instantiated migration derivation differs per downstream state root S_before!
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const mp = { pkgRef: `cas:sha256-${'7'.repeat(64)}`, profile: 'wasi-proc-v3' as const, fromSchemaVersions: ['1'], toSchemaVersion: '2' }
    const dA = await instantiateLocalMigrationDerivation(cas, { migrationProgram: mp, preMigrationStateRef: `cas:sha256-${'1'.repeat(64)}`, currentSchemaVersion: '1' })
    const dB = await instantiateLocalMigrationDerivation(cas, { migrationProgram: mp, preMigrationStateRef: `cas:sha256-${'2'.repeat(64)}`, currentSchemaVersion: '1' })
    expect(dA.drvRef).not.toBe(dB.drvRef)

    // Clean 3-way merge + conflict detection
    const clean = runDeterministicThreeWayMerge({
      baseFiles: { 'page.mjs': utf8('const a = 1;\nconst mid = 0;\nconst b = 2;\n') },
      localFiles: { 'page.mjs': utf8('const a = 10;\nconst mid = 0;\nconst b = 2;\n'), 'local.txt': utf8('hi') },
      upstreamFiles: { 'page.mjs': utf8('const a = 1;\nconst mid = 0;\nconst b = 20;\n'), 'up.txt': utf8('new') },
    })
    expect(clean.clean).toBe(true)
    expect(new TextDecoder().decode(clean.mergedFiles['page.mjs'])).toBe('const a = 10;\nconst mid = 0;\nconst b = 20;\n')

    const conflicted = runDeterministicThreeWayMerge({
      baseFiles: { 'page.mjs': utf8('const x = 1;\n') },
      localFiles: { 'page.mjs': utf8('const x = 2;\n') },
      upstreamFiles: { 'page.mjs': utf8('const x = 3;\n') },
    })
    expect(conflicted.clean).toBe(false)
    expect(conflicted.conflicts[0]!.reason).toBe('content_conflict')

    // CAS-pinned runtime SDK tree with SRI hashes
    const sdk = await publishPinnedSdkTree(
      cas,
      { 'core.mjs': utf8('export const v = 1;\n'), 'kit.mjs': utf8('export const k = 2;\n') },
      { specifiers: { '@tendriller/core': 'core.mjs', '@tendriller/kit': 'kit.mjs' } },
    )
    expect(sdk.treeRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    expect(sdk.integrity['/_tendril/sdk/core.mjs']).toMatch(/^sha256-/u)
    expect(sdk.importMap['@tendriller/core']).toBe('/_tendril/sdk/core.mjs')

    // CLI smoke check
    let stdout = ''
    expect(await runCli(['git-remote', 'parse-url', `chronolog://${id}`], { stdout: t => { stdout += t } })).toBe(0)
    expect(JSON.parse(stdout).transport).toBe('local')
  })
})

it('only explicit owner CI can accept one builder and it requires a distinct executor', async () => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const creator = createLogIdentity()
  const ci = createLogIdentity(), executor = ci.publicKeyHex
  const genesis = await createReleaseChannelLog(host, { creator })
  await admitPrincipal(host, genesis.logId, { admitter: creator, principalHex: executor, role: 'writer' })
  const session = await LogApplicationSession.open({ genesis, identity: creator, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    const client = await ReleaseChannelClient.bind(session)
    const source = 'a'.repeat(40)
    expect((await client.candidateStatus(source)).minBuilders).toBe(2)
    const config = { ownerCI: creator.publicKeyHex, maintainers: [executor], quorumThreshold: 1,
      builders: [executor], requiredStagingVerifiers: [executor], minBuilders: 1 }
    await expect(client.configure({ ...config, builders: [creator.publicKeyHex] })).rejects.toThrow('owner_ci_policy')
    await client.configure(config)
    const status = await client.candidateStatus(source)
    expect(status.minBuilders).toBe(1)
    expect(status.buildersMet).toBe(false)
    expect(status.promotionEligible).toBe(false)
    const treeBlob = await session.cas.put(utf8('tree:v1'), [], 'public')
    await session.session.publishContent([treeBlob])
    const who = { name: 'Maintainer', email: 'm@chronolog.dev', timestampSec: 1_760_000_000, tzOffset: '+0000' }
    const rawCommit = encodeGitCommitPayload({ treeSha: sha1Hex(utf8('tree:v1')), parents: [], author: who, committer: who, message: 'Release 1.0.0\n' })
    const commitSha = sha1Hex(new Uint8Array([...utf8(`commit ${rawCommit.byteLength}\0`), ...rawCommit]))
    const item = {
      sha: commitSha,
      raw: b64(rawCommit),
      treeHash: '1'.repeat(64),
      files: 1,
      bytes: 7,
      treeRef: { profile: 'chronolog-blob-v2', visibility: 'public', hash: treeBlob, bytes: 7, mediaType: 'application/vnd.chronolog.source-tree+json' },
    }
    for (const ref of ['refs/heads/main']) {
      const pushRes = await (await session.submit({
        updates: [{ topic: 'source', input: { action: 'push', ref, expectedOldSha: null, newSha: commitSha, commits: [item] } }],
      })).materialized()
      expect(pushRes.outcome).toBe('accepted')
    }
    await session.sync()

    const runner = await LogApplicationSession.open({ genesis, identity: ci, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await runner.sync()
      const job = new ReleaseChannelClient(runner)
      const key = 'shell/tendril-cli/linux-x64', artifactHash = '2'.repeat(64)
      const entry = { key, version: '1.0.0', commitSha, sha256: artifactHash, urls: ['https://mirror.example/cli.tgz'] }
      await expect(job.stage(RELEASE_STREAMS.staging, [{ ...entry, commitSha: source }])).rejects.toThrow('source:release_main_required')
      await job.stage(RELEASE_STREAMS.staging, [entry])
      await job.recordBuild({ commitSha, key, artifactHash })
      await job.recordAudit({ commitSha, verdict: 'pass' })
      expect((await job.approve({ commitSha })).promotionEligible).toBe(true)
      expect((await job.streamEntries(RELEASE_STREAMS.production))[0]?.[1].commitSha).toBe(commitSha)
    } finally { await runner.close() }
  } finally { await session.close() }
})
