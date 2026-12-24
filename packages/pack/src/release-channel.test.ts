import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { casRef, encodeGitCommitPayload, MemoryBytesStore, sha1Hex } from '@chronolog/records'
import {
  signQuorumRotationCert,
  admitPrincipal,
  createLog,
  createLogIdentity,
  defaultTrackRule,
  LogApplicationSession,
  LogService,
  notaryPolicy,
} from '@chronolog/peer-session'
import { ChannelFollowerPool } from '@chronolog/peer-session/proofs'
import {
  chunkCommitsForPush,
  createReleaseChannelLog,
  parseChronologGitUrl,
  parseGitRemotePushOptions,
  planGitMirror,
  RELEASE_STREAMS,
  ReleaseChannelClient,
  runDeterministicThreeWayMerge,
  verifyOuterShellArtifact,
} from './index.js'

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64')

describe('Chronolog-as-Git release channels', () => {
  it('changes an enrolled release roster only with a contiguous outgoing quorum certificate', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const devices = Array.from({ length: 4 }, () => createLogIdentity())
    const keys = devices.map(device => device.id)
    const creator = devices[0]!
    const genesis = await createReleaseChannelLog(host, { creator })
    for (const principalHex of keys.slice(1)) await admitPrincipal(host, genesis.logId, { admitter: creator, principalHex, role: 'admin' })
    const session = await LogApplicationSession.open({ genesis, identity: creator, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      const client = await ReleaseChannelClient.bind(session)
      await client.configure({ maintainers: keys.slice(0, 3), quorumThreshold: 2 })
      await expect(client.configure({ quorumThreshold: 1 })).rejects.toThrow('rotation_required')
      const body = { logId: genesis.logId, authoritySeq: 1, nextSigners: [0, 1, 3].map(i => devices[i]!.id).sort(), nextThreshold: 2, effectiveAtMs: Date.now() }
      const cert = signQuorumRotationCert(devices.slice(0, 2), body)
      const signatures = cert.signatures.map(s => ({ key: bytesToHex(s.key), signature: bytesToHex(s.signature) }))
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

    // A proposal that both signers see later than this is refused, and with it all that builds on it: on a busy
    // machine half a second was too short
    const channelFinality = { signers: { keys: [m1.id, m2.id] }, quorum: 2, slackMs: 30_000, intervalMs: 0 }
    const channelGenesis = await createReleaseChannelLog(host, { creator: m1, finality: channelFinality })
    await admitPrincipal(host, channelGenesis.logId, { admitter: m1, principalHex: m2.id, role: 'admin' })
    await admitPrincipal(host, channelGenesis.logId, { admitter: m1, principalHex: builder1.id, role: 'writer' })
    await admitPrincipal(host, channelGenesis.logId, { admitter: m1, principalHex: builder2.id, role: 'writer' })
    await admitPrincipal(host, channelGenesis.logId, { admitter: m1, principalHex: stagingVerifier.id, role: 'writer' })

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
        files: 1,
        bytes: 7,
        treeRef: casRef(treeBlob),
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

      await sB1.sync()
      await expect(cB1.stage(RELEASE_STREAMS.staging, [{ key: 'std/notes', version: '1.0.0', commitSha }])).rejects.toThrow('release:publisher_required')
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
      // The one approval that decides moves the refs by itself, also where its author used the same request before for something else
      const { candidateId } = await cM2.candidateStatus(commitSha)
      const note = { action: 'push', ref: 'refs/notes/derivations', expectedOldSha: commitSha, newSha: commitSha, commits: [] }
      for (const operationId of ['decides', 'decides:0', 'decides:1', 'decides:2']) {
        if (operationId !== 'decides') expect((await (await sM2.submit({ operationId, updates: [{ topic: 'source', input: note }] })).materialized()).outcome).toBe('accepted')
      }
      const decides = await sM2.submit({ operationId: 'decides', updates: [{ topic: 'releases', command: 'approve', input: { commitSha, candidateId } }] })
      expect((await decides.materialized()).outcome).toBe('accepted')
      await sM2.sync()
      const st2 = await cM2.candidateStatus(commitSha)
      expect(await sM2.query('source', { kind: 'resolve', ref: 'refs/heads/production' })).toMatchObject({ sha: commitSha })
      expect(await sM2.query('packages', { query: 'resolve', name: 'std/notes', version: '1.0.0' }))
        .toMatchObject({ pkgRef: 'cas:sha256-' + pkg1Hash })
      expect(st2.quorumMet).toBe(true)
      expect(st2.buildersMet).toBe(true)
      expect(st2.auditsMet).toBe(true)
      expect(st2.promotionEligible).toBe(true)

      await sM1.sync()
      // Nobody moves them or publishes on the strength of that approval: neither its author again nor another
      // maintainer who takes over its request's name, alone or with something harmless beside it
      expect(JSON.stringify(await sM1.query('releases', { kind: 'config' }))).not.toContain('staged')
      const forged = { source: { action: 'push', ref: 'refs/heads/production', expectedOldSha: null, newSha: commitSha, commits: [] },
        packages: { action: 'publish', name: 'std/notes', version: '1.0.1', pkgRef: 'cas:sha256-' + pkg1Hash } }
      const again = { topic: 'releases', command: 'approve', input: { commitSha, candidateId } }
      for (const s of [sM2, sM1]) {
        for (const [topic, code] of [['source', 'source:release_approval_required'], ['packages', 'registry:promotion_required']] as const) {
          const { action, ...args } = forged[topic]
          const write = { topic, command: action, input: forged[topic] }, hand = { topic, command: 'applyFrom', input: { action: 'applyFrom', topic: 'releases', commands: [{ command: action, arguments: args }] } }
          for (const [updates, reason] of [[[write], code], [[again, write], code], [[hand], `APPLY_ONLY_BY_FOLD:${topic}`], [[again, hand], `APPLY_ONLY_BY_FOLD:${topic}`]] as const) {
            const { provisionalOutcome } = await s.session.authorCommand({ domain: 'release', ...updates[0], more: updates.slice(1), request: { id: 'decides' } })
            expect(provisionalOutcome).toMatchObject({ status: 'rejected' })
            expect(s.session.getEngine('release').getOutcome(provisionalOutcome!.factId, updates.length - 1)).toMatchObject({ reason })
          }
        }
      }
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

  it('refuses traversing push options and branches, moves a chunked ref only with the last chunk, and plans a pruning mirror', () => {
    const id = 'a'.repeat(64)
    expect(parseGitRemotePushOptions(['stage=channel/beta/2']).stageStream).toBe('channel/beta/2')
    for (const stage of ['stage=', 'stage=channel/', 'stage=..', 'stage=channel/a/../b', 'stage=a//b']) {
      expect(() => parseGitRemotePushOptions([stage])).toThrow('CHRONOLOG_GIT_PUSH_OPTION_INVALID')
    }
    expect(parseChronologGitUrl(`chronolog://${id}/release/v1.2`).branch).toBe('release/v1.2')
    for (const branch of ['..', 'a/../b', 'a//b', 'a/', './a']) {
      expect(() => parseChronologGitUrl(`chronolog+peer://${id}/${branch}`)).toThrow('CHRONOLOG_GIT_URL_INVALID')
    }

    const chunks = chunkCommitsForPush(Array.from({ length: 130 }, (_, i) => i), 'refs/heads/main', null, 'b'.repeat(40))
    expect(chunks.map(c => c.moveRef)).toEqual([false, false, true])

    expect(planGitMirror(
      { 'refs/heads/main': '1'.repeat(40), 'refs/heads/production': '2'.repeat(40) },
      { 'refs/heads/main': '1'.repeat(40), 'refs/heads/old': '3'.repeat(40) },
      { prune: true },
    )).toEqual({ pushRefs: [{ ref: 'refs/heads/production', sha: '2'.repeat(40) }], deleteRefs: ['refs/heads/old'], inSync: ['refs/heads/main'] })
  })

  it('merges three ways, reports conflicts and never line-merges binary files', () => {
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

    // Binary files never line-merge: bytes that differ only where they are not UTF-8 would decode
    // alike, and a merge would write the replacement characters back
    const binary = runDeterministicThreeWayMerge({
      baseFiles: { 'icon.bin': Uint8Array.of(0xff, 0x0a, 0x01) },
      localFiles: { 'icon.bin': Uint8Array.of(0xfe, 0x0a, 0x01) },
      upstreamFiles: { 'icon.bin': Uint8Array.of(0xff, 0x0a, 0x02) },
    })
    expect(binary.clean).toBe(false)
    expect(binary.conflicts[0]!.reason).toBe('content_conflict')
    expect(binary.mergedFiles['icon.bin']).toBeUndefined()
  })
})
