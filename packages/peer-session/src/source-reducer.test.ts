import { describe, expect, it } from 'vitest'
import {
  ContentAddressedStore,
  MemoryBytesStore,
  computeGitCommitSha1,
  putSourceTreeToCas,
  readSourceTreeFromCas,
  type SourceCommitRecord,
  type SourceTopicState,
} from '@chronolog/records'
import { decodeOperationCore, decodeSignedOperation, operationIdDigest, type JsonValue } from '@chronolog/protocol'
import { replayBlindHostControl } from './blind-host.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import { openApplicationDevice } from './device.js'

async function makeCommit(
  cas: ContentAddressedStore,
  files: Record<string, string>,
  opts: {
    parents: string[]
    message: string
    timestampSec: number
    partition?: 'public' | 'private'
    fileModes?: Record<string, '100755' | '120000'>
  },
): Promise<{ commit: SourceCommitRecord; casNodes: { hash: string; bytes: Uint8Array; partition: 'public' | 'private' }[] }> {
  const partition = opts.partition ?? 'public'
  const stored = await putSourceTreeToCas(cas, files, partition, opts.fileModes)
  const identity = { name: 'Dev', email: 'dev@example.com', timestampSec: opts.timestampSec, tzOffset: '+0000' }
  const gitSha = computeGitCommitSha1({
    treeSha: stored.treeSha,
    parents: opts.parents,
    author: identity,
    committer: identity,
    message: opts.message,
  })
  const commit: SourceCommitRecord = {
    gitSha,
    treeSha: stored.treeSha,
    treeRef: stored.treeRef,
    ...(opts.fileModes ? { fileModes: opts.fileModes } : {}),
    files: stored.fileEntries,
    parents: opts.parents,
    author: identity,
    committer: identity,
    message: opts.message,
  }
  const casNodes: { hash: string; bytes: Uint8Array; partition: 'public' | 'private' }[] = []
  for (const hash of await cas.reachable([stored.treeHash])) {
    const raw = await cas.getRaw(hash, partition)
    if (raw) casNodes.push({ hash, bytes: raw, partition })
  }
  return { commit, casNodes }
}

describe('chronolog/source built-in reducer', () => {
  it('supports atomic multi-commit pushes, fast-forward checks, offline non_fast_forward conflicts, permissions, provenance, and queries', async () => {
    const adminDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const writerDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const pubDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })

    const created = await createLogGenesis({
      creator: {
        publicKey: adminDevice.identity.publicKey,
        wrapKey: adminDevice.wrapKey.publicKey,
        reader: true,
        writer: true,
        administrator: true,
        publisher: true,
      },
      privateLog: false,
      topics: {
        source: { module: 'chronolog/source', export: 'sourceRepo' },
      },
    })

    const admin = await createApplicationSession({
      device: adminDevice,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
    })

    await (await admin.admitMember({
      publicKey: writerDevice.identity.publicKey,
      wrapKey: writerDevice.wrapKey.publicKey,
      reader: true,
      writer: true,
      publisher: false,
      authorTimestampMs: 100n,
    })).materialized()

    await (await admin.admitMember({
      publicKey: pubDevice.identity.publicKey,
      wrapKey: pubDevice.wrapKey.publicKey,
      reader: true,
      writer: true,
      publisher: true,
      authorTimestampMs: 200n,
    })).materialized()

    const scratchCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const c1 = await makeCommit(scratchCas, { 'page.mjs': 'export const v = 1;\n', 'tendril.json': '{"name":"demo"}\n' }, {
      parents: [],
      message: 'Initial commit\n',
      timestampSec: 1700000000,
    })
    const c2 = await makeCommit(scratchCas, { 'page.mjs': 'export const v = 2;\n', 'tendril.json': '{"name":"demo"}\n', 'run.sh': '#!/bin/sh\n' }, {
      parents: [c1.commit.gitSha],
      message: 'Add script\n',
      timestampSec: 1700000060,
      fileModes: { 'run.sh': '100755' },
    })

    // Seed CAS and push [c1, c2] in ONE atomic operation
    await admin.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [...c1.casNodes, ...c2.casNodes], retentions: [], evidence: [] })
    const push1 = await (await admin.submit({
      operationId: 'push-1',
      authorTimestampMs: 1_000n,
      updates: [{
        topic: 'source',
        input: {
          action: 'push',
          ref: 'refs/heads/main',
          expectedOldSha: null,
          newSha: c2.commit.gitSha,
          commits: [c1.commit, c2.commit],
          published: { commitSha: c2.commit.gitSha, publicationRevision: 1 },
        } as unknown as JsonValue,
      }],
    })).materialized()
    expect(push1.outcome).toBe('accepted')

    const summary = (await admin.query('source', { kind: 'summary' })).value as Record<string, unknown>
    expect(summary.headSha).toBe(c2.commit.gitSha)
    expect(summary.commitCount).toBe(2)
    expect(summary.drifted).toBe(false)

    // Non-publisher writer cannot push to source
    const writer = await createApplicationSession({ device: writerDevice, genesis: created.genesisBytes, casNodes: created.casNodes })
    await writer.mergeFacts(await admin.exportFacts())
    const cWriter = await makeCommit(scratchCas, { 'page.mjs': 'export const v = 99;\n' }, {
      parents: [c2.commit.gitSha],
      message: 'Unauthorized\n',
      timestampSec: 1700000100,
    })
    const denied = await (await writer.submit({
      operationId: 'writer-push',
      authorTimestampMs: 2_000n,
      updates: [{
        topic: 'source',
        input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: c2.commit.gitSha, newSha: cWriter.commit.gitSha, commits: [cWriter.commit] } as unknown as JsonValue,
      }],
    })).materialized()
    expect(denied.outcome).toBe('rejected')
    expect(denied.rejectionCode).toBe('publisher_required')

    // Offline concurrent push: pub (t=2500) vs admin (t=3000) both from c2
    const pub = await createApplicationSession({ device: pubDevice, genesis: created.genesisBytes, casNodes: created.casNodes })
    await pub.mergeFacts(await admin.exportFacts())

    const cPub = await makeCommit(scratchCas, { 'page.mjs': 'export const v = 3;\n' }, {
      parents: [c2.commit.gitSha],
      message: 'Pub edit\n',
      timestampSec: 1700000120,
    })
    const cAdmin = await makeCommit(scratchCas, { 'page.mjs': 'export const v = 4;\n' }, {
      parents: [c2.commit.gitSha],
      message: 'Admin edit\n',
      timestampSec: 1700000180,
    })

    await pub.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: cPub.casNodes, retentions: [], evidence: [] })
    await admin.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: cAdmin.casNodes, retentions: [], evidence: [] })

    // Admin commits locally first (t=3000)
    const adminSubmit = await admin.submit({
      operationId: 'admin-push',
      authorTimestampMs: 3_000n,
      updates: [{
        topic: 'source',
        input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: c2.commit.gitSha, newSha: cAdmin.commit.gitSha, commits: [cAdmin.commit] } as unknown as JsonValue,
      }],
    })
    const adminOp = await adminSubmit.materialized()
    expect(adminOp.outcome).toBe('accepted')

    // Pub commits offline at earlier timestamp (t=2500)
    const pubOp = await (await pub.submit({
      operationId: 'pub-push',
      authorTimestampMs: 2_500n,
      updates: [{
        topic: 'source',
        input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: c2.commit.gitSha, newSha: cPub.commit.gitSha, commits: [cPub.commit] } as unknown as JsonValue,
      }],
    })).materialized()
    expect(pubOp.outcome).toBe('accepted')

    // Sync: earlier canonical push (pub, t=2500) wins; admin's t=3000 push cleanly rejects non_fast_forward
    await admin.mergeFacts(await pub.exportFacts())
    await pub.mergeFacts(await admin.exportFacts())

    const adminState = admin.topic('source') as unknown as SourceTopicState
    const pubState = pub.topic('source') as unknown as SourceTopicState
    expect(adminState.refs['refs/heads/main']).toBe(cPub.commit.gitSha)
    expect(pubState.refs['refs/heads/main']).toBe(cPub.commit.gitSha)

    const adminOutcome = await adminSubmit.inspect()
    expect(adminOutcome.materialized?.outcome).toBe('rejected')
    expect(adminOutcome.materialized?.rejectionCode).toBe('non_fast_forward')

    // Drift & diff query against published c2
    const diff = (await admin.query('source', { kind: 'diff' })).value as { modified: { path: string }[]; deleted: { path: string }[] }
    expect(diff.modified.map(f => f.path)).toEqual(['page.mjs'])
    expect(diff.deleted.map(f => f.path)).toEqual(['run.sh', 'tendril.json'])

    // Publisher cannot force-push defaultBranch; admin can
    const pubForce = await (await pub.submit({
      operationId: 'pub-force',
      authorTimestampMs: 4_000n,
      updates: [{
        topic: 'source',
        input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: cPub.commit.gitSha, newSha: c1.commit.gitSha, force: true, commits: [] },
      }],
    })).materialized()
    expect(pubForce.outcome).toBe('rejected')
    expect(pubForce.rejectionCode).toBe('source:admin_required_for_force')

    const logRes = (await admin.query('source', { kind: 'log', limit: 10 })).value as { commits: SourceCommitRecord[] }
    expect(logRes.commits.map(c => c.gitSha)).toEqual([cPub.commit.gitSha, c2.commit.gitSha, c1.commit.gitSha])

    await admin.close()
    await writer.close()
    await pub.close()
  })

  it('keeps private source blind to host and preserves source tree across session.fork()', async () => {
    const deviceStore = new MemoryBytesStore()
    const device = await openApplicationDevice({ store: deviceStore, create: true })
    const created = await createLogGenesis({
      creator: {
        publicKey: device.identity.publicKey,
        wrapKey: device.wrapKey.publicKey,
        reader: true,
        writer: true,
        administrator: true,
        publisher: true,
      },
      privateLog: true,
      enableBranches: true,
      topics: {
        source: { module: 'chronolog/source', export: 'sourceRepo' },
      },
    })

    const session = await createApplicationSession({
      device,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]),
    })

    const scratchCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const secretFile = 'export const SECRET_LOGIC = "proprietary-algo";\n'
    const c1 = await makeCommit(scratchCas, { 'secret-app.mjs': secretFile }, {
      parents: [],
      message: 'Private initial source\n',
      timestampSec: 1700001000,
      partition: 'private',
    })
    await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: c1.casNodes, retentions: [], evidence: [] })
    const pushed = await (await session.submit({
      operationId: 'private-source-push',
      updates: [{
        topic: 'source',
        input: {
          action: 'push',
          ref: 'refs/heads/main',
          expectedOldSha: null,
          newSha: c1.commit.gitSha,
          commits: [c1.commit],
        } as unknown as JsonValue,
      }],
    })).materialized()
    expect(pushed.outcome).toBe('accepted')

    // Blind host replay must see ZERO source filenames or plaintext
    const exported = await session.exportFacts()
    const publicJson = JSON.stringify(exported.publicOps.map(op => Buffer.from(op).toString('utf8')))
    expect(publicJson).not.toContain('secret-app.mjs')
    expect(publicJson).not.toContain('proprietary-algo')
    const decodedPublicOps = exported.publicOps.map(raw => {
      const signed = decodeSignedOperation(raw)
      return { opId: operationIdDigest(signed.coreBytes), core: decodeOperationCore(signed.coreBytes) }
    })
    const blind = await replayBlindHostControl({
      genesis: created.genesis,
      publicOps: decodedPublicOps,
      publicCasNodes: exported.casNodes.filter(n => n.partition === 'public'),
    })
    expect(blind.topics.source).toBeUndefined()

    // Fork preserves source topic and its private CAS tree closure
    const forked = await session.fork({
      mode: 'closed',
      label: 'private-child',
    })
    expect(forked.casNodes.some(n => n.hash === c1.commit.treeRef.slice('cas:sha256-'.length) && n.partition === 'private')).toBe(true)
    await session.close()
    const reopenedDevice = await openApplicationDevice({ store: deviceStore })

    const child = await createApplicationSession({
      device: reopenedDevice,
      genesis: forked.genesisBytes,
      casNodes: forked.casNodes,
      epochKeys: new Map([[0, forked.epoch0Key!]]),
    })
    const childSource = child.topic('source') as unknown as SourceTopicState
    expect(childSource.refs['refs/heads/main']).toBe(c1.commit.gitSha)

    // Verify child CAS holds the actual source file bytes
    const checkCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const node of forked.casNodes) await checkCas.putRaw(node.hash, node.bytes, node.partition)
    const tree = await readSourceTreeFromCas(checkCas, c1.commit.treeRef, 'private')
    expect(new TextDecoder().decode(tree.files['secret-app.mjs'])).toBe(secretFile)

    await child.close()
  })
})
