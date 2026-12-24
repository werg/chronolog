import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, contentListNodes, encodeGitCommitPayload, MemoryBytesStore, sha1Hex } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { approvedBy } from './approved-by.js'
import { LogApplicationSession } from './log-application.js'
import type { Approver } from './log-approver.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64')

/** A service that anchors its logs with a short window, so writes turn final within a second (docs/FINALITY.md). */
function anchoringService() {
  const identity = createLogIdentity()
  return {
    host: new LogService({ identity, store: new MemoryBytesStore() }),
    finality: notaryPolicy(identity.publicKeyHex, { slackMs: 500, intervalMs: 0 }),
  }
}

/**
 * A raw Git commit and the push item naming its directory, a content list that links `files`, put in
 * `cas`: a write declares the content it names, so all of the list goes on the log
 * (`publishContent`) before the push settles.
 */
async function commit(cas: ContentAddressedStore, parents: readonly string[], timestampSec: number, message: string, files: readonly string[] = []) {
  const text = await cas.put(new TextEncoder().encode(`tree:${message}`), [], 'public')
  const { root: tree, nodes } = contentListNodes(casRef(text), files.map(casRef))
  for (const node of nodes) await cas.put(node.bytes, node.links, 'public')
  const who = { name: 'Dev', email: 'dev@example.com', timestampSec, tzOffset: '+0000' }
  const raw = encodeGitCommitPayload({ treeSha: sha1Hex(new TextEncoder().encode(`tree:${message}`)), parents, author: who, committer: who, message })
  const sha = sha1Hex(new Uint8Array([...new TextEncoder().encode(`commit ${raw.byteLength}\0`), ...raw]))
  return {
    sha,
    item: {
      sha, raw: b64(raw), files: 1, bytes: 10, treeRef: casRef(tree),
    },
    tree,
  }
}

describe('chronolog/source on the page log', () => {
  it('writers push, binders administer, and a request keeps its caller-chosen id across retries signed anywhere', async () => {
    const { host, finality } = anchoringService()
    const owner = createLogIdentity()
    const admin = createLogIdentity()
    const writer = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, finality, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['source'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: admin.id, role: 'admin' })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.id, role: 'writer' })
    const setupStore = new MemoryBytesStore()
    const setupCas = new ContentAddressedStore({ store: setupStore })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas: setupCas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const imports = await seedStandardModules(new ContentAddressedStore({ store: setupStore }))
    expect((await setup.bindTopic({ domain: 'app', topic: 'source', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports })).ok).toBe(true)

    const open = async (identity: typeof owner) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      return app
    }
    const [o, a, w] = [await open(owner), await open(admin), await open(writer)]
    const push = async (app: LogApplicationSession, operationId: string, input: Record<string, unknown>) =>
      (await app.submit({ operationId, updates: [{ topic: 'source', input: { action: 'push', ...input } }] })).finalized()
    const request = (app: LogApplicationSession, author: string, operationId: string) =>
      app.query<{ opId: string; outcome: string; sha: string } | null>('source', { kind: 'request', author, operationId })
    const main = async (app: LogApplicationSession) => (await app.query<{ sha: string | null }>('source', { kind: 'resolve', ref: 'main' })).sha
    try {
      // The capability grammar on the page log: the admin role binds, so it publishes and administers
      expect([o, a, w].map(app => ['administrator', 'publisher', 'writer', 'reader'].filter(c => o.can(c, app.id))))
        .toEqual([['administrator', 'publisher', 'writer', 'reader'], ['administrator', 'publisher', 'writer', 'reader'], ['writer', 'reader']])

      const c0 = await commit(setupCas, [], 1_700_000_000, 'Base\n')
      const c1 = await commit(setupCas, [c0.sha], 1_700_000_100, 'Writer\n')
      const c2 = await commit(setupCas, [c1.sha], 1_700_000_200, 'Owner\n')
      await setup.publishContent([c0.tree, c1.tree, c2.tree])
      expect(await push(o, 'base', { ref: 'refs/heads/main', expectedOldSha: null, newSha: c0.sha, commits: [c0.item] })).toMatchObject({ outcome: 'accepted' })
      await w.sync()
      // A writer pushes, and finds its request by the id it chose
      expect(await push(w, 'writer-push', { ref: 'refs/heads/main', expectedOldSha: c0.sha, newSha: c1.sha, commits: [c1.item] })).toMatchObject({ outcome: 'accepted' })
      const first = await request(w, writer.id, 'writer-push')
      expect(first).toMatchObject({ outcome: 'updated', sha: c1.sha })
      // ... but neither picks the default branch nor force-pushes it: an administrator does
      const setDefault = async (app: LogApplicationSession, id: string) =>
        (await (await app.submit({ operationId: id, updates: [{ topic: 'source', input: { action: 'setDefaultBranch', branch: 'main' } }] })).finalized())
      expect(await setDefault(w, 'writer-default')).toMatchObject({ outcome: 'rejected', rejectionCode: 'admin_required' })
      await a.sync()
      expect(await setDefault(a, 'admin-default')).toMatchObject({ outcome: 'accepted' })

      await o.sync()
      expect(await push(o, 'owner-push', { ref: 'refs/heads/main', expectedOldSha: c1.sha, newSha: c2.sha, commits: [c2.item] })).toMatchObject({ outcome: 'accepted' })
      // The writer's request, retried from another device that never saw the first: a new write
      // with the same command id, which changes nothing (it would otherwise leave a conflict ref)
      const elsewhere = await open(writer)
      try {
        const retry = await elsewhere.submit({ operationId: 'writer-push', updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: c0.sha, newSha: c1.sha, commits: [c1.item] } }] })
        expect(await retry.finalized()).toMatchObject({ outcome: 'accepted' })
        expect((await retry.inspect()).opId).not.toBe(first!.opId)
        expect(await main(elsewhere)).toBe(c2.sha)
        expect((await elsewhere.query<{ refs: unknown[] }>('source', { kind: 'refs', prefix: 'refs/conflicts/' })).refs).toEqual([])
        expect(await request(elsewhere, writer.id, 'writer-push')).toEqual(first)
      } finally { await elsewhere.close() }

      // A push of the most commits the program takes fits one page-log write's fuel
      await w.sync()
      const long = [c2]
      for (let i = 0; i < 65; i++) long.push(await commit(setupCas, [long.at(-1)!.sha], 1_700_001_000 + i, `Long ${i}\n`))
      await setup.publishContent(long.map(c => c.tree))
      const tooMany = long.slice(1)
      expect(await push(w, 'too-many', { commits: tooMany.map(c => c.item) })).toMatchObject({ outcome: 'rejected', rejectionCode: 'source:batch_too_large' })
      const most = long.slice(1, 65)
      expect(await push(w, 'most', { ref: 'refs/heads/main', expectedOldSha: c2.sha, newSha: most.at(-1)!.sha, commits: most.map(c => c.item) }))
        .toMatchObject({ outcome: 'accepted' })
      expect(await main(w)).toBe(most.at(-1)!.sha)
    } finally {
      for (const app of [o, a, w]) await app.close()
    }
  }, 120_000)

  it('applies the pushes another topic sends in the same fact, all or none', async () => {
    const { host, finality } = anchoringService()
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      finality,
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['stage', 'source'] }],
    })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    try {
      const imports = await seedStandardModules(app.cas)
      const stager = await app.cas.put(new TextEncoder().encode(`
        export default {
          reduce(state, tx) {
            return { ok: true, state: {}, applies: Object.entries(tx.payload.topics).map(([topic, commands]) => ({ topic, commands })) };
          },
          query(state) { return state; },
        };
      `), [], 'public')
      expect((await app.session.bindTopic({ domain: 'os', topic: 'stage', module: `cas:sha256-${stager}`, imports: {} })).ok).toBe(true)
      expect((await app.session.bindTopic({ domain: 'os', topic: 'source', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports, config: { takesFrom: ['stage'] } })).ok).toBe(true)
      await app.sync()

      const c0 = await commit(app.cas, [], 1_700_000_000, 'Staged base\n')
      const c1 = await commit(app.cas, [c0.sha], 1_700_000_100, 'Staged feature\n')
      await app.session.publishContent([c0.tree, c1.tree])

      // Two pushes in one fact: each is a request of its own
      const op = await app.submit({
        operationId: 'vm-git-push',
        updates: [
          {
            topic: 'stage',
            command: 'run',
            input: {
              topics: {
                source: [
                  { command: 'push', arguments: { ref: 'refs/heads/main', expectedOldSha: null, newSha: c0.sha, commits: [c0.item] } },
                  { command: 'push', arguments: { ref: 'refs/heads/feat', expectedOldSha: null, newSha: c1.sha, commits: [c1.item] } },
                ],
              },
            },
          },
        ],
      })
      await app.sync()
      expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
      expect((await app.query<{ sha: string | null }>('source', { kind: 'resolve', ref: 'main' })).sha).toBe(c0.sha)
      expect((await app.query<{ sha: string | null }>('source', { kind: 'resolve', ref: 'feat' })).sha).toBe(c1.sha)

      // Refusal of a second command rolls back the entire fact (atomic all-or-none)
      const c2 = await commit(app.cas, [c1.sha], 1_700_000_200, 'Should roll back\n')
      await app.session.publishContent([c2.tree])
      const bad = await app.submit({
        operationId: 'vm-git-bad',
        updates: [
          {
            topic: 'stage',
            command: 'run',
            input: {
              topics: {
                source: [
                  { command: 'push', arguments: { ref: 'refs/heads/feat', expectedOldSha: c1.sha, newSha: c2.sha, commits: [c2.item] } },
                  { command: 'deleteRef', arguments: { ref: 'refs/heads/main' } },
                ],
              },
            },
          },
        ],
      })
      await app.sync()
      expect(await bad.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'source:cannot_delete_default_branch: topic source' })
      // feat did NOT move because the second command failed
      expect((await app.query<{ sha: string | null }>('source', { kind: 'resolve', ref: 'feat' })).sha).toBe(c1.sha)
    } finally {
      await app.close()
    }
  }, 60_000)
})

it('a guarded main takes only what was approved, for the revision it was approved on, once', async () => {
  const { host, finality } = anchoringService()
  const owner = createLogIdentity(), passkey = createLogIdentity(), origin = 'https://home.example'
  const genesis = await createLog(host, { creator: owner, finality, signers: { proofs: { [passkey.id]: 'passkey' } }, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['source'] }] })
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
    modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const imports = await seedStandardModules(cas)
  const program = { topic: 'source', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports }
  expect((await setup.bindTopic({ domain: 'app', ...program })).ok).toBe(true)
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    const first = await commit(cas, [], 1700000000, 'First'), next = await commit(cas, [first.sha], 1700000001, 'Next')
    await setup.publishContent([first.tree, next.tree])
    await app.sync()
    const main = 'refs/heads/main', review = 'refs/heads/review'
    const write = async (input: Record<string, unknown>, approved?: Approver) => (await app.submit({ updates: [{ topic: 'source', input }], ...(approved === undefined ? {} : { approved }) })).finalized()
    const revision = async () => (await app.query<{ refs: { name: string; opId: string }[] }>('source', { kind: 'refs' })).refs.find(r => r.name === main)?.opId ?? null
    // Without a rule nothing is asked for, as ever
    expect(await write({ action: 'push', ref: main, commits: [first.item], newSha: first.sha })).toMatchObject({ outcome: 'accepted' })
    expect(await write({ action: 'push', ref: review, commits: [next.item], newSha: next.sha })).toMatchObject({ outcome: 'accepted' })

    const rule = { origin, on: ['topic:source'] }
    // Only the owner sets it, since it says which page may ask before all else: nobody whom they gave all rights, but who signs nothing for them
    const other = createLogIdentity()
    await app.admitMember({ principalHex: other.id, role: 'owner' })
    const others = await LogApplicationSession.open({ genesis, identity: other, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await others.sync()
    await expect(others.setApproval({ origin: 'https://other.example', on: rule.on })).rejects.toMatchObject({ code: 'AUTHORITY_UNAUTHORIZED' })
    await others.close()
    expect(app.approval()).toBeNull()
    await app.setApproval(rule)
    expect(app.approval()).toEqual(rule)
    // It let the passkey in, and says nothing twice
    expect(app.members().find(m => m.principalHex === passkey.id)?.keyringScope).toBe('approval')
    await app.setApproval(rule)

    const merge = async () => ({ action: 'push', ref: main, newSha: next.sha, expectedOldSha: first.sha, expectedRevision: await revision(), cas: true })
    for (const input of [await merge(), { action: 'push', ref: main, newSha: next.sha, force: true }, { action: 'deleteRef', ref: main }, { action: 'setDefaultBranch', branch: 'review' }]) {
      expect(await write(input)).toMatchObject({ rejectionCode: 'source:approval_required' })
      // Whoever holds an ordinary device's key says nothing by saying that it was approved
      expect(await write(input, approvedBy(owner, origin))).toMatchObject({ rejectionCode: 'source:approval_required' })
      // The passkey's for another page
      expect(await write(input, approvedBy(passkey, 'https://other.example'))).toMatchObject({ rejectionCode: 'source:approval_required' })
    }
    // Other branches are nobody's business but the writers'
    expect(await write({ action: 'push', ref: 'refs/heads/other', newSha: next.sha })).toMatchObject({ outcome: 'accepted' })

    // Main went away and came back after this was approved
    const late = await merge()
    expect(await write({ action: 'push', ref: main, newSha: next.sha, force: true, expectedRevision: await revision() }, approvedBy(passkey, origin))).toMatchObject({ outcome: 'accepted' })
    expect(await write({ action: 'push', ref: main, newSha: first.sha, force: true, expectedRevision: await revision() }, approvedBy(passkey, origin))).toMatchObject({ outcome: 'accepted' })
    expect(await write(late, approvedBy(passkey, origin))).toMatchObject({ rejectionCode: 'source:review_changed: refs/heads/main' })
    expect(await app.query('source', { kind: 'resolve', ref: main })).toMatchObject({ sha: first.sha })

    const input = await merge()
    expect(await write(input, approvedBy(passkey, origin))).toMatchObject({ outcome: 'accepted' })
    expect(await write(input, approvedBy(passkey, origin))).toMatchObject({ outcome: 'rejected' })
    expect(await app.query('source', { kind: 'resolve', ref: main })).toMatchObject({ sha: next.sha })

    // A device can't put another program under it, end the rule, or undo what it doesn't like
    const another = { topic: 'source', module: imports['chronolog/publications']!, exportName: 'signedReleases', imports }
    await expect(app.rebindTopic(another)).rejects.toMatchObject({ code: 'APPROVAL_REQUIRED' })
    await expect(app.setApproval(null)).rejects.toMatchObject({ code: 'APPROVAL_REQUIRED' })
    await expect(app.setApproval({ origin: 'https://other.example', on: rule.on })).rejects.toMatchObject({ code: 'APPROVAL_REQUIRED' })
    await expect(app.setApproval(null, { approved: approvedBy(owner, origin) })).rejects.toMatchObject({ code: 'APPROVAL_REQUIRED' })
    await expect(app.setApproval(null, { approved: approvedBy(passkey, 'https://other.example') })).rejects.toMatchObject({ code: 'APPROVAL_REQUIRED' })
    expect(app.approval()).toEqual(rule)
    await app.setApproval(null, { approved: approvedBy(passkey, origin) })
    expect(app.approval()).toBeNull()
    expect(await write({ action: 'push', ref: main, newSha: first.sha, force: true })).toMatchObject({ outcome: 'accepted' })
  } finally { await app.close(); await setup.close() }
}, 60_000)
