import { signMLDSA65Sync } from '@chronolog/crypto'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, contentListNodes, encodeGitCommitPayload, MemoryBytesStore, sha1Hex } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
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
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: admin.publicKeyHex, role: 'admin' })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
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
      expect([o, a, w].map(app => ['administrator', 'publisher', 'writer', 'reader'].filter(c => o.can(c, app.publicKeyHex))))
        .toEqual([['administrator', 'publisher', 'writer', 'reader'], ['administrator', 'publisher', 'writer', 'reader'], ['writer', 'reader']])

      const c0 = await commit(setupCas, [], 1_700_000_000, 'Base\n')
      const c1 = await commit(setupCas, [c0.sha], 1_700_000_100, 'Writer\n')
      const c2 = await commit(setupCas, [c1.sha], 1_700_000_200, 'Owner\n')
      await setup.publishContent([c0.tree, c1.tree, c2.tree])
      expect(await push(o, 'base', { ref: 'refs/heads/main', expectedOldSha: null, newSha: c0.sha, commits: [c0.item] })).toMatchObject({ outcome: 'accepted' })
      await w.sync()
      // A writer pushes, and finds its request by the id it chose
      expect(await push(w, 'writer-push', { ref: 'refs/heads/main', expectedOldSha: c0.sha, newSha: c1.sha, commits: [c1.item] })).toMatchObject({ outcome: 'accepted' })
      const first = await request(w, writer.publicKeyHex, 'writer-push')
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
        expect(await request(elsewhere, writer.publicKeyHex, 'writer-push')).toEqual(first)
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

  it('applyFrom applies staged source pushes from another topic in the same fact, all or none', async () => {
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
            return { ok: true, state: { staged: { opId: tx.opId, topics: tx.payload.topics } } };
          },
          query(state) { return state; },
        };
      `), [], 'public')
      expect((await app.session.bindTopic({ domain: 'os', topic: 'stage', module: `cas:sha256-${stager}`, imports: {} })).ok).toBe(true)
      expect((await app.session.bindTopic({ domain: 'os', topic: 'source', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports })).ok).toBe(true)
      await app.sync()

      const c0 = await commit(app.cas, [], 1_700_000_000, 'Staged base\n')
      const c1 = await commit(app.cas, [c0.sha], 1_700_000_100, 'Staged feature\n')
      await app.session.publishContent([c0.tree, c1.tree])

      // Stage two pushes in one fact: both apply with distinct sub-operationIds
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
          { topic: 'source', command: 'applyFrom', input: { topic: 'stage' } },
        ],
      })
      await app.sync()
      expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
      expect((await app.query<{ sha: string | null }>('source', { kind: 'resolve', ref: 'main' })).sha).toBe(c0.sha)
      expect((await app.query<{ sha: string | null }>('source', { kind: 'resolve', ref: 'feat' })).sha).toBe(c1.sha)

      // Refusal in a second staged command rolls back the entire fact (atomic all-or-none)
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
          { topic: 'source', command: 'applyFrom', input: { topic: 'stage' } },
        ],
      })
      await app.sync()
      expect(await bad.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'source:cannot_delete_default_branch' })
      // feat did NOT move because the second command failed
      expect((await app.query<{ sha: string | null }>('source', { kind: 'resolve', ref: 'feat' })).sha).toBe(c1.sha)
    } finally {
      await app.close()
    }
  }, 60_000)
})

it('protects main against direct writes and merges only the reviewed branch once', async () => {
  const { host, finality } = anchoringService()
  const owner = createLogIdentity()
  const server = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, finality, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['source'] }] })
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
    modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const imports = await seedStandardModules(cas)
  expect((await setup.bindTopic({ domain: 'app', topic: 'source', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports })).ok).toBe(true)
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    const next = await commit(cas, [], 1700000000, 'First')
    await setup.publishContent([next.tree])
    await app.sync()
    const write = async (input: Record<string, unknown>) => (await app.submit({ updates: [{ topic: 'source', input }] })).finalized()
    const branch = 'refs/heads/review'
    expect(await write({ action: 'push', ref: branch, commits: [next.item], newSha: next.sha })).toMatchObject({ outcome: 'accepted' })
    const recovery = createLogIdentity()
    expect(await write({ action: 'protectMain', mode: 'dual', server: server.publicKeyHex })).toMatchObject({ outcome: 'rejected' })
    expect(await write({ action: 'protectMain', mode: 'dual', server: server.publicKeyHex, recovery: recovery.publicKeyHex })).toMatchObject({ outcome: 'accepted' })
    const ref = 'refs/heads/main'
    for (const action of ['push', 'deleteRef', 'setDefaultBranch']) {
      expect(await write({ action, ref, newSha: next.sha, force: true, branch: 'review' })).toMatchObject({ rejectionCode: 'source:approval_required' })
    }
    const review = await app.query<{ message: string; head: string }>('source', { kind: 'mergeReview', topic: 'source', from: branch, author: owner.publicKeyHex })
    expect(review.head).toBe(next.sha)
    expect(await app.query('source', { kind: 'mergeReview', topic: 'other', from: branch, author: owner.publicKeyHex })).toBeNull()
    expect(await app.query('source', { kind: 'mergeReview', topic: 'source', from: branch, author: server.publicKeyHex })).toBeNull()
    const issued = Date.now()
    const merge = { action: 'mergeMain', ref, from: branch, issued, message: review.message }
    const sign = (message: string) => Buffer.from(signMLDSA65Sync(server.signingSeed, new TextEncoder().encode(message + ':' + issued))).toString('hex')
    expect(await write({ ...merge, signature: sign(review.message + 'x') })).toMatchObject({ rejectionCode: 'source:invalid_approval' })
    const approved = { ...merge, signature: sign(review.message) }
    const replacement = createLogIdentity()
    const rotate = { action: 'recoverMain', server: replacement.publicKeyHex, recovery: createLogIdentity().publicKeyHex }
    const request = await app.query<{ message: string }>('source', { ...rotate, kind: 'recoveryReview', topic: 'source', owner: owner.publicKeyHex })
    const signature = Buffer.from(signMLDSA65Sync(recovery.signingSeed, new TextEncoder().encode(request.message))).toString('hex')
    const signed = { ...rotate, signature }
    expect(await write({ ...signed, server: server.publicKeyHex })).toMatchObject({ outcome: 'rejected' })
    expect(await write({ ...signed, recovery: recovery.publicKeyHex })).toMatchObject({ outcome: 'rejected' })
    expect(await write(signed)).toMatchObject({ outcome: 'accepted' })
    expect(await write(signed)).toMatchObject({ outcome: 'rejected' })
    expect(await app.query('source', { kind: 'mainApproval' })).toMatchObject({ server: rotate.server, recovery: rotate.recovery })
    expect(await app.query('source', { kind: 'resolve', ref })).toMatchObject({ sha: null })
    expect(await write(approved)).toMatchObject({ outcome: 'rejected' })
    const fresh = await app.query<{ message: string }>('source', { kind: 'mergeReview', topic: 'source', from: branch, author: owner.publicKeyHex })
    expect(fresh.message).not.toBe(review.message)
    const renewed = { ...merge, message: fresh.message }
    expect(await write({ ...renewed, signature: sign(fresh.message) })).toMatchObject({ outcome: 'rejected' })
    const valid = { ...renewed, signature: Buffer.from(signMLDSA65Sync(replacement.signingSeed, new TextEncoder().encode(fresh.message + ':' + issued))).toString('hex') }
    expect(await write(valid)).toMatchObject({ outcome: 'accepted' })
    expect(await write(valid)).toMatchObject({ outcome: 'rejected' })
    expect(await app.query('source', { kind: 'resolve', ref })).toMatchObject({ sha: next.sha })
  } finally { await app.close() }
}, 30000)

it('refuses a push whose directory links a file nobody stored, and one that names no content list', async () => {
  const { host, finality } = anchoringService(), owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, finality, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['source'] }] })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    await app.sync()
    const imports = await seedStandardModules(app.cas)
    expect((await app.session.bindTopic({ domain: 'app', topic: 'source', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports })).ok).toBe(true)
    const push = async (c: Awaited<ReturnType<typeof commit>>, item: object = c.item) => {
      const op = await app.write('source', 'do', { action: 'push', ref: 'refs/heads/main', expectedOldSha: null, newSha: c.sha, commits: [item] })
      await app.sync()
      return op
    }
    const lost = await commit(app.cas, [], 1_700_000_000, 'Lost', ['c0'.repeat(32)])
    await app.session.publishContent([lost.tree]).catch(() => undefined)
    expect(app.session.refusalOf((await push(lost)).id)).toMatchObject({ code: 'CONTENT_UNAVAILABLE' })
    const stored = await commit(app.cas, [], 1_700_000_100, 'Stored', [await app.cas.put(new TextEncoder().encode('file'), [], 'public')])
    await app.session.publishContent([stored.tree])
    const blob = { profile: 'chronolog-blob-v2', visibility: 'public', hash: stored.tree, bytes: 20, mediaType: 'application/vnd.chronolog.source-tree+json' }
    expect(await (await push(stored, { ...stored.item, treeRef: blob })).materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: expect.stringMatching(/^source:tree_not_a_list.*push again/u) })
    expect(await app.query('source', { kind: 'resolve', ref: 'main' })).toBeNull()
    expect(await (await push(stored)).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await app.query('source', { kind: 'resolve', ref: 'main' })).toMatchObject({ sha: stored.sha })

    // A state of another format is an empty repository, which takes the same commits
    const other = casRef(await app.cas.put(new TextEncoder().encode("export default { reduce: state => ({ ok: true, state: { ...state, format: 'chronolog-source/v2' } }) }"), [], 'public'))
    const bind = (module: string, more: object = {}) => app.rebindTopic({ topic: 'source', module, ...more })
    const present = async () => (await app.query<{ present: string[] }>('source', { kind: 'has', shas: [stored.sha] })).present
    expect(await present()).toEqual([stored.sha])
    await bind(other)
    expect(await (await app.write('source', 'do', {})).materialized()).toMatchObject({ outcome: 'accepted' })
    await bind(imports['chronolog/source']!, { exportName: 'sourceRepo', imports })
    expect(await present()).toEqual([])
    expect(await app.query('source', { kind: 'summary' })).toMatchObject({ head: null, commitCount: 0 })
    expect(await app.query('source', { kind: 'log', limit: 10 })).toMatchObject({ head: null, commits: [] })
    expect(await (await push(stored)).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await present()).toEqual([stored.sha])
    expect(await app.query('source', { kind: 'commits', shas: [stored.sha] })).toMatchObject({ commits: [{ treeRef: casRef(stored.tree) }] })
  } finally { await app.close() }
}, 30_000)

it('lists no commit after its parent, whatever their clocks say, and unrelated ones by their time', async () => {
  const { host, finality } = anchoringService(), owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, finality, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['source'] }] })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    await app.sync()
    const imports = await seedStandardModules(app.cas)
    expect(await app.session.bindTopic({ domain: 'app', topic: 'source', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports })).toMatchObject({ ok: true })
    const at = 1_700_000_000, first = await commit(app.cas, [], at, 'First'), line = [first]
    // Six of the same second, and one whose clock was slow
    for (const time of [at, at, at, at, at, at - 500]) line.push(await commit(app.cas, [line.at(-1)!.sha], time, `Next ${line.length}`))
    const early = await commit(app.cas, [first.sha], at - 100, 'Early'), late = await commit(app.cas, [first.sha], at + 100, 'Late')
    const merge = await commit(app.cas, [line.at(-1)!.sha, early.sha, late.sha], at, 'Merge'), all = [...line, early, late, merge]
    await app.session.publishContent(all.map(({ tree }) => tree))
    const op = await app.submit({ updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: null, newSha: merge.sha, commits: all.map(({ item }) => item) } }] })
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
    for (const limit of [3, 32]) {
      const listed: string[] = []
      let cursor: string | null = null
      do {
        const page: { commits: { sha: string }[]; cursor: string | null } = await app.query('source', { kind: 'log', limit, ...(cursor === null ? {} : { cursor }) })
        listed.push(...page.commits.map(({ sha }) => sha))
        cursor = page.cursor
      } while (cursor !== null)
      expect(listed.filter(sha => sha !== early.sha)).toEqual([merge, late, ...line.slice().reverse()].map(({ sha }) => sha))
      expect(listed).toHaveLength(all.length)
      expect(listed.indexOf(early.sha)).toBeLessThan(listed.indexOf(first.sha))
    }
  } finally { await app.close() }
}, 20_000)
