import { describe, expect, it } from 'vitest'
import { encodeGitCommitPayload, MemoryBytesStore, sha1Hex } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import { openApplicationDevice } from './device.js'

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64')
const hex64 = (n: number): string => n.toString(16).padStart(64, '0')

/** A raw Git commit object (optionally signed) and the reducer push item naming a fake tree blob. */
function commit(parents: readonly string[], timestampSec: number, message: string, { gpgsig, mergetag }: { gpgsig?: string; mergetag?: string } = {}) {
  const who = { name: 'Dev', email: 'dev@example.com', timestampSec, tzOffset: '+0100' }
  const raw = encodeGitCommitPayload({
    treeSha: sha1Hex(new TextEncoder().encode(`tree:${message}`)), parents, author: who, committer: who, message,
    ...(mergetag ? { extraHeaders: [['mergetag', mergetag] as const] } : {}),
    ...(gpgsig ? { gpgsig } : {}),
  })
  const sha = sha1Hex(new Uint8Array([...new TextEncoder().encode(`commit ${raw.byteLength}\0`), ...raw]))
  return {
    sha,
    item: {
      sha, raw: b64(raw), treeHash: hex64(timestampSec), files: 3, bytes: 120,
      treeRef: { profile: 'chronolog-blob-v2', visibility: 'public', hash: hex64(timestampSec), bytes: 200, mediaType: 'application/vnd.chronolog.source-tree+json' },
    },
  }
}

async function repo() {
  const adminDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const otherDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const writerDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const readerDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: adminDevice.identity.publicKey, wrapKey: adminDevice.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
    privateLog: false,
    topics: {
      source: { module: 'chronolog/source', export: 'sourceRepo' },
      $publications: { module: 'chronolog/publications', export: 'signedReleases', config: { reservedPathRoots: ['_host', '~*'] } },
    },
  })
  const open = (device: typeof adminDevice) => createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
  const admin = await open(adminDevice)
  for (const [device, writer, publisher, at] of [[otherDevice, true, true, 100n], [writerDevice, true, false, 200n], [readerDevice, false, false, 300n]] as const) {
    await (await admin.admitMember({ publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer, publisher, authorTimestampMs: at })).materialized()
  }
  const other = await open(otherDevice)
  const writer = await open(writerDevice)
  const reader = await open(readerDevice)
  for (const session of [other, writer, reader]) await session.mergeFacts(await admin.exportFacts())
  return { admin, other, writer, reader }
}

type Session = Awaited<ReturnType<typeof repo>>['admin']
const push = async (session: Session, operationId: string, at: bigint, input: Record<string, unknown>) =>
  (await session.submit({ operationId, authorTimestampMs: at, updates: [{ topic: 'source', input: { action: 'push', ...input } }] })).materialized()
const query = async (session: Session, input: Record<string, unknown>) => (await session.query('source', input)).value as any // eslint-disable-line @typescript-eslint/no-explicit-any

describe('chronolog/source (SQL repository)', () => {
  it('verifies commit hashes, keeps signatures and mergetags verbatim, and enforces writer, parent and tree-reference rules', async () => {
    const { admin, reader } = await repo()
    const c1 = commit([], 1_700_000_000, 'Initial\n')
    const signed = commit([c1.sha], 1_700_000_060, 'Signed\n', {
      gpgsig: '-----BEGIN PGP SIGNATURE-----\n\niQEzBAABCAAdFiEE\n=abcd\n-----END PGP SIGNATURE-----',
      mergetag: 'object 0123456789012345678901234567890123456789\ntype commit\ntag v1\ntagger Dev <dev@example.com> 1700000000 +0000\n\nv1',
    })
    expect((await push(admin, 'p1', 1_000n, { ref: 'refs/heads/main', expectedOldSha: null, newSha: signed.sha, commits: [c1.item, signed.item] })).outcome).toBe('accepted')
    const stored = (await query(admin, { kind: 'commits', shas: [signed.sha] })).commits[0]
    expect(stored.raw).toBe(signed.item.raw)
    expect(stored.parents).toEqual([c1.sha])
    expect(stored.generation).toBe(2)
    expect(await query(admin, { kind: 'summary' })).toMatchObject({ head: signed.sha, commitCount: 2, refCount: 1, defaultBranch: 'main' })
    expect(await query(admin, { kind: 'request', author: admin.identity.publicKey, operationId: 'p1' }))
      .toMatchObject({ ref: 'refs/heads/main', sha: signed.sha, outcome: 'updated', conflictRef: null })

    const next = commit([signed.sha], 1_700_000_120, 'Next\n')
    const rejected = async (input: Record<string, unknown>, code: string, session: Session = admin) => {
      const result = await push(session, `bad-${code}-${Math.random()}`, 2_000n, input)
      expect(result.outcome).toBe('rejected')
      expect(result.rejectionCode).toBe(code)
    }
    await rejected({ commits: [{ ...next.item, sha: c1.sha }] }, 'source:commit_hash_mismatch')
    await rejected({ commits: [{ ...next.item, raw: '!!' }] }, 'source:invalid_commit')
    await rejected({ commits: [{ ...next.item, treeRef: { ...next.item.treeRef, extra: 1 } }] }, 'source:invalid_tree_ref')
    await rejected({ commits: [{ ...next.item, files: 1_000_000 }] }, 'source:tree_too_large')
    await rejected({ commits: [commit([hex64(1).slice(0, 40)], 1, 'Orphan\n').item] }, 'source:missing_parent')
    await rejected({ ref: 'refs/heads/main', expectedOldSha: signed.sha, newSha: next.sha, commits: [next.item] }, 'writer_required', reader)
    await rejected({ ref: 'refs/heads/main', expectedOldSha: signed.sha, newSha: c1.sha }, 'non_fast_forward')
    await rejected({ ref: 'refs/conflicts/x', newSha: c1.sha }, 'source:invalid_ref')
    expect((await query(admin, { kind: 'summary' })).commitCount).toBe(2)
  })

  it('a losing concurrent push keeps its commits under refs/conflicts/<opId>; both orders converge', async () => {
    const { admin, other } = await repo()
    const base = commit([], 1_700_000_000, 'Base\n')
    expect((await push(admin, 'base', 1_000n, { ref: 'refs/heads/main', newSha: base.sha, commits: [base.item] })).outcome).toBe('accepted')
    await other.mergeFacts(await admin.exportFacts())

    // Skewed clocks: `other` pushes later in wall time but with an earlier author timestamp.
    const mine = commit([base.sha], 1_700_000_100, 'Mine\n')
    const theirs = commit([base.sha], 1_700_000_200, 'Theirs\n')
    const minePush = await admin.submit({ operationId: 'mine', authorTimestampMs: 5_000n, updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: base.sha, newSha: mine.sha, commits: [mine.item] } }] })
    expect((await minePush.materialized()).outcome).toBe('accepted')
    expect((await query(admin, { kind: 'resolve', ref: 'main' })).sha).toBe(mine.sha)
    expect((await push(other, 'theirs', 4_000n, { ref: 'refs/heads/main', expectedOldSha: base.sha, newSha: theirs.sha, commits: [theirs.item] })).outcome).toBe('accepted')

    await admin.mergeFacts(await other.exportFacts())
    await other.mergeFacts(await admin.exportFacts())
    for (const session of [admin, other]) {
      // `theirs` (t=4000) orders first and takes main; `mine` (t=5000) did not expect it and is kept aside.
      const expectedConflict = `refs/conflicts/main/${minePush.id.slice(0, 12)}`
      expect((await query(session, { kind: 'resolve', ref: 'main' })).sha).toBe(theirs.sha)
      expect((await query(session, { kind: 'refs', prefix: 'refs/conflicts/' })).refs).toEqual([{ name: expectedConflict, sha: mine.sha, opId: minePush.id }])
      expect((await query(session, { kind: 'has', shas: [mine.sha, theirs.sha] })).present).toEqual([mine.sha, theirs.sha])
      expect(await query(session, { kind: 'request', author: admin.identity.publicKey, operationId: 'mine' }))
        .toMatchObject({ outcome: 'conflict', conflictRef: expectedConflict })
    }

    // A fast-forward of the moved tip still applies without force.
    const ff = commit([theirs.sha], 1_700_000_300, 'FF\n')
    expect((await push(admin, 'ff', 6_000n, { ref: 'refs/heads/main', expectedOldSha: base.sha, newSha: ff.sha, commits: [ff.item] })).outcome).toBe('accepted')
    expect((await query(admin, { kind: 'resolve', ref: 'main' })).sha).toBe(ff.sha)
  })

  it('stores long histories in chunks of 256 and pages the log under the VM output limit', async () => {
    const { admin } = await repo()
    const chain: ReturnType<typeof commit>[] = []
    for (let i = 0; i < 1_000; i++) chain.push(commit(i ? [chain[i - 1]!.sha] : [], 1_700_000_000 + i, `Commit ${i}\n`))
    for (let start = 0, n = 0; start < chain.length; start += 256, n++) {
      const slice = chain.slice(start, start + 256)
      const last = start + 256 >= chain.length
      const result = await push(admin, `chunk-${n}`, BigInt(1_000 + n), last
        ? { ref: 'refs/heads/main', newSha: chain.at(-1)!.sha, commits: slice.map(c => c.item) }
        : { commits: slice.map(c => c.item) })
      expect(result.outcome, result.rejectionCode ?? '').toBe('accepted')
    }
    const seen: string[] = []
    let cursor: string | null = null
    do {
      const page: { commits: { sha: string }[]; cursor: string | null } = await query(admin, { kind: 'log', limit: 256, ...(cursor ? { cursor } : {}) })
      seen.push(...page.commits.map(c => c.sha))
      cursor = page.cursor
    } while (cursor)
    expect(seen).toEqual(chain.map(c => c.sha).reverse())
    expect((await query(admin, { kind: 'ancestry', ancestor: chain[3]!.sha, descendant: 'main' })).isAncestor).toBe(true)
    expect((await query(admin, { kind: 'ancestry', ancestor: 'main', descendant: chain[3]!.sha })).isAncestor).toBe(false)
  }, 120_000)

  it('keeps mirror URLs free of credentials', async () => {
    const { admin } = await repo()
    const mirror = async (url: string) => (await (await admin.submit({ updates: [{ topic: 'source', input: { action: 'setMirror', url } }] })).materialized()).outcome
    expect(await mirror('https://x-access-token:secret@github.com/o/r.git')).toBe('rejected')
    expect(await mirror('https://github.com/o/r.git?token=secret')).toBe('rejected')
    expect(await mirror('git@github.com:o/r.git')).toBe('accepted')
    expect(await mirror('https://github.com/o/r.git')).toBe('accepted')
    expect((await query(admin, { kind: 'summary' })).mirror).toEqual({ url: 'https://github.com/o/r.git' })
  })

  it('stores annotated tags verbatim, enforces force-with-lease cas, and enforces $publications branch write ACLs', async () => {
    const { admin, writer } = await repo()
    const c1 = commit([], 1_700_000_000, 'Initial\n')
    const c2 = commit([c1.sha], 1_700_000_060, 'Second\n')
    const c3 = commit([c1.sha], 1_700_000_120, 'Alt\n')
    expect((await push(admin, 'p1', 1_000n, { ref: 'refs/heads/main', expectedOldSha: null, newSha: c1.sha, commits: [c1.item] })).outcome).toBe('accepted')
    expect((await push(admin, 'p2', 2_000n, { ref: 'refs/heads/main', expectedOldSha: c1.sha, newSha: c2.sha, commits: [c2.item] })).outcome).toBe('accepted')

    // Force-with-lease (`force: true, cas: true`) never moves the ref past a stale expectedOldSha: the
    // push's commits are kept under a conflict ref instead. A matching lease forces.
    const staleCas = await push(admin, 'cas-stale', 3_000n, { ref: 'refs/heads/main', expectedOldSha: c1.sha, newSha: c3.sha, force: true, cas: true, commits: [c3.item] })
    expect(staleCas.outcome).toBe('accepted')
    expect((await query(admin, { kind: 'resolve', ref: 'main' })).sha).toBe(c2.sha)
    expect(await query(admin, { kind: 'request', author: admin.identity.publicKey, operationId: 'cas-stale' }))
      .toMatchObject({ outcome: 'conflict', conflictRef: expect.stringMatching(/^refs\/conflicts\/main\/[0-9a-f]{12}$/) })
    // A lease naming an absent ref (`expectedOldSha: null`) does not overwrite an existing one either.
    await push(admin, 'cas-absent', 3_500n, { ref: 'refs/heads/main', expectedOldSha: null, newSha: c3.sha, force: true, cas: true })
    expect(await query(admin, { kind: 'request', author: admin.identity.publicKey, operationId: 'cas-absent' })).toMatchObject({ outcome: 'conflict' })
    expect((await query(admin, { kind: 'resolve', ref: 'main' })).sha).toBe(c2.sha)
    const okCas = await push(admin, 'cas-ok', 4_000n, { ref: 'refs/heads/main', expectedOldSha: c2.sha, newSha: c3.sha, force: true, cas: true, commits: [c3.item] })
    expect(okCas.outcome).toBe('accepted')
    expect((await query(admin, { kind: 'resolve', ref: 'main' })).sha).toBe(c3.sha)

    // Annotated tag stored verbatim and peeled for log.
    const tagRaw = new TextEncoder().encode(`object ${c3.sha}\ntype commit\ntag v1.0\ntagger Dev <dev@example.com> 1700000150 +0000\n\nRelease 1.0\n`)
    const tagSha = sha1Hex(new Uint8Array([...new TextEncoder().encode(`tag ${tagRaw.byteLength}\0`), ...tagRaw]))
    const tagPush = await push(admin, 'tag-v1', 5_000n, { ref: 'refs/tags/v1.0', expectedOldSha: null, newSha: tagSha, tags: [{ sha: tagSha, raw: b64(tagRaw) }] })
    expect(tagPush.outcome).toBe('accepted')
    expect((await query(admin, { kind: 'resolve', ref: 'refs/tags/v1.0' })).sha).toBe(tagSha)
    expect((await query(admin, { kind: 'resolve', ref: 'refs/tags/v1.0', peel: true })).sha).toBe(c3.sha)
    expect((await query(admin, { kind: 'tags', shas: [tagSha] })).tags[0]).toMatchObject({ sha: tagSha, targetSha: c3.sha, targetType: 'commit' })
    expect((await query(admin, { kind: 'log', ref: 'v1.0' })).head).toBe(c3.sha)
    // A tag of a tree or blob is refused: the repository could never serve its target back.
    const treeTagRaw = new TextEncoder().encode(`object ${c3.sha}\ntype tree\ntag t\ntagger Dev <dev@example.com> 1700000150 +0000\n\nt\n`)
    const treeTag = await push(admin, 'tag-tree', 5_500n, { tags: [{ raw: b64(treeTagRaw) }] })
    expect(treeTag.rejectionCode).toBe('source:unsupported_tag_target')

    // Branch-scoped write ACL via $publications: writer is NOT a global publisher, but gets write access to personal branch `bob`.
    const cfg = await (await admin.submit({
      operationId: 'cfg-bob',
      authorTimestampMs: 6_000n,
      visibility: 'public',
      updates: [{
        topic: '$publications',
        input: {
          action: 'configureBranch',
          branch: 'bob',
          policy: { kind: 'personal', owner: { publicKey: writer.identity.publicKey }, write: { mode: 'restricted', keys: [writer.identity.publicKey] }, read: { mode: 'restricted', keys: [writer.identity.publicKey] } },
        },
      }],
    })).materialized()
    expect(cfg.outcome).toBe('accepted')
    // `main` is published by publishers only, so is its source ref
    const mainCfg = await (await admin.submit({
      operationId: 'cfg-main', authorTimestampMs: 6_100n, visibility: 'public',
      updates: [{ topic: '$publications', input: { action: 'configureBranch', branch: 'main', policy: { kind: 'shared', write: { mode: 'publishers' } } } }],
    })).materialized()
    expect(mainCfg.outcome).toBe('accepted')
    await writer.mergeFacts(await admin.exportFacts())

    const bobCommit = commit([c3.sha], 1_700_000_200, 'Bob personal view\n')
    expect((await push(writer, 'bob-main-denied', 7_000n, { ref: 'refs/heads/main', expectedOldSha: c3.sha, newSha: bobCommit.sha, commits: [bobCommit.item] })).rejectionCode).toBe('publisher_required')
    // A ref no branch policy governs takes any writer's push
    expect((await push(writer, 'bob-tag', 7_100n, { ref: 'refs/tags/bob', expectedOldSha: null, newSha: c3.sha })).outcome).toBe('accepted')
    expect((await push(writer, 'bob-ok', 8_000n, { ref: 'refs/heads/bob', expectedOldSha: null, newSha: bobCommit.sha, commits: [bobCommit.item] })).outcome).toBe('accepted')
    // A branch writer cannot change its own branch policy (only label / description) nor the
    // default branch.
    const writerCfg = async (operationId: string, at: bigint, input: JsonValue) =>
      (await writer.submit({ operationId, authorTimestampMs: at, visibility: 'public', updates: [{ topic: '$publications', input }] })).materialized()
    expect((await writerCfg('bob-widen', 8_100n, { action: 'configureBranch', branch: 'bob', policy: { write: { mode: 'restricted', keys: [writer.identity.publicKey, admin.identity.publicKey] } } })).rejectionCode).toBe('admin_required')
    expect((await writerCfg('bob-label', 8_200n, { action: 'configureBranch', branch: 'bob', policy: { label: 'Bob' } })).outcome).toBe('accepted')
    expect((await writerCfg('bob-default', 8_300n, { action: 'setDefaultBranch', branch: 'bob' })).rejectionCode).toBe('admin_required')
    const groupsPolicy = await (await admin.submit({ operationId: 'cfg-groups', authorTimestampMs: 8_400n, visibility: 'public', updates: [{ topic: '$publications', input: { action: 'configureBranch', branch: 'grp', policy: { read: { mode: 'restricted', groups: ['g1'], hidden: true } } } }] })).materialized()
    expect(groupsPolicy.outcome).toBe('accepted')
    // Groups come only from host-attested `$admission` records (branch-groups.test.ts); a caller naming one is ignored.
    expect((await admin.query('$publications', { kind: 'canRead', branch: 'grp', principal: { groups: ['g1'] } })).value).toEqual({ allowed: false, hidden: true })

    // `invite:<32-hex>` routes live directly in `$publications.routes` and resolve deterministically via `resolveBranch`.
    const invId = '11223344556677889900aabbccddeeff'
    const invCfg = await (await admin.submit({
      operationId: 'cfg-inv-branch',
      authorTimestampMs: 8_500n,
      visibility: 'public',
      updates: [
        { topic: '$publications', input: { action: 'configureBranch', branch: 'supervisor', policy: { kind: 'shared', write: { mode: 'publishers' }, read: { mode: 'restricted', links: [`invite:${invId}`], hidden: true } } } },
        { topic: '$publications', input: { action: 'setRoute', target: `invite:${invId}`, branch: 'supervisor' } },
      ],
    })).materialized()
    expect(invCfg.outcome).toBe('accepted')
    expect((await admin.query('$publications', { kind: 'canRead', branch: 'supervisor', principal: { inviteIds: [invId] } })).value).toEqual({ allowed: true, hidden: true })
    expect((await admin.query('$publications', { kind: 'canRead', branch: 'supervisor', principal: { inviteIds: [] } })).value).toEqual({ allowed: false, hidden: true })
    const resolvedInv = (await admin.query('$publications', { kind: 'resolveBranch', principal: { inviteIds: [invId] } })).value as { branch: string; personalized: boolean; readable: string[] }
    expect(resolvedInv.branch).toBe('supervisor')
    expect(resolvedInv.personalized).toBe(true)
    expect(resolvedInv.readable).toContain('supervisor')

    // Writer can publish to `bob`, cannot publish to `main`, and reserved paths (`_host/...`, `~x/...`) are rejected.
    const pubBob = await (await writer.submit({
      operationId: 'pub-bob',
      authorTimestampMs: 9_000n,
      visibility: 'public',
      updates: [{ topic: '$publications', input: { action: 'publish', branch: 'bob', entry: 'index.html', files: [{ path: 'index.html', hash: hex64(99), size: 12, type: 'text/html' }], treeRoot: `cas:sha256-${'c'.repeat(64)}` } }],
    })).materialized()
    expect(pubBob.outcome).toBe('accepted')
    const pubMainDenied = await (await writer.submit({
      operationId: 'pub-main-denied',
      authorTimestampMs: 10_000n,
      visibility: 'public',
      updates: [{ topic: '$publications', input: { action: 'publish', branch: 'main', entry: 'index.html', files: [{ path: 'index.html', hash: hex64(99), size: 12, type: 'text/html' }], treeRoot: `cas:sha256-${'c'.repeat(64)}` } }],
    })).materialized()
    expect(pubMainDenied.outcome).toBe('rejected')
    expect(pubMainDenied.rejectionCode).toBe('publisher_required')
    const badPath = await (await admin.submit({
      operationId: 'pub-bad-path',
      authorTimestampMs: 11_000n,
      visibility: 'public',
      updates: [{ topic: '$publications', input: { action: 'publish', entry: 'index.html', files: [{ path: 'index.html', hash: hex64(1), size: 5, type: 'text/html' }, { path: '_host/hack.js', hash: hex64(2), size: 5, type: 'text/javascript' }], treeRoot: `cas:sha256-${'c'.repeat(64)}` } }],
    })).materialized()
    expect(badPath.outcome).toBe('rejected')
    expect(badPath.rejectionCode).toBe('invalid_publication_file')
    const badTilde = await (await admin.submit({
      operationId: 'pub-bad-tilde',
      authorTimestampMs: 12_000n,
      visibility: 'public',
      updates: [{ topic: '$publications', input: { action: 'publish', entry: 'index.html', files: [{ path: 'index.html', hash: hex64(1), size: 5, type: 'text/html' }, { path: '~other/x.js', hash: hex64(2), size: 5, type: 'text/javascript' }], treeRoot: `cas:sha256-${'c'.repeat(64)}` } }],
    })).materialized()
    expect(badTilde.outcome).toBe('rejected')
    expect(badTilde.rejectionCode).toBe('invalid_publication_file')
  })

  it('one branch policy governs source refs and releases: scopes grant, a removed writer named in keys does not', async () => {
    const { admin, other, writer } = await repo()
    const c1 = commit([], 1_700_000_000, 'Initial\n')
    expect((await push(admin, 'p1', 1_000n, { ref: 'refs/heads/main', expectedOldSha: null, newSha: c1.sha, commits: [c1.item] })).outcome).toBe('accepted')
    const configure = async (operationId: string, at: bigint, branch: string, policy: JsonValue) =>
      (await admin.submit({ operationId, authorTimestampMs: at, visibility: 'public', updates: [{ topic: '$publications', input: { action: 'configureBranch', branch, policy } }] })).materialized()
    expect((await configure('cfg-team', 2_000n, 'team', { write: { mode: 'restricted', scopes: ['design'] } })).outcome).toBe('accepted')
    expect((await configure('cfg-solo', 2_100n, 'solo', { write: { mode: 'restricted', keys: [writer.identity.publicKey] } })).outcome).toBe('accepted')
    expect((await configure('cfg-locked', 2_200n, 'locked', { write: { mode: 'admins' } })).outcome).toBe('accepted')
    await writer.mergeFacts(await admin.exportFacts())
    await other.mergeFacts(await admin.exportFacts())
    const publish = async (session: Session, operationId: string, at: bigint, branch: string) =>
      (await session.submit({ operationId, authorTimestampMs: at, visibility: 'public', updates: [{ topic: '$publications', input: { action: 'publish', branch, entry: 'index.html', files: [{ path: 'index.html', hash: hex64(7), size: 1, type: 'text/html' }], treeRoot: `cas:sha256-${'c'.repeat(64)}` } }] })).materialized()

    // Scope-based write: the writer lacks scope `design` until an administrator grants it.
    const t1 = commit([c1.sha], 1_700_000_100, 'Team\n')
    expect((await push(writer, 'team-denied', 3_000n, { ref: 'refs/heads/team', expectedOldSha: null, newSha: t1.sha, commits: [t1.item] })).rejectionCode).toBe('branch_write_forbidden')
    expect((await publish(writer, 'team-pub-denied', 3_100n, 'team')).rejectionCode).toBe('branch_write_forbidden')
    // Even a global publisher is not a writer of an `admins` or a restricted branch it is not named in.
    expect((await publish(other, 'locked-pub-denied', 3_200n, 'locked')).rejectionCode).toBe('admin_required')
    expect((await push(other, 'solo-denied', 3_300n, { ref: 'refs/heads/solo', expectedOldSha: null, newSha: t1.sha, commits: [t1.item] })).rejectionCode).toBe('branch_write_forbidden')
    await (await admin.admitMember({ publicKey: writer.identity.publicKey, wrapKey: writer.device.wrapKey.publicKey, reader: true, writer: true, scopes: ['design'], authorTimestampMs: 4_000n })).materialized()
    await writer.mergeFacts(await admin.exportFacts())
    expect((await push(writer, 'team-ok', 5_000n, { ref: 'refs/heads/team', expectedOldSha: null, newSha: t1.sha, commits: [t1.item] })).outcome).toBe('accepted')
    expect((await publish(writer, 'team-pub-ok', 5_100n, 'team')).outcome).toBe('accepted')
    expect((await publish(writer, 'solo-pub-ok', 5_200n, 'solo')).outcome).toBe('accepted')
    // Each release is stored once, under its branch; the default-branch view is derived by query.
    expect(Object.keys(writer.topic('$publications') as object).sort()).toEqual(['branches', 'defaultBranch', 'format', 'routes'])
    expect((await writer.query('$publications', {})).value).toMatchObject({ defaultBranch: 'main', revision: 0, current: null })
    expect((await writer.query('$publications', { branch: 'solo' })).value).toMatchObject({ branch: 'solo', revision: 1, current: { branch: 'solo' } })

    // Demoted to reader, the writer's key still named in `solo`'s policy grants nothing.
    await (await admin.admitMember({ publicKey: writer.identity.publicKey, wrapKey: writer.device.wrapKey.publicKey, reader: true, writer: false, authorTimestampMs: 6_000n })).materialized()
    await writer.mergeFacts(await admin.exportFacts())
    const s2 = commit([c1.sha], 1_700_000_200, 'Solo\n')
    const late = await push(writer, 'solo-late', 7_000n, { ref: 'refs/heads/solo', expectedOldSha: null, newSha: s2.sha, commits: [s2.item] })
    expect(late.outcome).toBe('rejected')
    expect((await publish(writer, 'solo-pub-late', 7_100n, 'solo')).outcome).toBe('rejected')
  })

  it('accepts group-scoped authored-content-v1 treeRef and rejects invalid group ids', async () => {
    const { admin } = await repo()
    const base = commit([], 1_700_000_000, 'Group tree\n')
    const groupId = hex64(77)
    const groupRef = {
      profile: 'authored-content-v1',
      applicationId: hex64(10),
      id: hex64(20),
      epoch: 0,
      group: groupId,
      bytes: 128,
      mediaType: 'application/vnd.chronolog.source-tree+json',
    }
    const badGroup = await push(admin, 'p-bad-group', 1_000n, {
      ref: 'refs/heads/main',
      expectedOldSha: null,
      newSha: base.sha,
      commits: [{ ...base.item, treeRef: { ...groupRef, group: 'not-hex' } }],
    })
    expect(badGroup.outcome).toBe('rejected')
    expect(badGroup.rejectionCode).toBe('source:invalid_tree_ref')

    const okGroup = await push(admin, 'p-ok-group', 2_000n, {
      ref: 'refs/heads/main',
      expectedOldSha: null,
      newSha: base.sha,
      commits: [{ ...base.item, treeRef: groupRef }],
    })
    expect(okGroup.outcome).toBe('accepted')
    const commits = await query(admin, { kind: 'commits', shas: [base.sha] }) as { commits: Array<{ treeRef: Record<string, unknown> }> }
    expect(commits.commits[0]?.treeRef).toEqual(groupRef)
  })

  it('resolveBranch returns null (never the forbidden defaultBranch) when defaultBranch is restricted and denied', async () => {
    const { admin } = await repo()
    const cfg = await (await admin.submit({
      operationId: 'restrict-main',
      authorTimestampMs: 1_000n,
      visibility: 'public',
      updates: [{
        topic: '$publications',
        input: { action: 'configureBranch', branch: 'main', policy: { kind: 'shared', read: { mode: 'restricted', accounts: ['acct-owner'], hidden: true } } },
      }],
    })).materialized()
    expect(cfg.outcome).toBe('accepted')
    const denied = (await admin.query('$publications', { kind: 'resolveBranch', principal: { accountId: 'acct-other' } })).value
    expect(denied).toEqual({ branch: null, defaultBranch: 'main', personalized: false, readable: [] })
    const allowed = (await admin.query('$publications', { kind: 'resolveBranch', principal: { accountId: 'acct-owner' } })).value
    expect(allowed).toEqual({ branch: 'main', defaultBranch: 'main', personalized: false, readable: ['main'] })
  })
})
