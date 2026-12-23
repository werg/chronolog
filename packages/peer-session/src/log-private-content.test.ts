import { written } from './entries.fixture.js'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, contentListNodes, encodeGitCommitPayload, MemoryBytesStore, sha1Hex } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession } from './log-application.js'
import { computeIntentId, encodeEnvelopeOuterPayload, verifyEnvelopeOuter, type UnsignedFact } from '@chronolog/kernel'
import { signMLDSA65Sync } from '@chronolog/protocol/primitives'
import { LogService, LogSession, createLog, createLogIdentity, decryptFactFromGroup, encryptFactForGroup, generateEpochKey, groupEpoch } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

/**
 * Content a write brings in on a private page: the sealed fact declares, in clear on its envelope,
 * the content ids its parts name (an encrypted manifest root, `ContentReference.id`), the service
 * settles it only holding them, and every member's fold reads them. One test per kind of flow
 * that names content in a private write: a Git push's trees, an attachment a program indexes (and
 * opens), a release record naming its files and their tree, and a file a `chronolog/vfs` write
 * names by reference.
 */

const utf8 = (s: string) => new TextEncoder().encode(s)
type Ref = Record<string, unknown> & { readonly id: string }

async function privatePage(bind: (setup: LogSession, cas: ContentAddressedStore) => Promise<void>) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const group = 'a1'.repeat(32)
  const key = generateEpochKey()
  const genesis = await createLog(host, { finality: quickFinality(host),
    creator: owner,
    domains: [{ domain: 'app', privacy: { content: { group } }, isDefaultDomain: true, topics: ['t'] }],
    initialGroups: [groupEpoch(group, key)],
  })
  const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas: setupCas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  await bind(setup, setupCas)
  const open = async () => {
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    app.session.setGroupKey(group, 1, key)
    await app.sync()
    return app
  }
  const writer = await open()
  /** Private content on the log (`content.put` puts its ciphertext on the service). */
  const seal = async (text: string): Promise<Ref> =>
    JSON.parse(JSON.stringify(await writer.content.put(utf8(text), { visibility: 'private', deduplicate: true, mediaType: 'text/plain' }))) as Ref
  const write = async (input: unknown, content: readonly string[] = []) => {
    const op = await writer.submit({ updates: [{ topic: 't', command: 'do', input }], content })
    return { id: op.id, result: await op.finalized() }
  }
  /** Another member device: it fetches what the writes declared and folds to the writer's state. */
  const agree = async (query: unknown = { kind: 'state' }) => {
    await writer.sync()
    const reader = await open()
    try {
      expect(reader.status.interruptedFolds).toEqual([])
      expect(writer.status.interruptedFolds).toEqual([])
      expect(stateRootOf(reader.session.getEngine('app'))).toBe(stateRootOf(writer.session.getEngine('app')))
      return await reader.query<unknown>('t', query)
    } finally {
      await reader.close()
    }
  }
  /** A directory with the sealed text `text` that names `files`. Its node is in clear, on the log as far as it can be. */
  const directory = async (text: Ref, files: readonly Ref[] = []): Promise<string> => {
    const { root, nodes } = contentListNodes(text, files)
    for (const node of nodes) await writer.cas.put(node.bytes, node.links, 'public')
    await writer.session.publishContent([root]).catch(() => undefined)
    return root
  }
  return { writer, seal, directory, write, agree, close: () => writer.close() }
}

const bindSource = async (setup: LogSession, cas: ContentAddressedStore) => {
  const imports = await seedStandardModules(cas)
  expect((await setup.bindTopic({ domain: 'app', topic: 't', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports })).ok).toBe(true)
}

const bindModule = (source: string) => async (setup: LogSession, cas: ContentAddressedStore) => {
  const module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 't', module, initialState: null })).ok).toBe(true)
}

function commit(parents: readonly string[], timestampSec: number, message: string, tree: string) {
  const who = { name: 'Dev', email: 'dev@example.com', timestampSec, tzOffset: '+0000' }
  const raw = encodeGitCommitPayload({ treeSha: sha1Hex(utf8(`tree:${message}`)), parents, author: who, committer: who, message })
  const sha = sha1Hex(new Uint8Array([...utf8(`commit ${raw.byteLength}\0`), ...raw]))
  return { sha, item: { sha, raw: Buffer.from(raw).toString('base64'), files: 1, bytes: 10, treeRef: casRef(tree) } }
}

describe('content a private write brings in', () => {
  it('a Git push names the node of its directory: settled once all the node links is on the log, and every member folds it', async () => {
    const page = await privatePage(bindSource)
    try {
      const root = await page.directory(await page.seal('tree 0'), [await page.seal('file 0')])
      const c0 = commit([], 1_700_000_000, 'Base\n', root)
      const push = (c: ReturnType<typeof commit>, expectedOldSha: string | null) => ({ action: 'push', ref: 'refs/heads/main', expectedOldSha, newSha: c.sha, commits: [c.item] })
      // Not declared: the record would keep a reference it may not read
      expect((await page.write(push(c0, null))).result).toMatchObject({ outcome: 'rejected', rejectionCode: expect.stringMatching(/^content:undeclared/u) })
      expect((await page.write(push(c0, null), [root])).result).toMatchObject({ outcome: 'accepted' })
      // A text, or a file, that nobody stored: the push is refused, never settled
      const lost = [
        await page.directory({ ...await page.seal('tree 1'), id: 'c0'.repeat(32) }),
        await page.directory(await page.seal('tree 2'), [{ ...await page.seal('file 2'), id: 'c1'.repeat(32) }]),
      ]
      for (const [i, tree] of lost.entries()) {
        const op = await page.writer.submit({ updates: [{ topic: 't', command: 'do', input: push(commit([c0.sha], 1_700_000_100 + i, 'Lost\n', tree), c0.sha) }], content: [tree] })
        await page.writer.sync()
        await Promise.race([op.finalized(), new Promise(resolve => setTimeout(resolve, SLACK_MS + 4_000))])
        expect(page.writer.session.refusalOf(op.id)).toMatchObject({ code: 'CONTENT_UNAVAILABLE' })
      }
      await page.agree()
      expect((await page.writer.query<{ sha: string | null }>('t', { kind: 'resolve', ref: 'main' })).sha).toBe(c0.sha)
    } finally {
      await page.close()
    }
  }, 120_000)

  it('an attachment a program indexes and opens: the sealed ciphertext it reads is declared and fetchable', async () => {
    const page = await privatePage(bindModule(`import { get } from 'chronolog:cas';
export default {
  reduce(state, tx) {
    const s = state ?? { attachments: [] };
    const ref = tx.payload.attachment;
    // The encrypted manifest: what every member's fold reads, whatever it holds
    const manifest = JSON.parse(get('cas:sha256-' + ref.id)).bytesHex.length;
    return { ok: true, state: { attachments: [...s.attachments, { ref, manifest }] } };
  },
  query(state) { return state },
};`))
    try {
      for (const name of ['a', 'b']) {
        expect((await page.write({ attachment: await page.seal(`attachment ${name}`) })).result).toMatchObject({ outcome: 'accepted' })
      }
      const state = await page.agree() as { attachments: unknown[] }
      expect(state.attachments).toHaveLength(2)
    } finally {
      await page.close()
    }
  }, 120_000)

  it('a release record names its sealed files and their tree: the tree node is declared by name, and a root no one stores is refused', async () => {
    const page = await privatePage(bindModule(`export default {
  reduce(state, tx) { return { ok: true, state: { ...(state ?? {}), [tx.payload.branch]: tx.payload.release } } },
  query(state) { return state },
};`))
    try {
      const files = [await page.seal('index.html'), await page.seal('app.mjs')]
      const release = (treeRoot: string) => ({ entry: 'index.html', treeRoot: `cas:sha256-${treeRoot}`, files: files.map((content, i) => ({ path: `f${i}`, content })) })
      const publishRelease = async (branch: string, treeRoot: string, content?: readonly string[]) => {
        const op = await page.writer.submit({ updates: [{ topic: 't', input: { branch, release: release(treeRoot) } }], ...(content !== undefined ? { content } : {}) })
        await page.writer.sync()
        return { id: op.id, result: await Promise.race([op.finalized(), new Promise(resolve => setTimeout(() => resolve('pending'), SLACK_MS + 4_000))]) }
      }
      // The tree is a node linking its files, on the log: the record declares it by name (a `cas:`
      // reference may name plaintext, so a sealed write never declares one by itself)
      const tree = await page.writer.cas.put(utf8(JSON.stringify(files.map(f => f.id))), files.map(f => f.id), 'public')
      await page.writer.session.publishContent([tree])
      // Naming it without declaring it: the record would keep a reference it may not read
      expect((await publishRelease('undeclared', tree)).result).toMatchObject({ outcome: 'rejected', rejectionCode: expect.stringMatching(/^content:undeclared/u) })
      expect((await publishRelease('main', tree, [tree])).result).toMatchObject({ outcome: 'accepted' })
      // A tree root computed but never stored, declared: refused at settlement
      const computed = 'c0'.repeat(32)
      const refused = await publishRelease('next', computed, [computed])
      expect(page.writer.session.refusalOf(refused.id)).toMatchObject({ code: 'CONTENT_UNAVAILABLE' })
      expect(Object.keys(await page.agree() as object)).toEqual(['main'])
    } finally {
      await page.close()
    }
  }, 120_000)

  it('a chronolog/vfs write names a sealed file by reference', async () => {
    const page = await privatePage(async (setup, cas) => {
      const imports = await seedStandardModules(cas)
      expect((await setup.bindTopic({ domain: 'app', topic: 't', module: imports['chronolog/vfs']!, exportName: 'default', imports })).ok).toBe(true)
    })
    try {
      const ref = await page.seal('file bytes')
      const written = await page.write({ command: 'writeFile', arguments: { path: '/notes.txt', ref, size: 10 } })
      expect(written.result).toMatchObject({ outcome: 'accepted' })
      expect(await page.agree({ query: 'stat', arguments: { path: '/notes.txt' } })).toMatchObject({ ref: { id: ref.id } })
    } finally {
      await page.close()
    }
  }, 120_000)

  it('a `cas:` node a sealed write reads is declared only when its author names it', async () => {
    const page = await privatePage(bindModule(`import { get } from 'chronolog:cas';
export default {
  reduce(state, tx) { return { ok: true, state: { n: JSON.parse(get(tx.payload.node)).bytesHex.length } } },
  query(state) { return state },
};`))
    try {
      // A public node on the log (as key-group boxes are): its hash may name plaintext, so it is not declared by itself
      const node = await page.writer.cas.put(utf8('boxes'), [], 'public')
      await page.writer.session.publishContent([node])
      const undeclared = await page.writer.submit({ updates: [{ topic: 't', input: { node: `cas:sha256-${node}` } }] })
      expect(await undeclared.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: expect.stringMatching(/^content:undeclared/u) })
      const declared = await page.writer.submit({ updates: [{ topic: 't', input: { node: `cas:sha256-${node}` } }], content: [node] })
      expect(await declared.finalized()).toMatchObject({ outcome: 'accepted' })
      expect(await page.agree()).toEqual({ n: 10 })
    } finally {
      await page.close()
    }
  }, 120_000)

  it('the envelope carries the sealed fact\'s declarations in clear, signed and bound to the fact', async () => {
    const author = createLogIdentity()
    const key = generateEpochKey()
    const group = 'b2'.repeat(32)
    const unsigned: UnsignedFact = {
      v: 1, author: author.publicKey, authorTime: 1, target: { kind: 'log', logId: 'c3'.repeat(32) }, label: group, epoch: 1,
      parts: [{ kind: 'command', topic: 't', command: 'do', input: { attachment: { profile: 'authored-content-v1', applicationId: 'c3'.repeat(32), id: 'd4'.repeat(32), epoch: 1, bytes: 1, mediaType: 'text/plain' } } }],
      content: ['d4'.repeat(32)],
    }
    const fact = signFact(unsigned, author.signingSeed)
    // The declarations are the write's: part of its intent
    expect(computeIntentId(unsigned)).not.toBe(computeIntentId({ ...unsigned, content: ['e5'.repeat(32)] }))
    expect(() => signFact({ ...unsigned, content: ['e5'.repeat(32), 'd4'.repeat(32)] }, author.signingSeed)).toThrow(/CODEC_INVALID_CONTENT|content ids/u)
    const env = await encryptFactForGroup({ fact, authorSigningSeed: author.signingSeed, groupKey: key, epoch: 1 })
    expect(env.content).toEqual(['d4'.repeat(32)])
    expect(verifyEnvelopeOuter(env).ok).toBe(true)
    expect((await decryptFactFromGroup(env, key)).content).toEqual(['d4'.repeat(32)])
    // Changed in transit: the outer signature no longer holds
    expect(verifyEnvelopeOuter({ ...env, content: ['e5'.repeat(32)] }).ok).toBe(false)
    // Re-signed by the author over other declarations than the sealed fact's: no replica folds it
    const relabelled = { ...env, content: ['e5'.repeat(32)] }
    const forged = { ...relabelled, authorSignature: signMLDSA65Sync(author.signingSeed, encodeEnvelopeOuterPayload(relabelled)) }
    expect(verifyEnvelopeOuter(forged).ok).toBe(true)
    await expect(decryptFactFromGroup(forged, key)).rejects.toThrow('DECRYPTED_FACT_CONTENT_MISMATCH')
  })
})
