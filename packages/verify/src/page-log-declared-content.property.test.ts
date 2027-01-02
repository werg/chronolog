import { written } from '../../peer-session/src/entries.fixture.js'
import { packResults, packResultsFromNodes, takeResults } from '../../peer-session/src/log-result-nodes.js'
import { SessionPublishing } from '../../peer-session/src/log-session-publishing.js'
import { afterEach, describe, expect, it, vi } from 'vitest'
import * as fc from 'fast-check'
import { FoldInterruptedError } from '@chronolog/kernel'
import {
  DerivationTable, HOST_DESCRIPTOR_FORMAT, HOST_PROFILE, putHostDescriptor,
  type DerivationClaim, type ReducerInvocationInput,
} from '@chronolog/materializer'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, contentResourceHashes, MemoryBytesStore } from '@chronolog/records'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogApplicationSession, LogService, LogSession, notaryPolicy, type LogServiceApi, stateRootOf } from '@chronolog/peer-session'
import { claimNote } from '@chronolog/derivations'
import { contentInStore, signHostRequest } from '@chronolog/peer-session/log-service'
import { createInProcessSandbox } from '@chronolog/materializer'

afterEach(() => { vi.restoreAllMocks() })

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/**
 * Layer 3: what a page-log write may read is a function of the facts, never of what a device or the
 * service happens to hold, so no writer can stall a domain by naming content nobody publishes, on a
 * public domain or a private one. Random writes read content in these ways: a reference to
 * published content (declared and held), a reference to content only the writer holds (declared,
 * never published), a bare hash that names content without declaring it (published or not;
 * readable only once the state references it), a reference to a node the writer keeps privately
 * (plaintext), or a reference the topic's state already holds. On a private domain references are
 * private content (`ContentReference`, its id an encrypted manifest root) and the sealed fact
 * declares them in clear on its envelope. The service refuses unpublished declarations at
 * settlement; the bare hash is the program's deterministic `content:undeclared` refusal on every
 * replica, the writer holding the content as much as a reader that never saw it; a private node is
 * refused at once on a public domain, where it would go out openly, and never declared on a
 * private one (`content:undeclared`, its hash stays off the envelope); everything else is accepted.
 * A fresh reader and the writer then agree on every outcome and the state root, and neither waits.
 */
const READER = `import { get } from 'chronolog:cas';
const idOf = r => r === null || r === undefined ? null : typeof r === 'object' ? 'cas:sha256-' + r.id : r;
export default {
  reduce(state, tx) {
    const s = state ?? { seen: [], last: null };
    const p = tx.payload;
    const ref = idOf(p.ref ?? p.bare ?? (p.again ? s.last : null));
    const bytes = ref === null ? null : JSON.parse(get(ref)).bytesHex;
    return { ok: true, state: { seen: [...s.seen, [p.n, bytes]], last: p.ref ?? s.last } };
  },
  query(state) { return state },
};`

type Read = 'published' | 'unpublished' | 'bare-published' | 'bare-unpublished' | 'private-node' | 'again' | 'none'
const READS: readonly Read[] = ['published', 'unpublished', 'bare-published', 'bare-unpublished', 'private-node', 'again', 'none']
const utf8 = (s: string) => new TextEncoder().encode(s)

describe('page-log content reads: declared, held before settlement, never waited on', () => {
  it('a fresh writer reads the same reducer-created data as the publisher after a sparse checkpoint', async context => {
    // The service signs the anchors (both devices are the owner's, so the owner's key cannot): writes
    // are final SLACK_MS after their author time
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }) })
    const open = async () => {
      const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
      context.onTestFinished(() => app.close())
      await app.caughtUp()
      return app
    }
    const warm = await open()
    const code = `import { put, get } from 'chronolog:cas';
      export default {
        reduce(state) {
          if (!state?.root) return { ok: true, state: { root: 'cas:sha256-' + put('abc'.repeat(25000)) } };
          const body = JSON.parse(get(state.root)).bytesHex;
          return { ok: true, state: { length: body.length / 2, suffix: body.slice(-6) } };
        },
        query(state) { return state }
      }`
    const module = 'cas:sha256-' + await warm.cas.put(utf8(code), [], 'public')
    expect((await warm.session.bindTopic({ topic: 'doc', module })).ok).toBe(true)
    await warm.sync()
    await (await warm.write('doc', 'save', {})).finalized()
    await warm.publishCheckpoint('/')
    const cold = await open()
    expect(cold.session.checkpointBaseOf('/')).toBeDefined()
    await (await cold.write('doc', 'read', {})).finalized()
    await warm.sync()
    for (const app of [cold, warm]) {
      expect(await app.query('doc', null)).toEqual({ length: 75000, suffix: '616263' })
    }
    expect(stateRootOf(cold.session.getEngine())).toBe(stateRootOf(warm.session.getEngine()))
  })

  it('refuses undeclared content deterministically and unpublished content at settlement, and no replica stalls, public or private', async () => {
    await fc.assert(
      fc.asyncProperty(fc.constantFrom('public', 'private'), fc.array(fc.constantFrom(...READS), { minLength: 1, maxLength: 8 }), async (visibility, reads) => {
        const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
        const owner = createLogIdentity()
        const group = 'a1'.repeat(32)
        const key = generateEpochKey()
        const genesis = await createLog(host, {
          creator: owner,
          settings: { '/': { ...(visibility === 'public' ? {} : { readers: { group } }) } },
          ...(visibility === 'private' ? { initialGroups: [groupEpoch(group, key)] } : {}),
        })
        const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas: setupCas, sandbox: createInProcessSandbox() } })
        await setup.bootFromHost()
        const module = `cas:sha256-${await setupCas.put(utf8(READER), [], 'public')}`
        expect((await setup.bindTopic({ topic: 'doc', module, initialState: null })).ok).toBe(true)

        const open = async (from: LogServiceApi = host) => {
          const app = await LogApplicationSession.open({ genesis, identity: owner, host: from, store: new MemoryBytesStore(), syncIntervalMs: 0 })
          if (visibility === 'private') app.session.setGroupKey(group, key)
          await app.sync()
          return app
        }
        // The writer holds both contents; only one is on the log. It hides the other from the step
        // that would put it, and lets it out by no request, also when the service asks for it, as a
        // writer that never puts what it names would
        let hidden: string | null = null
        const writer = await open(new Proxy(host, { get(target, name) {
          const value = Reflect.get(target, name, target) as unknown
          if (name === 'putContent') return async (request: Parameters<LogServiceApi['putContent']>[0]) => {
            if (request.body.nodes.some(node => node.hash === hidden)) throw new Error('CONTENT_HIDDEN')
            return target.putContent(request)
          }
          return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
        } }))
        const cas = writer.cas
        // Only the writer has what is hidden, so these stand in for its session's alone
        vi.restoreAllMocks()
        const publishContent = Reflect.get(SessionPublishing.prototype, 'publishContent'), inlineContent = Reflect.get(SessionPublishing.prototype, 'inlineContent')
        let holdingBack = false
        vi.spyOn(SessionPublishing.prototype, 'publishContent').mockImplementation(function (this: SessionPublishing, roots, ...rest) {
          return holdingBack ? Promise.resolve(0) : publishContent.call(this, roots.filter(r => r !== hidden), ...rest)
        })
        vi.spyOn(SessionPublishing.prototype, 'inlineContent').mockImplementation(function (this: SessionPublishing, cas, roots, ...rest) {
          return hidden !== null && roots.includes(hidden) ? Promise.resolve({ kind: 'separate' }) : inlineContent.call(this, cas, roots, ...rest)
        })
        const put = async (text: string, hide: boolean): Promise<{ ref: JsonValue; id: string }> => {
          if (visibility === 'public') {
            const id = await cas.put(utf8(text), [], 'public')
            if (!hide) await writer.session.publishContent([id])
            return { ref: `cas:sha256-${id}`, id }
          }
          // The id is the encrypted manifest root (`ContentReference.id`); `content.put` puts it on the log
          const contentRef = await writer.content.put(utf8(text), { visibility: 'private', mediaType: 'text/plain' })
          return { ref: contentRef as unknown as JsonValue, id: (contentRef as { id: string }).id }
        }
        const published = await put('on the log', false)
        const unpublishedId = visibility === 'public' ? await cas.put(utf8('only here'), [], 'public') : null
        hidden = unpublishedId
        const unpublished = unpublishedId !== null ? { ref: `cas:sha256-${unpublishedId}` as JsonValue, id: unpublishedId } : await (async () => {
          // Held back while `content.put` tries to put it (its id is known only after), then hidden
          holdingBack = true
          const r = await put('only here', true)
          holdingBack = false
          hidden = r.id
          return r
        })()
        const privateNode = await cas.put(utf8('kept privately'), [], 'private')
        const payloads = reads.map((read, n) => ({
          n,
          ...(read === 'published' ? { ref: published.ref } : {}),
          ...(read === 'unpublished' ? { ref: unpublished.ref } : {}),
          ...(read === 'bare-published' ? { bare: published.id } : {}),
          ...(read === 'bare-unpublished' ? { bare: unpublished.id } : {}),
          ...(read === 'private-node' ? { ref: `cas:sha256-${privateNode}` } : {}),
          ...(read === 'again' ? { again: true } : {}),
        }))
        const ids: string[] = []
        // What a device keeps as private never goes out openly: such a write is refused at once, and nothing of it is recorded
        const refusedAtOnce = (read: string) => visibility === 'public' && read === 'private-node'
        for (const payload of payloads) {
          const write = writer.write('doc', 'see', payload)
          if (refusedAtOnce(reads[payload.n]!)) {
            await expect(write).rejects.toThrow(`CONTENT_UNAVAILABLE:${privateNode}`)
            ids.push('')
          } else ids.push((await write).id)
        }
        await writer.sync()

        const reader = await open()
        await reader.sync()
        await writer.sync()
        for (const s of [writer, reader]) expect(s.status.interruptedFolds).toEqual([])

        // What settled, in order: everything but what declares content the service lacks. A bare
        // hash is readable once the state references it (an earlier write kept the reference)
        let stateNamesPublished = false
        for (const [n, read] of reads.entries()) {
          const id = ids[n]!
          if (refusedAtOnce(read)) continue
          if (read === 'unpublished') {
            expect(writer.session.refusalOf(id), `${visibility} ${read} #${n}`).toMatchObject({ code: 'CONTENT_UNAVAILABLE' })
            for (const s of [writer, reader]) expect(s.session.getEngine().getOutcome(id, 0)).toBeUndefined()
            continue
          }
          const undeclared = (read === 'bare-published' && !stateNamesPublished) || read === 'bare-unpublished' || read === 'private-node'
          if (read === 'published') stateNamesPublished = true
          for (const s of [writer, reader]) {
            expect(s.session.getEngine().getOutcome(id, 0), `${visibility} ${read} #${n}`).toMatchObject(undeclared
              ? { status: 'rejected', reason: expect.stringMatching(/^content:undeclared/u) }
              : { status: 'accepted' })
          }
        }
        const reference = reader.session.getEngine()
        expect(stateRootOf(writer.session.getEngine())).toBe(stateRootOf(reference))
        for (const s of [writer, reader]) await s.close()
      }),
      { numRuns: 20 },
    )
  }, 600_000)

  /**
   * A declared tree lies in parts: in the log, in shared content (which vouches for what lies there whole, or for nothing while it is
   * filling), at the device, or nowhere. A write is kept exactly if no node of it is nowhere, whatever the device was served before,
   * and then every node can be read at the service.
   */
  it('a write is kept exactly if each node of what it declares is somewhere', async () => {
    const PLACES = ['log', 'shared', 'device', 'both'] as const
    await fc.assert(fc.asyncProperty(
      fc.array(fc.record({ place: fc.constantFrom(...PLACES), nowhere: fc.integer({ min: 0, max: 11 }).map(n => n === 0), above: fc.nat() }), { minLength: 1, maxLength: 12 }),
      fc.boolean(), fc.boolean(), async (spec, vouches, looked) => {
        const all = new ContentAddressedStore({ store: new MemoryBytesStore() }), sharedStore = new MemoryBytesStore(), shared = new ContentAddressedStore({ store: sharedStore })
        // Node 0 is the root; each other one hangs under one before it
        const under = spec.map((_, i) => spec.flatMap(({ above }, j) => j > 0 && above % j === i ? [j] : []))
        const ids: string[] = []
        for (let i = spec.length - 1; i >= 0; i--) ids[i] = await all.put(utf8(`node ${i}`), under[i]!.map(j => ids[j]!), 'public')
        const node = async (i: number) => (await all.get(ids[i]!, 'public'))!
        const at = (...places: readonly string[]) => spec.flatMap(({ place, nowhere }, i) => !nowhere && places.includes(place) ? [i] : [])
        const inShared = new Set(at('shared', 'both'))
        for (const i of inShared) { const { bytes, links } = await node(i); await shared.put(bytes, links, 'public') }
        const wholeThere = (i: number): boolean => inShared.has(i) && under[i]!.every(wholeThere)
        const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(),
          content: [contentInStore({ store: sharedStore, whole: async hashes => hashes.map(hash => vouches && ids.includes(hash) && wholeThere(ids.indexOf(hash))) })] })
        const owner = createLogIdentity(), genesis = await createLog(host, { creator: owner })
        const logged = await Promise.all(at('log').map(async i => ({ hash: ids[i]!, encoded: (await all.getRaw(ids[i]!, 'public'))!, partition: 'public' as const })))
        if (logged.length > 0) await host.putContent(signHostRequest({ to: host.address, action: 'put_content', logId: genesis.logId, signer: owner, issuedAtMs: Date.now(), body: { nodes: logged, roots: [] } }))
        const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
        try {
          await app.sync()
          const module = 'cas:sha256-' + await app.cas.put(utf8(READER), [], 'public')
          expect((await app.session.bindTopic({ topic: 'doc', module, initialState: null })).ok).toBe(true)
          if (looked) await app.session.fetchContent(at('log', 'shared', 'both').map(i => ids[i]!), undefined, { links: false })
          for (const i of at('device', 'both')) { const { bytes, links } = await node(i); await app.cas.put(bytes, links, 'public') }
          const op = await app.submit({ operationId: 'one', updates: [{ topic: 'doc', input: { n: 1 } }], content: [ids[0]!] })
          await app.sync()
          const nowhere = spec.flatMap((s, i) => s.nowhere ? [ids[i]!] : [])
          expect((await op.materialized()).outcome).toBe(nowhere.length === 0 ? 'accepted' : 'rejected')
          if (nowhere.length === 0) expect((await host.getContent(genesis.logId, ids)).absent).toEqual([])
          else expect(app.session.refusalOf(op.id)).toMatchObject({ code: 'CONTENT_UNAVAILABLE', reason: expect.stringMatching(new RegExp(`lacks (?:${nowhere.join('|')}) too`, 'u')) })
        } finally { await app.close() }
      }), { numRuns: 60 })
  }, 600_000)

  /**
   * Inside a derivation run (`chronolog:derive`, started by the replica's `DerivationTable`, not by
   * the reducer) a read outside what the request and descriptor name is a fault of the run: the
   * executing replica waits (`FoldInterruptedError`), it never rejects, so it cannot fold otherwise
   * than a replica that trusted a claim for the same request. The reducer's own reads, a request
   * naming content it may not read included, stay its deterministic `content:undeclared`, the same
   * on both. A claim whose output names content its node does not link counts for nothing.
   */
  it('a trusting and an executing replica never split on an undeclared read inside a derivation', async () => {
    const HOST = `import { get } from 'chronolog:cas';
export default {
  derive({ inputs }) {
    const ref = inputs.ref ?? inputs.hex ?? null;
    const seen = ref === null ? null : JSON.parse(get(ref)).bytesHex.length;
    return { output: { seen, names: inputs.names ?? null }, reads: {} };
  },
  query(context, q) { return q.query === 'valid'; },
};`
    const REDUCER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx) {
    const p = tx.payload;
    const inputs = p.forge !== undefined ? { ref: 'cas:sha256-' + p.forge } : p.inputs;
    try { return { ok: true, state: { out: derive({ fn: p.fn, inputs, context: {} }) } }; }
    catch (e) { return { ok: true, state: { caught: String(e && e.message) } }; }
  },
};`
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const put = async (v: string | JsonValue, links: readonly string[] = []) =>
      cas.put(utf8(typeof v === 'string' ? v : canonicalJson(v)), links, 'public')
    const ref = (h: string) => `cas:sha256-${h}`
    const fn = await putHostDescriptor(cas, {
      format: HOST_DESCRIPTOR_FORMAT, profile: HOST_PROFILE,
      host: { module: ref(await put(HOST)), imports: {} }, maxFuel: 1_000_000,
    })
    const reducer = ref(await put(REDUCER))
    const content = await put('drive page')
    const checkpoint = await put('checkpoint')
    const sandbox = createInProcessSandbox()
    const SIGNER = '1'.repeat(64)

    type Mode = 'declared' | 'undeclared-in-run' | 'forged-by-reducer' | 'none'
    const fold = async (payload: JsonValue, table: DerivationTable) => {
      const input: ReducerInvocationInput = {
        imports: { 'app/r': reducer }, builtins: {}, derive: table, moduleSpecifier: 'app/r', exportName: 'default', method: 'reduce',
        logId: 'a'.repeat(64), state: null, payload,
        tx: { logId: 'a'.repeat(64), opId: 'b'.repeat(64), author: 'c'.repeat(64), authorTimestampMs: 1, operationId: 'b'.repeat(64) },
        topics: {}, cas, casPartition: 'public', readOnly: false,
        maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 1_000_000,
        // As the page-log fold scopes a public fact's write: what its payload declares
        contentReads: { declared: contentResourceHashes([payload]) },
      }
      try {
        const r = await sandbox.invoke(input)
        return r.ok ? { kind: 'ok' as const, value: r.value } : { kind: 'rejected' as const, code: r.code }
      } catch (err) {
        if (err instanceof FoldInterruptedError) return { kind: 'interrupted' as const }
        throw err
      }
    }

    await fc.assert(fc.asyncProperty(
      fc.constantFrom<Mode>('declared', 'undeclared-in-run', 'forged-by-reducer', 'none'),
      fc.boolean(), fc.boolean(),
      async (mode, namesCheckpoint, claimLinks) => {
        const inputs: Record<string, JsonValue> = {
          ...(mode === 'declared' ? { ref: ref(content) } : {}),
          ...(mode === 'undeclared-in-run' ? { hex: content } : {}),
          ...(namesCheckpoint ? { names: ref(checkpoint) } : {}),
        }
        const payload: JsonValue = mode === 'forged-by-reducer' ? { fn, forge: content } : { fn, inputs }
        // A claimer that ran without the rule: the output an unrestricted run gives
        const output: JsonValue = { seen: mode === 'none' || mode === 'forged-by-reducer' ? null : 2 * 'drive page'.length, names: namesCheckpoint ? ref(checkpoint) : null }
        const claim: DerivationClaim = {
          // Claims name their profile (`runtime`); an untagged one counts for nothing (f24c45c9)
          runtime: HOST_PROFILE,
          signerHex: SIGNER,
          outputRoot: ref(await put(output, claimLinks ? contentResourceHashes([output]) : [])),
          readsRoot: ref(await put({})),
          factId: 'f'.repeat(64),
        }
        const executing = new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' }, claims: () => [claim] })
        const trusting = new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'trust', trustedSigners: new Set([SIGNER]), threshold: 1 }, claims: () => [claim] })
        const ran = await fold(payload, executing)
        const trusted = await fold(payload, trusting)

        // Never a split: an executing replica either folds what the trusting one folds, or waits
        if (ran.kind !== 'interrupted' && trusted.kind !== 'interrupted') expect(ran).toEqual(trusted)
        expect(ran.kind === 'rejected' && ran.code === 'content:undeclared' && trusted.kind === 'ok').toBe(false)
        if (mode === 'undeclared-in-run') {
          expect(ran.kind).toBe('interrupted')
          // A claim taken only when its output links what it names; otherwise it runs, and waits too
          expect(trusted.kind).toBe(claimLinks || !namesCheckpoint ? 'ok' : 'interrupted')
        }
        if (mode === 'forged-by-reducer') {
          // The reducer's own read: its deterministic rejection, on both, whatever either holds
          expect(ran).toEqual({ kind: 'rejected', code: 'content:undeclared' })
          expect(trusted).toEqual(ran)
        }
        if (mode === 'declared' || mode === 'none') expect(ran.kind).toBe('ok')
      },
    ), {
      numRuns: 40,
      // Seed 864652252, path "2:1": a claim with no runtime, never taken, left the trusting replica waiting
      examples: [['undeclared-in-run', false, false]],
    })
    sandbox.dispose()
  }, 600_000)
})

it('direct result hints admit only named public bytes and immediate links, within the sender budget', async () => {
  const author = createLogIdentity()
  const source = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const leaf = await source.put(utf8('text'), [], 'public')
  const root = await source.put(utf8('answer'), [leaf], 'public')
  const other = await source.put(utf8('unrelated'), [], 'public')
  const hidden = await source.put(utf8('private'), [], 'private')
  const fact = written(author, { logId: 'aa'.repeat(32), domain: '/', at: 1, notes: [claimNote({ kind: 'execution', derivationHash: 'aa'.repeat(32), outputRoot: casRef(root), context: { reads: casRef(hidden) } })] }).said
  const nodes = packResults(source, [fact], 65536)
  expect(nodes.map(n => n.hash)).toEqual([root, leaf])
  expect(packResults(source, [fact], 0)).toEqual([])
  const dest = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await takeResults(dest, [fact], [
    { hash: other, bytes: (await source.getRaw(other, 'public'))! },
    { hash: root, bytes: nodes[1]!.bytes }, nodes[1]!,
  ])
  for (const h of [other, root, leaf]) expect(await dest.getRaw(h, 'public')).toBeNull()
  await takeResults(dest, [fact], nodes)
  for (const h of [root, leaf]) expect(await dest.getRaw(h, 'public')).toEqual(await source.getRaw(h, 'public'))
})

it('a public command with a declared input can travel directly before an execution claim exists', async () => {
  const author = createLogIdentity()
  const source = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await source.put(utf8('edited file'), [], 'public')
  const fact = written(author, { logId: 'aa'.repeat(32), domain: '/', at: 1, commands: [{ topic: 'editor', command: 'save', input: { file: casRef(hash) } }] }).said
  expect(packResults(source, [fact], 1024).map(n => n.hash)).toEqual([hash])
})

it('execution claim hints include leaf outputs but never push interior process checkpoint trees into passive replicas', async () => {
  const author = createLogIdentity()
  const source = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const memPage = await source.put(utf8('wasm-ram-page'), [], 'public')
  const checkpointRoot = await source.put(utf8('{"memoryRoot":"..."}'), [memPage], 'public')
  const stdoutLeaf = await source.put(utf8('hello\n'), [], 'public')
  const outputRoot = await source.put(utf8('{"checkpointRoot":"...","stdout":"..."}'), [checkpointRoot, stdoutLeaf].sort(), 'public')
  const claimFact = written(author, { logId: 'bb'.repeat(32), domain: '/', at: 1, notes: [claimNote({ kind: 'execution', derivationHash: 'bb'.repeat(32), outputRoot: casRef(outputRoot) })] }).said

  const packed = packResults(source, [claimFact], 65536)
  expect(packed.map(n => n.hash)).toEqual([outputRoot, stdoutLeaf])

  const available = new Map<string, Uint8Array>()
  for (const h of [outputRoot, checkpointRoot, stdoutLeaf, memPage]) {
    available.set(h, (await source.getRaw(h, 'public'))!)
  }
  const noticePacked = packResultsFromNodes([claimFact], available, 65536, 32)
  expect(noticePacked.map(n => n.hash)).toEqual([outputRoot, stdoutLeaf])

  // Even if a sender attaches checkpointRoot directly, takeResults refuses interior subtrees of a claim.
  const dest = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await takeResults(dest, [claimFact], [
    { hash: outputRoot, bytes: available.get(outputRoot)! },
    { hash: checkpointRoot, bytes: available.get(checkpointRoot)! },
    { hash: stdoutLeaf, bytes: available.get(stdoutLeaf)! },
    { hash: memPage, bytes: available.get(memPage)! },
  ])
  expect(await dest.getRaw(outputRoot, 'public')).toEqual(available.get(outputRoot))
  expect(await dest.getRaw(stdoutLeaf, 'public')).toEqual(available.get(stdoutLeaf))
  expect(await dest.getRaw(checkpointRoot, 'public')).toBeNull()
  expect(await dest.getRaw(memPage, 'public')).toBeNull()

  // Non-claim declared content (e.g. VFS / app scene CoW trees) still packs and admits nested subtrees.
  const fileLeaf = await source.put(utf8('scene-bytes'), [], 'public')
  const dirRoot = await source.put(utf8('{"file":"..."}'), [fileLeaf], 'public')
  const editFact = written(author, { logId: 'bb'.repeat(32), domain: '/', at: 2, commands: [{ topic: 'wm', command: 'saveGui', input: { root: casRef(dirRoot) } }] }).said
  const editPacked = packResults(source, [editFact], 65536)
  expect(editPacked.map(n => n.hash)).toEqual([dirRoot, fileLeaf])
  await takeResults(dest, [editFact], editPacked)
  expect(await dest.getRaw(dirRoot, 'public')).toEqual(await source.getRaw(dirRoot, 'public'))
  expect(await dest.getRaw(fileLeaf, 'public')).toEqual(await source.getRaw(fileLeaf, 'public'))
})
