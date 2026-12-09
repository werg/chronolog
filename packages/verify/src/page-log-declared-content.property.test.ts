import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { FoldInterruptedError } from '@chronolog/kernel'
import {
  DerivationTable, MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, putMachineDescriptor, QuickJsSandbox,
  type DerivationClaim, type ReducerInvocationInput,
} from '@chronolog/materializer'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, contentResourceHashes, MemoryBytesStore } from '@chronolog/records'
import { createLog, createLogIdentity, LogApplicationSession, LogService, LogSession } from '@chronolog/peer-session'

/**
 * Layer 3: what a page-log write may read is a function of the facts, never of what a device or the
 * service happens to hold, so no writer can stall a domain by naming content nobody publishes.
 * Random writes read content four ways: a reference to published content (declared and held), a
 * reference to content only the writer holds (declared, never published), a bare hash that names
 * content without declaring it (published or not; readable only once the state references it), or
 * a reference the topic's state already holds.
 * The service refuses the unpublished declaration at settlement; the bare hash is the program's
 * deterministic `content:undeclared` refusal on every replica, the writer holding the content as
 * much as a reader that never saw it; everything else is accepted. A fresh reader and the writer
 * then agree on every outcome and the state root, and neither waits on anything.
 */
const READER = `import { get } from 'chronolog:cas';
export default {
  reduce(state, tx) {
    const s = state ?? { seen: [], last: null };
    const p = tx.payload;
    const ref = p.ref ?? p.bare ?? (p.again ? s.last : null);
    const bytes = ref === null ? null : JSON.parse(get(ref)).bytesHex;
    return { ok: true, state: { seen: [...s.seen, [p.n, bytes]], last: p.ref ?? s.last } };
  },
  query(state) { return state },
};`

type Read = 'published' | 'unpublished' | 'bare-published' | 'bare-unpublished' | 'again' | 'none'
const READS: readonly Read[] = ['published', 'unpublished', 'bare-published', 'bare-unpublished', 'again', 'none']
const utf8 = (s: string) => new TextEncoder().encode(s)

describe('page-log content reads: declared, held before settlement, never waited on', () => {
  it('refuses undeclared content deterministically and unpublished content at settlement, and no replica stalls', async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(fc.constantFrom(...READS), { minLength: 1, maxLength: 8 }), async reads => {
        const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
        const owner = createLogIdentity()
        const genesis = await createLog(host, {
          creator: owner,
          domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['doc'], order: 'authored' }],
        })
        const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas: setupCas, sandbox: new QuickJsSandbox() } })
        await setup.bootFromHost()
        const module = `cas:sha256-${await setupCas.put(utf8(READER), [], 'public')}`
        expect((await setup.bindTopic({ domain: 'app', topic: 'doc', module, initialState: null })).ok).toBe(true)

        // The writer holds both nodes; only one is on the log. It writes through the session (no
        // automatic publication), as a writer that never puts what it names would
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), cas, syncIntervalMs: 0 })
        await writer.sync()
        const published = await cas.put(utf8('on the log'), [], 'public')
        const unpublished = await cas.put(utf8('only here'), [], 'public')
        await writer.session.publishContent([published])
        const payloads = reads.map((read, n) => ({
          n,
          ...(read === 'published' ? { ref: `cas:sha256-${published}` } : {}),
          ...(read === 'unpublished' ? { ref: `cas:sha256-${unpublished}` } : {}),
          ...(read === 'bare-published' ? { bare: published } : {}),
          ...(read === 'bare-unpublished' ? { bare: unpublished } : {}),
          ...(read === 'again' ? { again: true } : {}),
        }))
        const ids: string[] = []
        // The writer would put what it holds; hide the unpublished node from that step only
        const publish = writer.session.publishContent.bind(writer.session)
        writer.session.publishContent = (roots: readonly string[]) => publish(roots.filter(r => r !== unpublished))
        for (const payload of payloads) ids.push((await writer.write('doc', 'see', payload)).id)
        await writer.sync()

        const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
        await reader.sync()
        await writer.sync()
        for (const s of [writer, reader]) expect(s.status.interruptedFolds).toEqual([])

        // What settled, in order: everything but the unpublished declarations. A bare hash is
        // readable once the state references it (an earlier write kept the reference)
        let stateNamesPublished = false
        for (const [n, read] of reads.entries()) {
          const id = ids[n]!
          if (read === 'unpublished') {
            expect(writer.session.refusalOf(id)).toMatchObject({ code: 'CONTENT_UNAVAILABLE' })
            for (const s of [writer, reader]) expect(s.session.getEngine('app').getOutcome(id, 0)).toBeUndefined()
            continue
          }
          const undeclared = (read === 'bare-published' && !stateNamesPublished) || read === 'bare-unpublished'
          if (read === 'published') stateNamesPublished = true
          for (const s of [writer, reader]) {
            expect(s.session.getEngine('app').getOutcome(id, 0), `${read} #${n}`).toMatchObject(undeclared
              ? { status: 'rejected', reason: expect.stringMatching(/^content:undeclared/u) }
              : { status: 'accepted' })
          }
        }
        const reference = reader.session.getEngine('app')
        expect(writer.session.getEngine('app').computeStateRoot()).toBe(reference.computeStateRoot())
        for (const s of [writer, reader]) await s.close()
      }),
      { numRuns: 15 },
    )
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
    const fn = await putMachineDescriptor(cas, {
      format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator: ref(await put('emulator')), builtin: MACHINE_BUILTIN_ID,
      host: { module: ref(await put(HOST)), imports: {} }, maxRamBytes: 65536, maxFuel: 1_000_000,
    })
    const reducer = ref(await put(REDUCER))
    const content = await put('drive page')
    const checkpoint = await put('checkpoint')
    const sandbox = new QuickJsSandbox()
    const SIGNER = '1'.repeat(64)

    type Mode = 'declared' | 'undeclared-in-run' | 'forged-by-reducer' | 'none'
    const fold = async (payload: JsonValue, table: DerivationTable) => {
      const input: ReducerInvocationInput = {
        imports: { 'app/r': reducer }, builtins: {}, derive: table, moduleSpecifier: 'app/r', exportName: 'default', method: 'reduce',
        logId: 'a'.repeat(64), state: null, payload,
        tx: { logId: 'a'.repeat(64), opId: 'b'.repeat(64), author: 'c'.repeat(64), authorTimestampMs: 1, operationId: 'b'.repeat(64) },
        topics: {}, executionState: null, publicOnly: true, cas, casPartition: 'public', readOnly: false,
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
    ), { numRuns: 40 })
    sandbox.dispose()
  }, 600_000)
})
