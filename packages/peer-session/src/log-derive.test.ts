import { readFileSync } from 'node:fs'
import { describe, expect, it, vi } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import {
  MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, putMachineDescriptor, QuickJsSandbox,
  type ReducerInvocationInput, type ReducerSandbox,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag, type ChronologBuiltinName } from '@chronolog/records'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { admitAs } from './datalog-authority.js'
import type { DerivePolicy } from '@chronolog/materializer/derivation-table'

const EMULATOR = new Uint8Array(readFileSync(new URL('../../materializer/assets/machine/riscv-reactor.wasm', import.meta.url)))

/** The descriptor's host: a "run" adds its input to what the `kv` topic holds, and says what it read. */
const HOST = `
export default {
  derive({ inputs, context }) {
    const b = context && typeof context.b === 'number' ? context.b : 0;
    return { output: { sum: inputs.a + b }, reads: { b } };
  },
  query(context, q) {
    const b = context && typeof context.b === 'number' ? context.b : 0;
    return q.query === 'valid' && q.reads.b === b;
  },
};
`
const KV = `export default { reduce(state, tx) { return { ok: true, state: { b: tx.payload.b } }; }, query(state) { return state; } };`
const CALC = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { a: tx.payload.a }, context: ctx.topic('kv') });
    return { ok: true, state: { out } };
  },
  query(state) { return state; },
};
`

/** A sandbox that counts the derivation runs (`derive`) made through it. */
function counting(sandbox: QuickJsSandbox): { readonly sandbox: ReducerSandbox; readonly counter: { runs: number } } {
  const counter = { runs: 0 }
  const proxy = new Proxy(sandbox, {
    get(target, key) {
      if (key === 'invoke') return (input: ReducerInvocationInput) => { if (input.method === 'derive') counter.runs++; return target.invoke(input) }
      const v = (target as unknown as Record<string | symbol, unknown>)[key]
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v
    },
  })
  return { sandbox: proxy, counter }
}

describe('chronolog:derive in a log session', () => {
  it('an attester publishes what it ran for others, so a claims-only replica waits for it and then goes on', async context => {
    context.onTestFinished(() => { vi.restoreAllMocks(); vi.unstubAllGlobals() })
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const quickjs = new QuickJsSandbox()
    try {
      const emulator = await cas.put(EMULATOR, [], 'public')
      const pkg = async (name: string, source: string, builtins: readonly ChronologBuiltinName[]) =>
        (await putPackageDag(cas, { name, version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': source }, exports: { '.': 'index.mjs' }, builtins }, 'public')).ref
      const descriptor = await putMachineDescriptor(cas, {
        format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator: `cas:sha256-${emulator}`, builtin: MACHINE_BUILTIN_ID,
        host: { module: await pkg('test/host', HOST, ['chronolog:machine']), imports: {} }, maxRamBytes: 1 << 20, maxFuel: 1_000_000,
      })

      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const alice = createLogIdentity()
      const erin = createLogIdentity()
      const genesis = await createLog(host, { creator: alice, creatorAccountId: 'alice' })
      const session = async (identity: typeof alice, policy: DerivePolicy, attest: false | 'own' | 'all' = false) => {
        const { sandbox, counter } = counting(quickjs)
        const s = new LogSession({ logId: genesis.logId, identity, host, genesis, modules: { cas, sandbox, derive: { policy, attest } } })
        await s.bootFromHost()
        return { s, counter }
      }
      const submitter = await session(alice, { mode: 'execute' }, 'own')
      for (const [topic, module, config] of [
        ['kv', await pkg('test/kv', KV, []), {}],
        ['calc', await pkg('test/calc', CALC, ['chronolog:derive']), { derive: { descriptors: [descriptor] } }],
      ] as const) {
        const r = await submitter.s.bindTopic({ topic, module, imports: {}, config })
        expect(r.ok, `bind ${topic}`).toBe(true)
      }
      const set = (s: LogSession, b: number) => s.authorCommand({ topic: 'kv', command: 'set', input: { b } })
      const calc = (s: LogSession, a: number) => s.authorCommand({ topic: 'calc', command: 'calc', input: { a } })
      const out = async (s: LogSession) => ((await s.query('calc', null)) as { out?: { sum: number } } | null)?.out?.sum
      await set(submitter.s, 1)
      const first = await calc(submitter.s, 2)
      expect(first.provisionalOutcome?.status).toBe('accepted')
      await submitter.s.publishAttestations()
      await submitter.s.syncWithHost()

      const trusted = new Set([alice.id, erin.id])
      const reader = await session(createLogIdentity(), { mode: 'claims-only', trustedSigners: trusted, threshold: 1 })
      expect(await out(reader.s)).toBe(3)
      expect(reader.s.interruptedFolds.size).toBe(0)

      // A write the submitter has not seen is ordered before its command, which it hasn't claimed yet
      const other = await session(alice, { mode: 'execute' })
      await set(other.s, 10)
      await other.s.syncWithHost()
      await calc(submitter.s, 5)
      await submitter.s.syncWithHost()
      await reader.s.syncWithHost()
      const waiting = reader.s.interruptedFolds.get('/')
      expect(waiting?.message).toMatch(/DERIVATION_AWAITING_ATTESTATION/u)
      expect(await out(reader.s)).toBe(3)

      // The attester runs it as ordered and publishes the claim (a claim is a fact
      // of the log: its signer writes here)
      expect((await submitter.s.submitAuthority(admitAs(bytesToHex(erin.publicKey), 'writer', 'erin'))).ok).toBe(true)
      await submitter.s.syncWithHost()
      const attester = await session(erin, { mode: 'execute' }, 'all')
      expect(attester.counter.runs).toBe(2)
      expect(await attester.s.publishAttestations()).toBe(2)
      const sent = await attester.s.syncWithHost()
      expect(sent.rejected).toEqual([])
      expect(sent.pushedCount).toBe(1)
      await reader.s.syncWithHost()
      expect(reader.s.interruptedFolds.size).toBe(0)
      expect(await out(reader.s)).toBe(15)
      expect(reader.counter.runs).toBe(0)
      expect(await out(submitter.s)).toBe(15)

      // What it already claimed is not claimed again
      expect(await attester.s.publishAttestations()).toBe(0)

      // A result is shown before it is stored, and claimed only after: a claim names what every other device then asks this one for
      let held: Promise<void> = Promise.resolve(), write = () => {}
      const batch = store.conditionalBatch.bind(store), put = cas.put.bind(cas)
      vi.spyOn(store, 'conditionalBatch').mockImplementation(async (...args) => { await held; return batch(...args) })
      let next = () => new Promise<void>(resolve => { write = resolve })
      vi.spyOn(cas, 'put').mockImplementation((bytes, links, partition, options) => {
        if (options?.soon === true && !cas.storing) { held = next(); held.catch(() => {}) }
        return put(bytes, links, partition, options)
      })
      await attester.s.syncWithHost()
      const waits = attester.s.pendingCount
      expect((await calc(attester.s, 7)).provisionalOutcome?.status).toBe('accepted')
      let claims: number | null = null
      const claiming = attester.s.publishAttestations().then(count => { claims = count })
      await new Promise(resolve => setTimeout(resolve, 100))
      expect([await out(attester.s), claims, attester.s.pendingCount]).toEqual([17, null, waits + 1])
      write()
      await claiming
      expect([claims, attester.s.pendingCount]).toEqual([1, waits + 2])
      // Where it can't be stored there is no claim. It follows once it can
      const faults = vi.fn()
      vi.stubGlobal('reportError', faults)
      next = () => Promise.reject(new Error('QUOTA'))
      expect((await calc(attester.s, 8)).provisionalOutcome?.status).toBe('accepted')
      await expect(attester.s.publishAttestations()).rejects.toThrow('CONTENT_NOT_STORED')
      expect([await out(attester.s), attester.s.pendingCount]).toEqual([18, waits + 3])
      expect(faults).toHaveBeenCalled()
      next = () => Promise.resolve()
      held = Promise.resolve()
      expect(await attester.s.publishAttestations()).toBe(1)
      expect(attester.s.pendingCount).toBe(waits + 4)
    } finally {
      quickjs.dispose()
    }
  })
})
