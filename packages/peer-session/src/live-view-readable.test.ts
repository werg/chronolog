/**
 * Live views follow independently replayed originals across candidate verification and epoch-key
 * arrival. A foreign snapshot cannot expose its state or replace a newer live frontier.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { perfCounters } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { createLiveView, type LiveViewSnapshot } from './live-view.js'
import type { ApplicationSession } from './session.js'
import type { ApplicationReadView } from './session-types.js'

const KV = `
export default {
  reduce(state, tx) {
    const next = Object.assign({}, state || {});
    next[tx.payload.key] = tx.payload.value;
    return { ok: true, state: next };
  },
  query(state) { return Object.keys(state || {}).length; },
};
`

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}
type Member = Awaited<ReturnType<typeof member>>

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

async function fixture() {
  const [a, b] = await Promise.all([member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
    privateLog: true,
    imports: { 'app/kv': KV },
    topics: { kv: { module: 'app/kv', initialState: {} }, other: { module: 'app/kv', initialState: {} } },
  })
  const open = async (m: Member, keys = true): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      ...(keys ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}),
    })
    closes.push(() => session.close())
    return session
  }
  return { a, b, open }
}

async function seed(session: ApplicationSession, count: number, topic = 'kv'): Promise<void> {
  for (let i = 0; i < count; i++) {
    const op = await session.submit({ updates: [{ topic, input: { key: `k${i}`, value: i } }], authorTimestampMs: BigInt(1_000 + i) })
    expect((await op.materialized()).outcome).toBe('accepted')
  }
}

function until<T>(read: () => T | undefined, timeoutMs = 10_000): Promise<T> {
  return new Promise((resolve, reject) => {
    const started = Date.now()
    const tick = (): void => {
      const value = read()
      if (value !== undefined) { resolve(value); return }
      if (Date.now() - started > timeoutMs) { reject(new Error('UNTIL_TIMEOUT')); return }
      setTimeout(tick, 5)
    }
    tick()
  })
}

describe('live views re-derive whenever state becomes readable', () => {
  it('a derive in flight across snapshot settlement still publishes the settled state', async () => {
    const { a, b, open } = await fixture()
    const source = await open(a)
    await seed(source, 12)
    // Another member's signed snapshot is only a pending candidate for the victim.
    const bundle = (await source.exportMaterializedSnapshot())!
    const facts = await source.exportFacts()

    const victim = await open(b)
    let gate: Promise<void> | null = null, openGate: () => void = () => {}
    let derives = 0
    const errors: string[] = []
    const live = createLiveView(victim, async (view: ApplicationReadView) => {
      derives++
      const held = gate
      if (held !== null) await held
      return await view.query('kv') as number
    }, { onError: error => { errors.push(String(error)) } })
    closes.push(async () => live.close())
    const published: number[] = []
    live.subscribe((snap: LiveViewSnapshot<number>) => { published.push(snap.value) })
    expect((await live.ready()).value).toBe(0)

    // Hold an explicit refresh while original facts arrive and the candidate settles.
    gate = new Promise(resolve => { openGate = resolve })
    const before = derives
    expect(await victim.importMaterializedSnapshot(bundle)).toBe(true)
    expect(victim.snapshotProvisional).toBe(true)
    expect(await victim.query('kv').then(result => result.value)).toBe(0)
    const refresh = live.refresh()
    await until(() => derives > before ? true : undefined)
    const emptyDigest = victim.revision().digest
    await victim.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    expect(await victim.settleProvisionalSnapshot()).toBe(false)
    expect(victim.revision().digest).not.toBe(emptyDigest)
    expect(victim.snapshotProvisional).toBe(false)
    gate = null
    openGate()
    await refresh

    await until(() => live.snapshot?.value === 12 ? true : undefined)
    // The held view kept its kernel: the in-flight derive itself succeeded.
    expect(errors).toEqual([])
    expect(published.at(-1)).toBe(12)
    expect(live.snapshot!.revision.digest).toBe(victim.revision().digest)
  })

  it('only replayed originals establish a new readable revision while a candidate settles', async () => {
    const { a, b, open } = await fixture()
    const source = await open(a)
    await seed(source, 6)
    const bundle = (await source.exportMaterializedSnapshot())!
    const facts = await source.exportFacts()
    const victim = await open(b)
    const original = victim.revision()
    expect(await victim.importMaterializedSnapshot(bundle)).toBe(true)
    expect(victim.revision()).toEqual(original)
    expect(victim.revision().basis.state).toBe('replayed')
    const changes: string[] = []
    victim.onChange(change => { changes.push(`${change.revision.digest}:${change.revision.basis.state}`) })
    await victim.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    const digest = victim.revision().digest
    await victim.settleProvisionalSnapshot()
    expect(victim.snapshotProvisional).toBe(false)
    await until(() => changes.includes(`${digest}:replayed`) ? true : undefined)
    expect(victim.revision().basis).toEqual({ state: 'replayed', control: 'replayed' })
  })

  it('serves source state only after its covered original operations are replayed', async () => {
    const { a, b, open } = await fixture()
    const source = await open(a)
    await seed(source, 6)
    const bundle = (await source.exportMaterializedSnapshot())!
    const facts = await source.exportFacts()
    const victim = await open(b)
    await victim.importMaterializedSnapshot(bundle)
    expect((await victim.query('kv')).value).toBe(0)
    await victim.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    // A snapshot signature cannot substitute for the covered original operations.
    const view = await victim.readView()
    try { expect(await view.query('kv')).toBe(6) } finally { view.release() }
    await victim.settleProvisionalSnapshot()
    expect(victim.snapshotProvisional).toBe(false)
    expect(victim.revision().stateRoot).toBe(source.revision().stateRoot)
  })

  it('a topic-filtered view re-derives when earlier original operations arrive', async () => {
    const { a, b, open } = await fixture()
    const source = await open(a)
    await seed(source, 5)
    const bundle = (await source.exportMaterializedSnapshot())!
    // A later op on another topic, the only op the victim holds before adopting.
    const writer = await open(a)
    const later = await writer.submit({ updates: [{ topic: 'other', input: { key: 'x', value: 1 } }], authorTimestampMs: 5_000n })
    await later.materialized()
    const victim = await open(b)
    await victim.mergeFacts({ ...await writer.exportFacts(), casNodes: [], retentions: [] })
    const live = createLiveView(victim, async (view: ApplicationReadView) => await view.query('kv') as number, { watchTopics: ['kv'] })
    closes.push(async () => live.close())
    expect((await live.ready()).value).toBe(0)
    expect(await victim.importMaterializedSnapshot(bundle)).toBe(true)
    expect((await victim.query('kv')).value).toBe(0)
    await victim.mergeFacts(await source.exportFacts())
    await until(() => live.snapshot?.value === 5 ? true : undefined)
  })

  it('re-derives when the epoch key arrives and held envelopes become decryptable', async () => {
    const { a, open } = await fixture()
    const c = await member()
    const source = await open(a)
    // C's admission carries its lockbox; C first receives only the envelopes, then the admit op.
    await (await source.admitMember({ publicKey: c.identity.publicKey, wrapKey: c.wrap.publicKey, reader: true, writer: true, authorTimestampMs: 900n })).materialized()
    await seed(source, 4)
    const victim = await open(c, false)
    await victim.mergeFacts({ ...await source.exportFacts(), publicOps: [], casNodes: [], retentions: [] })
    expect(victim.hasEpochKey(0)).toBe(false)
    const live = createLiveView(victim, async (view: ApplicationReadView) => await view.query('kv') as number | null)
    closes.push(async () => live.close())
    expect((await live.ready()).value).toBe(0)
    const control = await source.exportPublicControlFacts()
    const shared = perfCounters()['kernel.publicEvaluation.shared'] ?? 0
    await victim.mergeFacts({ publicOps: control.publicOps, encryptedEnvelopes: [], casNodes: control.casNodes, retentions: [], evidence: [] })
    expect(victim.hasEpochKey(0)).toBe(true)
    // The main kernel replays the control kernel's evaluation of each public op instead of re-running it.
    expect((perfCounters()['kernel.publicEvaluation.shared'] ?? 0) - shared).toBeGreaterThanOrEqual(control.publicOps.length)
    expect(victim.partitionRoots().public).toEqual(source.partitionRoots().public)
    await until(() => live.snapshot?.value === 4 ? true : undefined)
  })
})

it('reports release errors and can refresh again', async () => {
  const { a, open } = await fixture()
  const session = await open(a)
  let fail = true
  const failure = Error('temporary release failure')
  const reported: unknown[] = []
  const live = createLiveView({
    onChange: () => () => {},
    onStatus: () => () => {},
    async readView() {
      const view = await session.readView()
      return { revision: view.revision, async release() {
        view.release()
        if (fail) throw failure
      } }
    },
  }, () => 'ready', { onError: err => { reported.push(err) } })
  try {
    await until(() => reported.length > 0 || undefined)
    expect(live.error).toBe(failure)
    fail = false
    expect((await live.refresh()).value).toBe('ready')
    expect(live.error).toBeNull()
  } finally { live.close() }
})
