import { readFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { afterEach, describe, expect, it } from 'vitest'
import { hexToBytes } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { importSigningIdentity } from '@chronolog/authority'
import { STANDARD_MODULE_IMPORTS } from '@chronolog/materializer/std-modules'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

/**
 * A private log written by Chronolog 3cf678e (test/fixtures/make-log-3cf678e.ts.txt): genesis with
 * array-form `$admission.members` pinned to that release's std modules, admissions with lockboxes,
 * a removal, a rejected op, and a sealed local cache whose roots use the topic/v1 hash. Today's
 * code must replay it to the same application state, and reject (never adopt, never report as
 * forged) the stale cache and bundle.
 */
interface Fixture {
  readonly genesis: string
  readonly casNodes: readonly { hash: string; bytes: string; partition: 'public' | 'private' }[]
  readonly epoch0Key: string
  readonly devices: Record<'a' | 'b' | 'c', { signer: { publicKey: string; privateKey: string }; wrapPublic: string; wrapPrivate: string }>
  readonly storeA: readonly [string, string][]
  readonly facts: { publicOps: string[]; encryptedEnvelopes: string[] }
  readonly expected: {
    readonly counter: unknown
    readonly roster: { members: unknown[]; readers: string[]; writers: string[]; administrators: string[] }
    readonly keys: unknown
    readonly outcomes: Record<string, string | null>
    readonly events: unknown[]
    readonly orderLength: number
    readonly stateRootV1: string
  }
}
const fixture = JSON.parse(gunzipSync(readFileSync(new URL('../../../test/fixtures/log-3cf678e.json.gz', import.meta.url))).toString('utf8')) as Fixture

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

async function device(name: 'a' | 'b' | 'c', store = new MemoryBytesStore()) {
  const d = fixture.devices[name]
  return openApplicationDevice({
    store, create: true,
    managedSigner: await importSigningIdentity(d.signer),
    managedWrapKey: { publicKey: d.wrapPublic, privateKey: await importWrapPrivateKey(hexToBytes(d.wrapPrivate)) },
  })
}
async function open(name: 'a' | 'b', store: MemoryBytesStore, extra: { materializedSnapshot?: Uint8Array } = {}): Promise<ApplicationSession> {
  const session = await createApplicationSession({
    device: await device(name, store),
    genesis: hexToBytes(fixture.genesis),
    casNodes: fixture.casNodes.map(n => ({ hash: n.hash, bytes: hexToBytes(n.bytes), partition: n.partition })),
    epochKeys: new Map([[0, hexToBytes(fixture.epoch0Key)]]),
    ...extra,
  })
  closes.push(() => session.close())
  return session
}
async function applicationState(s: ApplicationSession) {
  const roster = s.admission.roster()
  const view = await s.readView()
  try {
    return {
      counter: (await s.query('counter')).value,
      roster: { members: roster.members, readers: [...(roster.readers ?? [])].sort(), writers: [...(roster.writers ?? [])].sort(), administrators: [...(roster.administrators ?? [])].sort() },
      keys: s.keysState(),
      outcomes: Object.fromEntries(Object.keys(fixture.expected.outcomes).map(id => [id, view.opOutcome!(id)])),
      events: view.readEvents({ limit: 256 }).events.map(e => ({ opId: e.opId, topic: e.topic, payload: e.payload })),
      orderLength: s.revision().orderLength,
    }
  } finally { view.release() }
}
const expectedState = () => {
  const { stateRootV1: _, ...rest } = fixture.expected
  return JSON.parse(JSON.stringify(rest)) as Omit<Fixture['expected'], 'stateRootV1'>
}
const plain = (v: unknown): unknown => JSON.parse(JSON.stringify(v, (_k, x: unknown) => typeof x === 'bigint' ? x.toString() : x))

describe('logs written by Chronolog 3cf678e', () => {
  it('carry only operation signatures the strict cofactorless Ed25519 rule accepts (they replay below)', async () => {
    const { decodeSignedOperation, decodeOperationCore, clearEd25519Memo, verifyEd25519Sync, domainSeparatedBytes, V2_OP_DOMAIN } = await import('@chronolog/protocol')
    let checked = 0
    for (const raw of fixture.facts.publicOps) {
      const signed = decodeSignedOperation(hexToBytes(raw))
      const core = decodeOperationCore(signed.coreBytes)
      const message = domainSeparatedBytes(V2_OP_DOMAIN, signed.coreBytes)
      clearEd25519Memo()
      expect(verifyEd25519Sync(core.author, message, signed.signature)).toBe(true)
      checked++
    }
    expect(checked).toBeGreaterThan(0)
  })

  it('reopen from their own store to the same application state, rebuilding the stale local cache by replay', async () => {
    const store = new MemoryBytesStore()
    await store.putAllIfEmpty(fixture.storeA.map(([key, value]) => ({ key, value: hexToBytes(value) })))
    const s = await open('a', store)
    expect(plain(await applicationState(s))).toEqual(expectedState())
    // New roots (topic/v2); the v1 cache was neither adopted nor reported as forged.
    expect(s.revision().stateRoot).not.toBe(fixture.expected.stateRootV1)
    expect(s.snapshotRejections).toEqual([])
    expect(s.status.snapshotRejections).toBeUndefined()
    // The rebuilt cache is the current format: a second reopen restores it.
    await s.flushMaterializedCache()
    await s.close()
    const again = await open('a', store)
    expect(again.revision().digest).toBe(s.revision().digest)
  })

  it('sync to a fresh device that is offered the stale bundle, replaying instead of adopting it', async () => {
    const cache = fixture.storeA.find(([key]) => key.endsWith('/materialized-cache'))
    expect(cache).toBeDefined()
    const s = await open('b', new MemoryBytesStore(), { materializedSnapshot: hexToBytes(cache![1]) })
    await s.mergeFacts({
      publicOps: fixture.facts.publicOps.map(hexToBytes), encryptedEnvelopes: fixture.facts.encryptedEnvelopes.map(hexToBytes),
      casNodes: [], retentions: [], evidence: [],
    })
    expect(plain(await applicationState(s))).toEqual(expectedState())
    expect(s.snapshotRejections).toEqual([])
  })

  it('keep their members when an administrator upgrades $admission and $keys to today\'s std modules', async () => {
    const store = new MemoryBytesStore()
    await store.putAllIfEmpty(fixture.storeA.map(([key, value]) => ({ key, value: hexToBytes(value) })))
    const s = await open('a', store)
    const before = s.admission.roster()
    // The page still runs the std modules its genesis pinned.
    const reducers = (await s.readView()).topic('$reducers') as { imports: Record<string, string> }
    expect(reducers.imports['chronolog/admission']).not.toBe(STANDARD_MODULE_IMPORTS['chronolog/admission'])
    // Upgrade $keys first (it must read members through the old $admission), then $admission.
    for (const spec of ['chronolog/groups', 'chronolog/admission']) {
      const op = await s.updateReducers({ imports: { [spec]: STANDARD_MODULE_IMPORTS[spec]! } })
      expect((await op.materialized()).outcome).toBe('accepted')
      expect(plain(s.admission.roster().members)).toEqual(plain(before.members))
    }
    // Admission keeps working on the array-form state (admin check, write, roster).
    const c = fixture.devices.c
    const admitted = await s.admitMember({ publicKey: c.signer.publicKey, wrapKey: c.wrapPublic, writer: true })
    expect((await admitted.materialized()).outcome).toBe('accepted')
    expect(s.admission.roster().members.map(m => m.publicKey).sort()).toEqual([...before.members.map(m => m.publicKey), c.signer.publicKey].sort())
    expect(s.isMember(c.signer.publicKey)).toBe(true)
  })
})
