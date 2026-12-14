import { bytesToHex } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'
import { decodeRecord, encodeRecord } from './log-session-storage.js'

/**
 * A service store kept before the service counted storage positions in one sequence (Chronolog
 * bdf636bb, the sequencer era) numbered each domain's entries from 1 and held no `service/seq`.
 * Counting from 0 over such a store wrote new facts over its entries, silently: a member's write
 * (and the join that let it in) vanished from the service and from every device that folded again
 * from it, while a device that kept its fold still showed it. This service does not read that
 * layout: it refuses to write to it, and the store stays as it was.
 */

const notes: DomainProgram = {
  hash: 'a1'.repeat(32),
  reduce: (state, _cmd, input) => ({ state: [...(Array.isArray(state) ? state : []), (input as { text: string }).text] }),
}

/** Rewrite a current service store into the per-domain layout: each domain's entries at 1..n, and no `service/seq`. */
async function toPerDomainPositions(store: MemoryBytesStore): Promise<void> {
  const rows: { key: string; value: Uint8Array }[] = []
  for await (const row of store.iteratePrefix!('log/')) rows.push(row)
  const entries = rows.filter(r => /\/d\/[^/]+\/e\/\d{15}$/u.test(r.key))
  const moved = new Map<string, string>()
  const next = new Map<string, number>()
  for (const { key } of entries) {
    const prefix = key.slice(0, key.lastIndexOf('/') + 1)
    const n = (next.get(prefix) ?? 0) + 1
    next.set(prefix, n)
    moved.set(key, prefix + String(n).padStart(15, '0'))
  }
  for (const { key } of entries) await store.delete(key)
  for (const { key, value } of entries) await store.put(moved.get(key)!, value)
  // The fact and author-time indexes name an entry's key
  for (const { key, value } of rows) {
    if (!/\/d\/[^/]+\/[ft]\//u.test(key)) continue
    const at = moved.get(decodeRecord<string>(value))
    if (at !== undefined) await store.put(key, encodeRecord(at))
  }
  await store.delete('service/seq')
}

async function rows(store: MemoryBytesStore): Promise<Map<string, string>> {
  const out = new Map<string, string>()
  for await (const { key, value } of store.iteratePrefix!('')) out.set(key, bytesToHex(value))
  return out
}

/** A log on `store` with an owner and a writer, each of whom wrote one note, and their device stores. */
async function twoWriters(store: MemoryBytesStore) {
  const owner = createLogIdentity({ accountId: 'acct:owner' })
  const maya = createLogIdentity({ accountId: 'acct:maya' })
  const host = new LogService({ identity: createLogIdentity(), store, autoAnchor: false })
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['notes'] }] })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: maya.publicKeyHex, role: 'writer', accountId: 'acct:maya' })
  const open = (service: LogService, identity: typeof owner, device: MemoryBytesStore) => LogSession.open({
    logId: genesis.logId, identity, host: service, domains: genesis.domains, programs: [notes], store: device,
    initialBindings: [{ domain: 'app', topic: 'notes', programHash: notes.hash, initialState: [] }],
  })
  const write = (session: LogSession, text: string) => session.authorCommand({ domain: 'app', topic: 'notes', command: 'add', input: { text } })
  const devices = { owner: new MemoryBytesStore(), maya: new MemoryBytesStore() }
  const first = { owner: await open(host, owner, devices.owner), maya: await open(host, maya, devices.maya) }
  for (const session of Object.values(first)) await session.bootFromHost()
  await write(first.owner, 'owner one')
  await first.owner.syncWithHost()
  await write(first.maya, 'maya one')
  for (const session of [first.maya, first.owner]) await session.syncWithHost()
  for (const session of Object.values(first)) {
    expect(session.getEngine('app').getTopicState('notes')).toEqual(['owner one', 'maya one'])
    await session.flush()
  }
  const held = async (service: LogService, domain: string) => (await service.pullAfter(genesis.logId, domain, '')).entries.map(e => e.factId).sort()
  return { owner, maya, genesis, open, write, devices, held, before: { authority: await held(host, 'authority'), app: await held(host, 'app') } }
}

describe('a service store without the sequence record', () => {
  it('refuses a store whose entries were numbered per domain, writing nothing and losing no entry', async () => {
    const store = new MemoryBytesStore()
    const { owner, genesis, open, write, devices, held, before } = await twoWriters(store)
    expect(before.app).toHaveLength(2)
    await toPerDomainPositions(store)
    const kept = await rows(store)

    const after = new LogService({ identity: createLogIdentity(), store, autoAnchor: false })
    // An authority fact and an app write both reach the service: each is refused by name
    await expect(admitPrincipal(after, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' }))
      .rejects.toThrow(/LOG_STORE_LAYOUT_UNSUPPORTED/u)
    const ownerWarm = await open(after, owner, devices.owner)
    await write(ownerWarm, 'owner after hop')
    await ownerWarm.syncWithHost().catch(() => undefined)
    // Refused again on the next call, not only the first
    await expect(admitPrincipal(after, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' }))
      .rejects.toThrow(/LOG_STORE_LAYOUT_UNSUPPORTED/u)

    // The store is byte for byte what it was: nothing written over, nothing added
    expect(await rows(store)).toEqual(kept)
    expect(await held(after, 'app')).toEqual(before.app)
    expect(await held(after, 'authority')).toEqual(before.authority)
  }, 120_000)

  it("starts an empty store at 0, and a reopened store keeps every entry: a member's write folds on every device, warm and cold, to one state", async () => {
    const store = new MemoryBytesStore()
    const { owner, maya, genesis, open, write, devices, held, before } = await twoWriters(store)
    // The empty store began at position 1 and counts every entry in one sequence
    const positions = [...(await rows(store)).keys()].flatMap(k => /\/d\/[^/]+\/e\/(\d{15})$/u.exec(k)?.[1] ?? []).map(Number).sort((a, b) => a - b)
    expect(positions[0]).toBe(1)
    expect(new Set(positions).size).toBe(before.app.length + before.authority.length)
    expect(decodeRecord<number>((await store.get('service/seq'))!)).toBeGreaterThanOrEqual(positions.at(-1)!)

    // Another service over the same store: the owner's retained device writes, an authority fact lands
    const after = new LogService({ identity: createLogIdentity(), store, autoAnchor: false })
    const ownerWarm = await open(after, owner, devices.owner)
    await ownerWarm.bootFromHost()
    await write(ownerWarm, 'owner after hop')
    await ownerWarm.syncWithHost()
    await admitPrincipal(after, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })
    const app = await held(after, 'app')
    const authority = await held(after, 'authority')
    expect(app).toHaveLength(3)
    expect(app).toEqual(expect.arrayContaining(before.app))
    expect(authority).toHaveLength(before.authority.length + 1)
    expect(authority).toEqual(expect.arrayContaining(before.authority))

    // Every device, warm or cold, folds the same state, with maya's write in it
    const mayaWarm = await open(after, maya, devices.maya)
    const mayaCold = await open(after, maya, new MemoryBytesStore())
    const ownerCold = await open(after, owner, new MemoryBytesStore())
    const sessions = { ownerWarm, mayaWarm, mayaCold, ownerCold }
    for (const session of [mayaWarm, mayaCold, ownerCold]) await session.bootFromHost()
    for (const session of Object.values(sessions)) await session.syncWithHost()
    const roots = new Set<string>()
    for (const [name, session] of Object.entries(sessions)) {
      expect({ name, notes: session.getEngine('app').getTopicState('notes') }).toEqual({ name, notes: ['owner one', 'maya one', 'owner after hop'] })
      roots.add(session.getEngine('app').computeStateRoot())
    }
    expect(roots.size).toBe(1)
  }, 120_000)
})
