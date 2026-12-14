import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'
import { decodeRecord, encodeRecord } from './log-session-storage.js'

/**
 * A service store kept before the service counted storage positions in one sequence (Chronolog
 * bdf636bb and the sequencer era) numbered each domain's entries from 1 and held no `service/seq`.
 * A service opening such a store goes on after its highest position: starting again from 0 wrote
 * new facts over old entries, so a member's write (and the join that let it in) vanished from the
 * service and from every device that folded again from it, while a device that kept its fold still
 * showed it.
 */

const notes: DomainProgram = {
  hash: 'a1'.repeat(32),
  reduce: (state, _cmd, input) => ({ state: [...(Array.isArray(state) ? state : []), (input as { text: string }).text] }),
}

/**
 * Rewrite a current service store into the per-domain layout: each domain's entries at 1..n, and no
 * `service/seq`. Its devices kept their pull positions under keys this version does not read, so
 * they hold no service cursor (`sc/`): they pull from the start.
 */
async function toPerDomainPositions(store: MemoryBytesStore, devices: readonly MemoryBytesStore[]): Promise<void> {
  for (const device of devices) {
    for await (const { key } of device.iteratePrefix!('ls/')) if (/^ls\/[^/]+\/sc\//u.test(key)) await device.delete(key)
  }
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

describe('a service store with per-domain positions', () => {
  it("keeps every old entry when new facts arrive: a member's write folds on every device, warm and cold, to one state", async () => {
    const store = new MemoryBytesStore()
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const maya = createLogIdentity({ accountId: 'acct:maya' })
    const before = new LogService({ identity: createLogIdentity(), store, autoAnchor: false })
    const genesis = await createLog(before, { creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['notes'] }] })
    await admitPrincipal(before, genesis.logId, { admitter: owner, principalHex: maya.publicKeyHex, role: 'writer', accountId: 'acct:maya' })
    const open = (host: LogService, identity: typeof owner, device: MemoryBytesStore) => LogSession.open({
      logId: genesis.logId, identity, host, domains: genesis.domains, programs: [notes], store: device,
      initialBindings: [{ domain: 'app', topic: 'notes', programHash: notes.hash, initialState: [] }],
    })
    const write = (session: LogSession, text: string) => session.authorCommand({ domain: 'app', topic: 'notes', command: 'add', input: { text } })
    const ownerDevice = new MemoryBytesStore(), mayaDevice = new MemoryBytesStore()
    const first = { owner: await open(before, owner, ownerDevice), maya: await open(before, maya, mayaDevice) }
    for (const session of Object.values(first)) await session.bootFromHost()
    await write(first.owner, 'owner one')
    await first.owner.syncWithHost()
    await write(first.maya, 'maya one')
    for (const session of [first.maya, first.owner]) await session.syncWithHost()
    // Before the hop both devices fold the member's write
    for (const session of Object.values(first)) {
      expect(session.getEngine('app').getTopicState('notes')).toEqual(['owner one', 'maya one'])
      await session.flush()
    }
    const held = async (host: LogService, domain: string) => (await host.pullAfter(genesis.logId, domain, '')).entries.map(e => e.factId).sort()
    const oldAuthority = await held(before, 'authority')
    const oldApp = await held(before, 'app')
    expect(oldApp).toHaveLength(2)

    await toPerDomainPositions(store, [ownerDevice, mayaDevice])
    const after = new LogService({ identity: createLogIdentity(), store, autoAnchor: false })
    expect(await held(after, 'app')).toEqual(oldApp)

    // The owner's retained device writes; a new authority fact lands too
    const ownerWarm = await open(after, owner, ownerDevice)
    await ownerWarm.bootFromHost()
    await write(ownerWarm, 'owner after hop')
    await ownerWarm.syncWithHost()
    await admitPrincipal(after, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })

    // Nothing the service held before is gone
    const app = await held(after, 'app')
    const authority = await held(after, 'authority')
    expect(app).toHaveLength(3)
    expect(app).toEqual(expect.arrayContaining(oldApp))
    expect(authority).toHaveLength(oldAuthority.length + 1)
    expect(authority).toEqual(expect.arrayContaining(oldAuthority))

    // Every device, warm or cold, folds the same state, with maya's write in it
    const mayaWarm = await open(after, maya, mayaDevice)
    const mayaCold = await open(after, maya, new MemoryBytesStore())
    const ownerCold = await open(after, owner, new MemoryBytesStore())
    const devices = { ownerWarm, mayaWarm, mayaCold, ownerCold }
    for (const session of [mayaWarm, mayaCold, ownerCold]) await session.bootFromHost()
    for (const session of Object.values(devices)) await session.syncWithHost()
    const expected = ['owner one', 'maya one', 'owner after hop']
    const roots = new Set<string>()
    for (const [name, session] of Object.entries(devices)) {
      expect({ name, notes: session.getEngine('app').getTopicState('notes') }).toEqual({ name, notes: expected })
      roots.add(session.getEngine('app').computeStateRoot())
    }
    expect(roots.size).toBe(1)
  }, 120_000)
})
