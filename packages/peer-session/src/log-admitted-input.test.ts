import { MemoryBytesStore } from '@chronolog/records'
import { seedStandardModules } from '@chronolog/materializer'
import { SIGNED_IN } from '@chronolog/authority'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession, type LogMaterialized, type LogOperation } from './log-application.js'
import { LogService, createLog, createLogIdentity } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test log's settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500
const quickFinality = (service: { info(): { readonly voterKeyHex: string } }) => notaryPolicy(service.info().voterKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })
const final = (op: LogOperation): Promise<LogMaterialized> => op.finalized({ signal: AbortSignal.timeout(4 * SLACK_MS) })

type Proc = { readonly owner: string; readonly inbox: readonly { readonly data: string }[] }
const BETA = '/model beta\r'

/**
 * A page whose `procs` topic runs proc-tree, open to signed-in guests, with a process its owner
 * shared under the room's rules (guests type into it and fork it; only its owner ends it).
 */
async function roomPage() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host), creator: owner,
    domains: [{ domain: 'os', isDefaultDomain: true, topics: ['procs'] }] })
  const ownerStore = new MemoryBytesStore()
  const ada = await LogApplicationSession.open({ genesis, identity: owner, host, store: ownerStore, syncIntervalMs: 0 })
  await ada.sync()
  const std = await seedStandardModules(ada.cas)
  // Spawning without the first quantum needs a pinned descriptor name but never opens it
  const descriptor = `cas:sha256-${await ada.cas.put(new TextEncoder().encode('{}'), [], 'public')}`
  expect(await ada.session.bindTopic({ domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
    config: { derive: { descriptors: [descriptor] } } })).toMatchObject({ ok: true })
  await ada.defineRole('guest', { label: 'Guest', caps: ['read', 'write'] })
  await ada.grant({ subject: SIGNED_IN, role: 'guest', target: 'topic:procs' })
  expect(await final(await write(ada, 'spawn', { pid: 'pi', runFirstQuantum: false,
    permissions: { compute: 'anyone', deliver: 'anyone', signal: 'owner', fork: 'anyone' } }))).toMatchObject({ outcome: 'accepted' })
  return { host, owner, genesis, ada, ownerStore }
}

const write = (app: LogApplicationSession, command: string, args: Record<string, unknown>) =>
  app.write('procs', command, { command, arguments: args })
const inbox = async (app: LogApplicationSession, pid: string) =>
  (await app.query<Proc | null>('procs', { query: 'get', arguments: { pid } }))?.inbox.map(item => item.data)
const open = (genesis: Awaited<ReturnType<typeof roomPage>>['genesis'], identity: ReturnType<typeof createLogIdentity>, host: LogService, store: MemoryBytesStore) =>
  LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0 })

/**
 * The Desktop e2e (Tendriller 3b) lost a guest's typed input on reload after the guest forked a
 * process and was admitted while the fork was on its way. These cases pin that the log keeps it:
 * the fork's input is judged under the typist's standing, with the fork owned by its key.
 */
describe('input to a guest-made fork survives admission and reopen', () => {
  /** Bob, a signed-in guest, forks the room's process; Ada admits him while the fork is still on his device. */
  async function forkedThenAdmitted() {
    const page = await roomPage()
    const bob = createLogIdentity()
    const bobStore = new MemoryBytesStore()
    const tabB = await open(page.genesis, bob, page.host, bobStore)
    await tabB.sync()
    tabB.writeAsGuest({ accountId: 'acct:bob', attestation: page.host.issueJoinAttestation(page.genesis.logId, { deviceHex: bob.publicKeyHex, accountId: 'acct:bob', issuedAtMs: Date.now() }) })
    expect(tabB.isWriter()).toBe(false)
    const fork = await write(tabB, 'fork', { pid: 'pi', childPid: 'bob-fork' })
    await page.ada.admitMember({ principalHex: bob.id, role: 'writer' })
    await page.ada.sync()
    return { ...page, bob, bobStore, tabB, fork }
  }

  /** Every copy of the page: both tabs, both reopened from their stores, and a cold replica. */
  async function everyCopy(page: Awaited<ReturnType<typeof forkedThenAdmitted>>, tabB: LogApplicationSession) {
    const seen: Record<string, unknown> = { bob: await inbox(tabB, 'bob-fork'), ada: await inbox(page.ada, 'bob-fork') }
    await Promise.all([tabB.close(), page.ada.close()])
    for (const [name, identity, store] of [['bob reopened', page.bob, page.bobStore], ['ada reopened', page.owner, page.ownerStore],
      ['cold', createLogIdentity(), new MemoryBytesStore()]] as const) {
      const app = await open(page.genesis, identity, page.host, store)
      // A new device's sync does not wait for its checkpoint (f233630c): read once it holds what the log held
      await app.caughtUp()
      seen[name] = await inbox(app, 'bob-fork')
      await app.close()
    }
    return seen
  }
  const everywhere = (value: unknown) => ({ bob: value, ada: value, 'bob reopened': value, 'ada reopened': value, cold: value })

  for (const when of ['before Bob learns of the admission', 'once Bob is a writer and the fork is final'] as const) {
    it(`a write typed right after admission survives a reload, in the second tab too (${when})`, async () => {
      const page = await forkedThenAdmitted()
      const { tabB, ada, fork } = page
      if (when === 'once Bob is a writer and the fork is final') {
        await tabB.sync(); await ada.sync(); await tabB.sync()
        expect(tabB.isWriter()).toBe(true)
        expect(await final(fork)).toMatchObject({ outcome: 'accepted' })
      }
      const beta = await write(tabB, 'deliver', { pid: 'bob-fork', kind: 'stdin', data: BETA })
      for (let i = 0; i < 3; i++) { await tabB.sync(); await ada.sync() }
      expect(await final(fork)).toMatchObject({ outcome: 'accepted' })
      expect(await final(beta)).toMatchObject({ outcome: 'accepted' })
      expect(tabB.session.refusalOf((await beta.inspect()).opId)).toBeUndefined()
      // The fork is the guest's account's, typed into under the same key once a member
      expect((await tabB.query<Proc | null>('procs', { query: 'get', arguments: { pid: 'bob-fork' } }))?.owner).toBe('acct:bob')
      expect(await everyCopy(page, tabB)).toEqual(everywhere([BETA]))
    }, 120_000)
  }

  it('a write typed right after admission survives a reload before it reached the host', async () => {
    const page = await forkedThenAdmitted()
    const { tabB, ada, fork, host, genesis } = page
    await tabB.sync(); await ada.sync(); await tabB.sync()
    expect(await final(fork)).toMatchObject({ outcome: 'accepted' })
    // What an admitted device writes by itself (its secret) is out, so nothing else sends the input along
    await tabB.caughtUp()
    // A sync may be running still, and would take the write along
    tabB.session.setOnline(false)
    const beta = await write(tabB, 'deliver', { pid: 'bob-fork', kind: 'stdin', data: BETA })
    const opId = (await beta.inspect()).opId
    const atHost = async () => (await host.pullAfter(genesis.logId, 'os', '', { votesAfter: '' })).entries.some(entry => entry.factId === opId)
    expect(await atHost()).toBe(false)
    // The tab reloads: its session is abandoned, neither synced nor closed
    const reloaded = await open(genesis, page.bob, host, page.bobStore)
    expect(await inbox(reloaded, 'bob-fork'), 'the reloaded tab shows the input before any sync').toEqual([BETA])
    for (let i = 0; i < 3; i++) { await reloaded.sync(); await ada.sync() }
    expect(await atHost()).toBe(true)
    await tabB.close()
    expect(await everyCopy(page, reloaded)).toEqual(everywhere([BETA]))
  }, 120_000)
})
