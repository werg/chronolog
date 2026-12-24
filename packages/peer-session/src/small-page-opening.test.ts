/** What a new device asks for, and loads, until it shows a small page: one request, whoever's devices the page has. */
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { encodeLogValue } from './log-wire.js'
import { admitPrincipal, createLog, createLogIdentity, groupEpoch, LogService, LogSession, type LogServiceApi } from './log-session.js'

const SLACK = 1_000, LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

/** `host`, and what it answered. After its first answer it gives none until `goOn`. */
function counted(host: LogServiceApi) {
  let goOn = (): void => undefined
  const held = new Promise<void>(done => { goOn = done })
  const calls: { readonly name: string; readonly bytes: number }[] = []
  const api = new Proxy(host, { get(target, key) {
    const value: unknown = Reflect.get(target, key, target)
    if (typeof value !== 'function') return value
    return async (...args: unknown[]) => {
      if (key !== 'boot') await held
      const answer = await (value as (...args: unknown[]) => Promise<unknown>).apply(target, args)
      calls.push({ name: String(key), bytes: encodeLogValue(answer).length })
      return answer
    }
  } })
  return { api, calls, goOn }
}

// Ten notes by `devices` devices. Without a checkpoint 0.3.7 needed two rounds, and 116 KB or 192 KB with five devices
it.each([
  { devices: 1, open: true, kb: 60 }, { devices: 5, open: true, kb: 90 }, { devices: 1, open: false, kb: 75 },
])('a new device shows a small page after one request: $devices devices, open to all: $open', async ({ devices, open, kb }) => {
  const clock = { t: Date.now() }, now = () => clock.t, owner = createLogIdentity(), key = new Uint8Array(32).fill(7), group = 'a1'.repeat(32)
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.t, finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK, intervalMs: 10_000 }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'], ...(open ? {} : { privacy: { content: { group } } }) }],
    ...(open ? {} : { initialGroups: [groupEpoch(group, key)] }),
  })
  const others = Array.from({ length: devices - 1 }, () => createLogIdentity())
  for (const other of others) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: other.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  expect((await setup.bindTopic({ domain: 'app', topic: 'notes', module: `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`, initialState: null })).ok).toBe(true)
  await setup.close()
  clock.t += 100
  const device = (identity: ReturnType<typeof createLogIdentity>, at: LogServiceApi = host) =>
    LogApplicationSession.open({ genesis, identity, host: at, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
  const apps = await Promise.all([owner, ...others].map(identity => device(identity)))
  if (!open) apps[0]!.session.setGroupKey(group, key)
  const settle = async () => {
    for (const app of apps) await app.sync()
    // The service notes what came, and closes past it later
    await host.vote()
    clock.t += SLACK + 10
    await host.vote()
    for (const app of apps) await app.sync()
  }
  const member = createLogIdentity()
  if (!open) {
    await apps[0]!.caughtUp()
    await apps[0]!.admitMember({ principalHex: member.publicKeyHex, role: 'reader' })
    const first = await device(member)
    apps.push(first)
    await settle()
  }
  for (let i = 0; i < 10; i++) await apps[i % devices]!.write('notes', 'add', { text: `note ${i}`, done: false })
  await settle()
  for (let i = 0; i < 4; i++) { clock.t += 60_000; await settle() }

  const { api, calls, goOn } = counted(host)
  const fresh = await device(member, api)
  await expect.poll(() => fresh.query<unknown[]>('notes', null).then(notes => notes.length, () => 0), { timeout: 10_000, interval: 2 }).toBe(10)
  const until = [...calls]
  expect(until.map(call => call.name)).toEqual(['boot'])
  expect(until[0]!.bytes).toBeLessThan(kb * 1_000)
  // What it reads afterwards changes nothing
  goOn()
  await fresh.caughtUp()
  expect([fresh.checkpointNotes.size, fresh.session.wrongRoots.length, (await fresh.query<unknown[]>('notes', null)).length]).toEqual([0, 0, 10])
  for (const app of [...apps, fresh]) await app.close()
})
