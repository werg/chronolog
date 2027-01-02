/** A log its service lost comes back from the device that made it, and takes what its owner's devices hold beyond that copy. */
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { signHostRequest } from './authority-fold.js'
import { createLog, createLogIdentity, LOG_SERVICE_METHODS, LogSession, type LogPrincipalIdentity, type LogServiceApi } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const ADA = 'acct:ada', BO = 'acct:bo', HERE = 'http://service.test'
const BOOK = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

async function page() {
  const identity = createLogIdentity(), agentKey = createLogIdentity()
  const fresh = () => new LogService({ origins: [HERE], identity, store: new MemoryBytesStore() })
  let service = fresh(), down = ''
  const host = { ...Object.fromEntries(LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => {
    if (m === down) return Promise.reject(new Error('NETWORK'))
    return (service[m] as (...a: unknown[]) => unknown).apply(service, args)
  }])), address: HERE } as unknown as LogServiceApi
  const genesis = await createLog(service, {
    finality: notaryPolicy(service.info().voterId, { quietMs: 0, intervalMs: 0 }), creator: agentKey, creatorAccountId: 'acct:agent', grants: [],
    trustedIssuers: [identity.publicKeyHex],
  })
  const open = async (who: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity: who, host, store, syncIntervalMs: 0 })
    await app.sync()
    return app
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: agentKey, host, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(BOOK), [], 'public')}`
  expect((await setup.bindTopic({ topic: 'book', module, initialState: [] })).ok).toBe(true)
  const agent = await open(agentKey)
  expect((await agent.session.submitAuthority([{ relation: 'grant', subject: `acct:${ADA}`, role: 'owner', target: 'page' }, { relation: 'grant', subject: `acct:${BO}`, role: 'writer', target: 'page' }])).ok).toBe(true)
  const signIn = async (accountId: string, store?: MemoryBytesStore) => {
    const who = createLogIdentity(), app = await open(who, store)
    await app.join({ accountId, attestation: service.issueJoinAttestation(genesis.logId, { deviceHex: who.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    return Object.assign(app, { who })
  }
  const write = async (app: LogApplicationSession, text: string) => { await app.write('book', 'add', text); await app.sync(); expect([app.status.syncError, app.status.pendingOperations]).toEqual([null, 0]) }
  /** The votes the service itself holds. */
  const votes = async (app: LogApplicationSession) => {
    const out: string[] = []
    for (const domain of [AUTHORITY_DOMAIN, '/']) out.push(...(await service.pullAfter(genesis.logId, domain, '', { reader: signHostRequest({ logId: genesis.logId, to: HERE, action: 'read', body: null, signer: app.identity, issuedAtMs: Date.now() }), votesAfter: '' })).votes.map(v => v.id))
    return out
  }
  return { agent, agentKey, genesis, host, open, signIn, write, votes, lose: () => { service = fresh() }, cut: (method: string) => { down = method }, get service() { return service } }
}

/** The owner wrote after the agent was last here; the service then lost the log, and the agent gave its copy back. */
async function givenBack(bo = false) {
  const p = await page()
  await p.write(p.agent, 'agent, before')
  const store = new MemoryBytesStore(), ada = await p.signIn(ADA, store), other = bo ? await p.signIn(BO) : null
  // The agent made the page for Ada and governs it, so it says that the device is theirs. The session that gives its copy back doesn't know of that
  const away = await p.open(p.agentKey)
  await away.confirmDevice(ada.id)
  await away.close()
  await p.write(ada, 'ada, before')
  if (other !== null) { await p.write(other, 'bo, before'); await ada.sync() }
  const before = await p.votes(ada)
  p.lose()
  await p.agent.sync()
  expect(p.agent.status).toMatchObject({ hostMissing: true, canRestoreHost: true, hostRestored: false })
  await p.agent.addHost()
  expect(p.agent.status.hostMissing).toBe(false)
  return { ...p, before, ada, store, bo: other, get service() { return p.service } }
}

describe('a service that lost a log', () => {
  it('has it back from the device that made it, whose writes are not final, until the owner adds what is beyond that copy', async () => {
    const p = await givenBack()
    const finalBefore = p.agent.session.finality().finalCount
    await p.write(p.agent, 'agent, after')
    expect(p.agent.status).toMatchObject({ hostRestored: true, onlyHere: 0 })
    expect(p.agent.session.finality().finalCount).toBe(finalBefore)
    expect(p.agent.members().map(m => m.accountId)).not.toContain(ADA)

    // By itself, with the sync that finds the log given back
    await p.ada.sync()
    expect(p.ada.status).toMatchObject({ syncError: null, hostRestored: true, onlyHere: 0, standing: null })
    await p.agent.sync(); await p.ada.sync()
    const all = ['agent, before', 'ada, before', 'agent, after']
    for (const app of [p.ada, p.agent]) expect(app.topic('book')).toEqual(all)
    expect(p.agent.members().map(m => m.accountId)).toContain(ADA)
    expect(p.ada.can('govern')).toBe(true)
    await p.write(p.ada, 'ada, after')
    // A device that never saw the log before the loss reads the same
    const late = await p.signIn(ADA)
    expect(late.topic('book')).toEqual([...all, 'ada, after'])
    // Every vote it gave is there again, and it gave none since
    expect(new Set(await p.votes(p.ada))).toEqual(new Set(p.before))
    expect(p.agent.session.finality().finalCount).toBeLessThanOrEqual(Math.max(finalBefore, p.ada.session.finality().finalCount))
    expect(late.session.wrongRoots).toEqual([])
  }, 120_000)

  it('is told by the page how much only the owner has, as long as it could not be added, also after a reload', async () => {
    const p = await givenBack()
    p.cut('giveCopy')
    await p.ada.sync()
    expect(p.ada.status.syncError).toContain('NETWORK')
    expect(p.ada.status.onlyHere).toBeGreaterThan(0)
    const count = p.ada.status.onlyHere
    await p.ada.close()
    const again = await p.open(p.ada.who, p.store)
    expect(again.status.onlyHere).toBe(count)
    p.cut('')
    await again.sync()
    expect(again.status).toMatchObject({ syncError: null, onlyHere: 0 })
    expect(again.topic('book')).toEqual(['agent, before', 'ada, before'])
  }, 120_000)

  it('takes from a member who kept the old votes its own entries, and signs nothing against those votes', async () => {
    const p = await givenBack(true), bo = p.bo!
    // Bo isn't in the copy the agent gave back: their device gives its own entries, and says what others lack still
    await bo.sync()
    expect(bo.status).toMatchObject({ syncError: null, hostRestored: true, standing: null })
    expect(bo.status.onlyHere).toBeGreaterThan(0)
    await p.agent.sync()
    expect(p.agent.topic('book')).toEqual(['agent, before', 'bo, before'])
    await p.ada.sync(); await bo.sync(); await p.agent.sync()
    expect(bo.status.onlyHere).toBe(0)
    for (const app of [p.ada, bo, p.agent]) expect(app.topic('book')).toEqual(['agent, before', 'ada, before', 'bo, before'])
    await p.write(p.agent, 'agent, after'); await bo.sync()
    expect(bo.status.wrongRoots).toEqual([])
    expect(bo.topic('book')).toContain('agent, after')
    for (const vote of p.before) expect(await p.votes(p.ada)).toContain(vote)
    expect((await p.votes(p.ada)).length).toBe(p.before.length)
  }, 120_000)

  it('replenishes declared module content on addToRestored even when the restoring device already sent the authority bind entry', async () => {
    const p = await page()
    await p.write(p.agent, 'agent, before')
    // Ada opens, is confirmed as owner, and caches the log; then loses the bound module body from her local CAS before restoring the host
    const adaStore = new MemoryBytesStore(), ada = await p.signIn(ADA, adaStore)
    await p.agent.sync()
    await p.agent.confirmDevice(ada.id)
    await ada.sync()
    await p.write(ada, 'ada, before')
    await p.agent.sync()
    const modHash = p.agent.session.bindings().find(b => b.topics.includes('book'))!.module.slice('cas:sha256-'.length)
    for (const key of await adaStore.keys()) if (key.includes(modHash)) await adaStore.delete(key)
    await ada.close()
    // Reopen Ada without the bound module body in local CAS, then lose the host
    const again = await p.open(ada.who, adaStore)
    p.lose()
    await again.sync()
    expect(again.status.hostMissing).toBe(true)
    await again.addHost()
    expect(again.status.hostRestored).toBe(true)
    // Agent reconnects via addToRestored: host already has all authority entries, yet agent still uploads the missing module body
    await p.agent.sync()
    expect(p.agent.status).toMatchObject({ syncError: null, hostRestored: true, onlyHere: 0 })
    // A fresh device opens cleanly and folds the book topic without BIND_CONTENT_MISSING
    const fresh = await p.signIn(BO)
    expect(fresh.status.syncError).toBeNull()
    expect(fresh.status.interruptedFolds).toEqual([])
    expect(fresh.topic('book')).toEqual(['agent, before', 'ada, before'])
  }, 120_000)

  it('takes nothing from a stranger', async () => {
    const p = await givenBack(), stranger = createLogIdentity(), { logId } = p.genesis
    const give = (domain: string) => p.service.giveCopy(logId, { domain, entries: [], keys: [] }, signHostRequest({ logId, to: HERE, action: 'give_copy', body: { domain, end: 'log' }, signer: stranger, issuedAtMs: Date.now() }))
    await expect(give('/')).rejects.toThrow('COPY_UNAUTHORIZED')
    await expect(give(AUTHORITY_DOMAIN)).rejects.toThrow('COPY_UNAUTHORIZED')
    await p.ada.sync()
    expect(p.ada.status.onlyHere).toBe(0)
  }, 120_000)
})
