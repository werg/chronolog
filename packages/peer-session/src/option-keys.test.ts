import { describe, expect, it } from 'vitest'
import { createWorkerReducerHost } from '@chronolog/materializer/reducer-host'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { meshPage } from './log-peer-mesh-fixture.js'
import { connectLogService, createLogServiceHandler, openLogServiceHost } from './log-service.js'
import { LogService, LogSession, buildLogGenesis, createLog, createLogIdentity } from './log-session.js'
import { createBrowserReducerHost } from './reducer-host-browser.js'
import { createNodeReducerHostAt } from './reducer-host-node.js'

// Each public entry point refuses an option key it does not know, at each level of its bag, with
// `TypeError('OPTION_UNKNOWN:<key> (<where>)')`, before it does anything: an ignored key is a
// default the caller never chose (`settlement:` for `finality:`, `webSocket:` for `signals:`)
const unknown = (key: string, where: string) => new TypeError(`OPTION_UNKNOWN:${key} (${where})`)
const loose = <T>(options: object): T => options as T

describe('unknown option keys are refused: OPTION_UNKNOWN', () => {
  const creator = createLogIdentity()

  it('createLog and buildLogGenesis, their domains, privacy, finality and rate limit', async () => {
    const service = new LogService()
    await expect(createLog(service, loose({ creator, settlement: 'none' }))).rejects.toThrow(unknown('settlement', 'createLog'))
    expect(() => buildLogGenesis(loose({ creator, label: 'public' }))).toThrow(unknown('label', 'buildLogGenesis'))
    expect(() => buildLogGenesis(loose({ creator, finality: { signers: { roles: ['owner'] }, window: 5 } }))).toThrow(unknown('window', 'buildLogGenesis finality'))
    expect(() => buildLogGenesis(loose({ creator, finality: { signers: { role: 'owner' } } }))).toThrow(unknown('role', 'buildLogGenesis finality signers'))
    expect(() => buildLogGenesis(loose({ creator, ingressRateLimit: { maxPerWindow: 5, perMs: 1 } }))).toThrow(unknown('perMs', 'buildLogGenesis ingressRateLimit'))
    const domain = { domain: 'app', topics: ['t'], isDefaultDomain: true }
    expect(() => buildLogGenesis(loose({ creator, domains: [{ ...domain, labels: ['public'] }] }))).toThrow(unknown('labels', 'domain app'))
    expect(() => buildLogGenesis(loose({ creator, domains: [{ ...domain, settlement: 'none' }] }))).toThrow(unknown('settlement', 'domain app'))
    expect(() => buildLogGenesis(loose({ creator, domains: [{ ...domain, finality: { quorum: 1, slack: 1 } }] }))).toThrow(unknown('slack', 'domain app finality'))
    expect(() => buildLogGenesis(loose({ creator, domains: [{ ...domain, privacy: { content: 'public', sender: 'pseudonym' } }] }))).toThrow(unknown('sender', 'domain app privacy'))
    expect(() => buildLogGenesis(loose({ creator, domains: [{ ...domain, privacy: { content: { group: 'g', epoch: 1 } } }] }))).toThrow(unknown('epoch', 'domain app privacy.content'))
    expect(() => buildLogGenesis(loose({ creator, domains: [{ ...domain, privacy: { disclosure: { exports: 'none', proofs: 'none' } } }] }))).toThrow(unknown('proofs', 'domain app privacy.disclosure'))
    expect(() => buildLogGenesis({ creator }, loose({ issuer: 'x' }))).toThrow(unknown('issuer', 'buildLogGenesis info'))
    // Known keys holding undefined are no mistake (a JavaScript caller's; the types say leave them out)
    expect(buildLogGenesis(loose({ creator, finality: undefined, domains: [{ ...domain, privacy: undefined, finality: undefined }] })).genesis.v).toBe(2)
    await expect(createLog(service, loose({ creator, retain: undefined }))).resolves.toMatchObject({ v: 2 })
  })

  it('LogSession and its modules', () => {
    const { genesis } = buildLogGenesis({ creator })
    const base = { logId: genesis.logId, genesis, identity: creator, domains: genesis.domains }
    expect(() => new LogSession(loose({ ...base, settlement: 'none' }))).toThrow(unknown('settlement', 'LogSession'))
    expect(() => new LogSession(loose({ ...base, modules: { cas: null, sandbox: null, fuel: 1 } }))).toThrow(unknown('fuel', 'LogSession modules'))
    expect(() => new LogSession(loose({ ...base, modules: { cas: null, sandbox: null, derive: { policy: null, trust: 'all' } } }))).toThrow(unknown('trust', 'LogSession modules.derive'))
    expect(new LogSession(loose({ ...base, host: undefined })).logId).toBe(genesis.logId)
  })

  it('LogApplicationSession.open and its derive, checkpoints, peers and presence', async () => {
    const host = new LogService()
    const genesis = await createLog(host, { creator })
    const base = { genesis, host, identity: creator, store: new MemoryBytesStore(), syncIntervalMs: 0 }
    const where = 'LogApplicationSession.open'
    await expect(LogApplicationSession.open(loose({ ...base, webSocket: false }))).rejects.toThrow(unknown('webSocket', where))
    await expect(LogApplicationSession.open(loose({ ...base, derive: { policy: null, verify: true } }))).rejects.toThrow(unknown('verify', `${where} derive`))
    await expect(LogApplicationSession.open(loose({ ...base, checkpoints: { trust: 'none', every: 1 } }))).rejects.toThrow(unknown('every', `${where} checkpoints`))
    await expect(LogApplicationSession.open(loose({ ...base, peers: { maxPeers: 3 } }))).rejects.toThrow(unknown('maxPeers', `${where} peers`))
    await expect(LogApplicationSession.open(loose({ ...base, peers: { retry: { minMs: 1 } } }))).rejects.toThrow(unknown('minMs', `${where} peers.retry`))
    await expect(LogApplicationSession.open(loose({ ...base, presence: { ttl: 1 } }))).rejects.toThrow(unknown('ttl', `${where} presence`))
    const app = await LogApplicationSession.open(loose({ ...base, prefetch: undefined }))
    await app.close()
  }, 60_000)

  it('LogService, openLogServiceHost, connectLogService and createLogServiceHandler', () => {
    expect(() => new LogService(loose({ anchor: false }))).toThrow(unknown('anchor', 'LogService'))
    expect(() => openLogServiceHost(loose({ identity: creator, store: new MemoryBytesStore(), batchMs: 5 }))).toThrow(unknown('batchMs', 'openLogServiceHost'))
    expect(() => connectLogService('http://host.test/log', loose({ webSocket: false }))).toThrow(unknown('webSocket', 'connectLogService'))
    expect(() => createLogServiceHandler(openLogServiceHost({ identity: creator, store: new MemoryBytesStore() }), loose({ maxBytes: 1 }))).toThrow(unknown('maxBytes', 'createLogServiceHandler'))
    expect(typeof connectLogService('http://host.test/log', loose({ signals: false, timeoutMs: undefined })).pullAfter).toBe('function')
  })

  it('the reducer hosts: worker pool, Node and browser', async () => {
    expect(() => createWorkerReducerHost(loose({ workers: 2 }))).toThrow(unknown('workers', 'WorkerReducerHost'))
    expect(() => createNodeReducerHostAt(loose({ workerUrl: 'file:///none.mjs', idleTimeoutMs: 5 }))).toThrow(unknown('idleTimeoutMs', 'createNodeReducerHostAt'))
    expect(() => createBrowserReducerHost(loose({ url: 'https://x.test/w.js', spareMs: 1 }))).toThrow(unknown('spareMs', 'createBrowserReducerHost'))
    const pool = createWorkerReducerHost(loose({ maxWorkers: undefined }))
    await pool.close()
  })

  it('meshPage, the test fixture forwarding options to them', async () => {
    await expect(meshPage(2, loose({ settlement: () => 'none' }))).rejects.toThrow(unknown('settlement', 'meshPage'))
  })
})
