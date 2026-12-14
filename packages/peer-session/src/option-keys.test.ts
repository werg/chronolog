import { describe, expect, it } from 'vitest'
import { buildTreeEpochUpdate, openTreeEpoch, openTreeEpochFromCas } from '@chronolog/crypto'
import {
  BuiltinRuntime, createWasiCasRunner, createWasiProcessRunner, evaluateDerivation, verifyPageSequenceProof, verifyWasiProcessProof,
  verifyWasiProcessReceipt, type PageSequenceProgram, type WasiProcessProof,
} from '@chronolog/materializer'
import { cachedPinnedWasm, callPinnedWasm, compilePinnedWasm, compilePinnedWasmAsync, type PinnedWasm } from '@chronolog/materializer/pinned-wasm'
import { createWorkerReducerHost } from '@chronolog/materializer/reducer-host'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { packNpmTarball, packReducers } from '../../pack/src/packer.js'
import { openBrowserDevice } from './browser-device.js'
import { createBuiltinRuntime } from './builtin-providers.js'
import { createBytesStoreCasMirrorStore, createCasMirrorClient, createCasMirrorHandler } from './cas-mirror.js'
import { exportDeviceCheckpoint, exportDeviceCheckpointStream, restoreDeviceCheckpoint, restoreDeviceCheckpointStream } from './checkpoint.js'
import { openApplicationDevice } from './device.js'
import { createSessionEffects } from './effect-release.js'
import { committeePolicy, notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogApplication, type LogOwnerPort } from './log-owner.js'
import { meshPage } from './log-peer-mesh-fixture.js'
import { connectLogPeer } from './log-rtc.js'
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

  it('LogSession, its modules, fork and openBranch', async () => {
    const { genesis } = buildLogGenesis({ creator })
    const base = { logId: genesis.logId, genesis, identity: creator, domains: genesis.domains }
    expect(() => new LogSession(loose({ ...base, settlement: 'none' }))).toThrow(unknown('settlement', 'LogSession'))
    expect(() => new LogSession(loose({ ...base, modules: { cas: null, sandbox: null, fuel: 1 } }))).toThrow(unknown('fuel', 'LogSession modules'))
    expect(() => new LogSession(loose({ ...base, modules: { cas: null, sandbox: null, derive: { policy: null, trust: 'all' } } }))).toThrow(unknown('trust', 'LogSession modules.derive'))
    expect(() => new LogSession(loose({ ...base, modules: { cas: null, sandbox: null, derive: { policy: null, processProofs: { trustedJets: [] } } } }))).toThrow(unknown('trustedJets', 'LogSession modules.derive.processProofs'))
    const session = new LogSession(loose({ ...base, host: undefined }))
    expect(session.logId).toBe(genesis.logId)
    // fork and openBranch, with fork's clean-fork SQL inputs
    const fork = { scope: 'log', lifetime: 'in-memory', baseCut: 'local', following: 'none' }
    await expect(session.fork(loose({ ...fork, mode: 'clean-fork' }))).rejects.toThrow(unknown('mode', 'LogSession.fork'))
    await expect(session.fork(loose({ ...fork, cleanForkSql: { sourceDbRoot: 'x', tables: [] } }))).rejects.toThrow(unknown('tables', 'LogSession.fork cleanForkSql'))
    await expect(session.openBranch('app', loose({ scratch: true }))).rejects.toThrow(unknown('scratch', 'LogSession.openBranch'))
  })

  it('LogApplicationSession.open and its derive, checkpoints, peers and presence', async () => {
    const host = new LogService()
    const genesis = await createLog(host, { creator })
    const base = { genesis, host, identity: creator, store: new MemoryBytesStore(), syncIntervalMs: 0 }
    const where = 'LogApplicationSession.open'
    await expect(LogApplicationSession.open(loose({ ...base, webSocket: false }))).rejects.toThrow(unknown('webSocket', where))
    await expect(LogApplicationSession.open(loose({ ...base, derive: { policy: null, verifyAll: true } }))).rejects.toThrow(unknown('verifyAll', `${where} derive`))
    await expect(LogApplicationSession.open(loose({ ...base, derive: { policy: null, processProofs: { verifier: new Uint8Array() } } }))).rejects.toThrow(unknown('verifier', `${where} derive.processProofs`))
    await expect(LogApplicationSession.open(loose({ ...base, checkpoints: { trust: 'none', every: 1 } }))).rejects.toThrow(unknown('every', `${where} checkpoints`))
    await expect(LogApplicationSession.open(loose({ ...base, peers: { maxPeers: 3 } }))).rejects.toThrow(unknown('maxPeers', `${where} peers`))
    await expect(LogApplicationSession.open(loose({ ...base, peers: { retry: { minMs: 1 } } }))).rejects.toThrow(unknown('minMs', `${where} peers.retry`))
    await expect(LogApplicationSession.open(loose({ ...base, presence: { ttl: 1 } }))).rejects.toThrow(unknown('ttl', `${where} presence`))
    const app = await LogApplicationSession.open(loose({ ...base, prefetch: undefined }))
    // Its branches: the misspelt key would have run a local branch for a shared one
    await expect(app.branch(loose({ share: true }))).rejects.toThrow(unknown('share', 'LogApplicationSession.branch'))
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

  it('devices, the owner port client, direct peers, effects and the builtin runtime', async () => {
    const store = new MemoryBytesStore()
    await expect(openApplicationDevice(loose({ store, created: true }))).rejects.toThrow(unknown('created', 'openApplicationDevice'))
    await expect(openBrowserDevice(loose({ name: 'p', persist: true }))).rejects.toThrow(unknown('persist', 'openBrowserDevice'))
    const port = loose<LogOwnerPort>({ postMessage() {}, addEventListener() {}, removeEventListener() {} })
    await expect(connectLogApplication(port, loose({ timeout: 5 }))).rejects.toThrow(unknown('timeout', 'connectLogApplication'))
    const app = loose<LogApplicationSession>({})
    await expect(connectLogPeer(app, loose({ peer: 'ab', ice: [] }))).rejects.toThrow(unknown('ice', 'connectLogPeer'))
    expect(() => createSessionEffects(app, loose({ domain: 'effects' }))).toThrow(unknown('domain', 'createSessionEffects'))
    expect(() => createBuiltinRuntime(loose({ prefetchContent: false }))).toThrow(unknown('prefetchContent', 'createBuiltinRuntime'))
    expect(() => new BuiltinRuntime(loose({ saveDate: true }))).toThrow(unknown('saveDate', 'BuiltinRuntime'))
    expect(createBuiltinRuntime(loose({ prefetch: undefined }))).toBeInstanceOf(BuiltinRuntime)
  })

  it('the CAS mirror handler, client and store', () => {
    const store = new MemoryBytesStore()
    const mirror = createBytesStoreCasMirrorStore(store)
    expect(() => createBytesStoreCasMirrorStore(store, loose({ maxAttestations: 1 }))).toThrow(unknown('maxAttestations', 'createBytesStoreCasMirrorStore'))
    expect(() => createCasMirrorHandler(loose({ store: mirror, writes: true }))).toThrow(unknown('writes', 'createCasMirrorHandler'))
    expect(() => createCasMirrorClient('https://mirror.test', loose({ compress: 'none' }))).toThrow(unknown('compress', 'createCasMirrorClient'))
    expect(typeof createCasMirrorHandler(loose({ store: mirror, basePath: undefined }))).toBe('function')
  })

  it('notaryPolicy and committeePolicy: their timing options', () => {
    // `signers` and `quorum` are the policy's own: an option naming them would be overwritten
    expect(() => notaryPolicy('ab', loose({ signers: { keys: [] } }))).toThrow(unknown('signers', 'notaryPolicy'))
    expect(() => committeePolicy(['ab'], 1, loose({ slack: 1 }))).toThrow(unknown('slack', 'committeePolicy'))
    expect(notaryPolicy('ab', { slackMs: 5 })).toMatchObject({ slackMs: 5, quorum: 1 })
  })

  it('device checkpoints, buffered and streamed, and their limits', async () => {
    const store = new MemoryBytesStore()
    const sink = { write() {}, commit() {} }
    const none = (async function* () {})()
    await expect(exportDeviceCheckpoint(store, loose({ secret: 'pw', retire: false }))).rejects.toThrow(unknown('retire', 'exportDeviceCheckpoint'))
    await expect(exportDeviceCheckpoint(store, loose({ secret: 'pw', limits: { maxSize: 1 } }))).rejects.toThrow(unknown('maxSize', 'exportDeviceCheckpoint limits'))
    await expect(restoreDeviceCheckpoint(store, new Uint8Array(), loose({ secret: 'pw', key: 'pw' }))).rejects.toThrow(unknown('key', 'restoreDeviceCheckpoint'))
    await expect(restoreDeviceCheckpoint(store, new Uint8Array(), loose({ secret: 'pw', limits: { entries: 1 } }))).rejects.toThrow(unknown('entries', 'restoreDeviceCheckpoint limits'))
    await expect(exportDeviceCheckpointStream(store, loose({ secret: 'pw', sink, persist: () => {} }))).rejects.toThrow(unknown('persist', 'exportDeviceCheckpointStream'))
    await expect(exportDeviceCheckpointStream(store, loose({ secret: 'pw', sink, sqlDatabase: { size: 0, chunks: none } }))).rejects.toThrow(unknown('size', 'exportDeviceCheckpointStream sqlDatabase'))
    await expect(restoreDeviceCheckpointStream(store, none, loose({ secret: 'pw', sink }))).rejects.toThrow(unknown('sink', 'restoreDeviceCheckpointStream'))
  })

  it('derivations, the WASI runners, pinned programs and the proof verifiers', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await expect(evaluateDerivation(loose({ drvRefOrHash: 'ab'.repeat(32), cas, memoize: false }))).rejects.toThrow(unknown('memoize', 'evaluateDerivation'))
    expect(() => createWasiProcessRunner(loose({ validate: () => {} }))).toThrow(unknown('validate', 'createWasiProcessRunner'))
    expect(() => createWasiCasRunner(loose({ modules: {} }))).toThrow(unknown('modules', 'createWasiCasRunner'))
    // A misspelt `forbidFloats` would have compiled, and cached, a program that may use floats
    const pinned = { memoryMaxBytes: 65536, exports: ['f'], forbidFloat: true }
    expect(() => compilePinnedWasm('ref', new Uint8Array(), loose(pinned))).toThrow(unknown('forbidFloat', 'compilePinnedWasm'))
    expect(() => compilePinnedWasmAsync('ref', new Uint8Array(), loose(pinned))).toThrow(unknown('forbidFloat', 'compilePinnedWasmAsync'))
    expect(() => cachedPinnedWasm('ref', loose(pinned))).toThrow(unknown('forbidFloat', 'cachedPinnedWasm'))
    expect(() => callPinnedWasm(loose<PinnedWasm>({ exports: ['f'] }), 'f', new Uint8Array(), loose({ kind: 'hook', maxInstructions: 1, result: 'i32', fuel: 1 }))).toThrow(unknown('fuel', 'callPinnedWasm'))
    expect(cachedPinnedWasm('ref', loose({ memoryMaxBytes: 65536, exports: ['f'], forbidFloats: undefined }))).toBeUndefined()
    const bundle = { projection: { receipt: new Uint8Array(), journal: new Uint8Array() }, authentication: [] }
    const requirement = { source: 'ab'.repeat(32), label: 'public', program: loose<PageSequenceProgram>({}) }
    await expect(verifyPageSequenceProof(bundle, loose({ ...requirement, coverage: [] }))).rejects.toThrow(unknown('coverage', 'verifyPageSequenceProof requirement'))
    await expect(verifyPageSequenceProof(bundle, requirement, loose({ verifierWasm: new Uint8Array() }))).rejects.toThrow(unknown('verifierWasm', 'verifyPageSequenceProof'))
    const proof = loose<WasiProcessProof>({})
    await expect(verifyWasiProcessProof(cas, proof, loose({ trustedJets: new Set() }))).rejects.toThrow(unknown('trustedJets', 'verifyWasiProcessProof'))
    // A misspelt expectation would have checked nothing
    await expect(verifyWasiProcessProof(cas, proof, loose({ expect: { modul: 'cas:sha256-00' } }))).rejects.toThrow(unknown('modul', 'verifyWasiProcessProof expect'))
    await expect(verifyWasiProcessReceipt({ receipt: new Uint8Array(), journal: new Uint8Array() }, loose({ wasm: new Uint8Array() }))).rejects.toThrow(unknown('wasm', 'verifyWasiProcessReceipt'))
  })

  it('key trees and the reducer packer', async () => {
    const tree = { scope: 's', keyCommitment: 'ab', wrapPrivateKey: new Uint8Array(), wrapPublicKeyHex: 'ab' }
    await expect(buildTreeEpochUpdate(loose({ scope: 's', epoch: 0, updaterPublicKey: 'ab', activeMembers: [], members: [] }))).rejects.toThrow(unknown('members', 'buildTreeEpochUpdate'))
    await expect(openTreeEpoch(loose({ ...tree, payload: {}, seeds: new Map() }))).rejects.toThrow(unknown('seeds', 'openTreeEpoch'))
    await expect(openTreeEpochFromCas(loose({ ...tree, rootHash: 'ab', getCas: async () => null, payload: {} }))).rejects.toThrow(unknown('payload', 'openTreeEpochFromCas'))
    await expect(packReducers(loose({ entries: {}, lintMode: 'off' }))).rejects.toThrow(unknown('lintMode', 'packReducers'))
    await expect(packReducers(loose({ entries: { app: { source: '', entry: 'main' } } }))).rejects.toThrow(unknown('entry', 'packReducers entry app'))
    await expect(packReducers(loose({ entries: {}, verify: { runs: 1 } }))).rejects.toThrow(unknown('runs', 'packReducers verify'))
    await expect(packNpmTarball(loose({ tarball: new Uint8Array(), sha512: 'x' }))).rejects.toThrow(unknown('sha512', 'packNpmTarball'))
    // An entry given as a path and `verify: true` are no bags
    await expect(packReducers(loose({ entries: {}, verify: true, cwd: undefined }))).resolves.toMatchObject({ imports: {} })
  })

  it('meshPage, the test fixture forwarding options to them', async () => {
    await expect(meshPage(2, loose({ settlement: () => 'none' }))).rejects.toThrow(unknown('settlement', 'meshPage'))
  })
})
