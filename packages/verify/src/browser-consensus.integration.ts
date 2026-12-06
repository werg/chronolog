import { IndexedDbBytesStore } from '../../records/src/indexeddb-bytes-store.js'
import { createApplicationSession } from '../../peer-session/src/runtime.js'
import { createLogGenesis } from '../../peer-session/src/genesis.js'
import { openApplicationDevice } from '../../peer-session/src/device.js'
import { attachConsensusDriver, createWasiProtocolEngine, PROTOCOL_ENGINE_MANIFESTS, type SessionConsensusDriver } from '../../peer-session/src/consensus.js'
import type { ApplicationSession } from '../../peer-session/src/session.js'
import { isSettledReadView } from '../../peer-session/src/settled-view.js'

type Profile = 'raft-cft' | 'tendermint-bft'
type Phase = 'run' | 'resume'
interface Saved { readonly profile: Profile; readonly identity: string; readonly logId: string; readonly fence: number; readonly frontier: string; readonly strictWrites: number }
const source = `import {defineReducer} from 'chronolog/reducer'; export default defineReducer({initialState:[],
 commands:{add:{input:{type:'integer'},run(state,value){return [...state,value];}}},
 queries:{values:{input:{type:'null'},run(state){return state;}}}});`
const encode = new TextEncoder(), decode = new TextDecoder()
function check(value: unknown, detail: string): asserts value { if (!value) throw new Error('BROWSER_CONSENSUS:' + detail) }
const equal = (actual: unknown, expected: unknown, detail: string) => check(JSON.stringify(actual) === JSON.stringify(expected), detail + ':' + JSON.stringify(actual))
async function settles(session: ApplicationSession, expected: readonly number[]) {
  const result = await session.settledReadView()
  check(result.kind === 'settled', 'missing-settled-view:' + JSON.stringify(result))
  check(isSettledReadView(result.capture), 'capture-brand')
  try { equal(await result.capture.view.query('values', { query: 'values', arguments: null }), expected, 'settled-values') }
  finally { result.capture.release() }
}
async function drain(driver: SessionConsensusDriver) {
  for (let round = 0; round < 32; round++) {
    await driver.poll()
    const outgoing = await driver.outbound()
    for (const wire of outgoing) await driver.acknowledge(wire)
    if (outgoing.length === 0) return
  }
  throw new Error('BROWSER_CONSENSUS:driver-did-not-quiesce')
}
async function fresh(driver: SessionConsensusDriver, expected: readonly number[]) {
  const request = await driver.beginRead()
  check('format' in request, 'read-not-started:' + JSON.stringify(request))
  let rejected = false
  try { await driver.readView({ ...request }) } catch (error) { rejected = String(error).includes('CONSENSUS_READ_INVOCATION_REQUIRED') }
  check(rejected, 'copied-read-request-rejected')
  for (let round = 0; round < 32; round++) {
    await drain(driver)
    const result = await driver.readView(request)
    if (result.kind !== 'ready') continue
    try {
      check(isSettledReadView(result.capture), 'fresh-capture-brand')
      equal(await result.capture.view.query('values', { query: 'values', arguments: null }), expected, 'fresh-values')
      check(result.basis.challenge === request.challenge, 'read-challenge-binding')
      check(result.basis.settlement === result.capture.settlement.id, 'read-settlement-binding')
      return result.basis
    } finally { result.capture.release() }
  }
  throw new Error('BROWSER_CONSENSUS:fresh-read-never-ready:' + JSON.stringify(driver.status()))
}
export async function probe({ name, profile, phase }: { name: string; profile: Profile; phase: Phase }) {
  const [quickjsBytes, engineBytes] = await Promise.all(['/quickjs.wasm', '/engine.wasm'].map(async path => {
    const response = await fetch(path); check(response.ok, 'asset:' + path); return new Uint8Array(await response.arrayBuffer())
  }))
  const wasmModule = await WebAssembly.compile(quickjsBytes!), manifest = PROTOCOL_ENGINE_MANIFESTS[profile === 'raft-cft' ? 'raft' : 'bft']
  const engine = await createWasiProtocolEngine({ bytes: engineBytes!, manifest })
  const store = await IndexedDbBytesStore.open(name, { create: phase === 'run' })
  let strictWrites = 0
  const conditional = store.conditionalBatch.bind(store)
  store.conditionalBatch = async (...args: Parameters<typeof conditional>) => {
    if (args[0].key.startsWith('chronolog-consensus:')) {
      check(args[2]?.durability === 'strict', 'protocol-write-needs-strict-durability'); strictWrites++
    }
    return conditional(...args)
  }
  const device = await openApplicationDevice({ store, ...(phase === 'run' ? { create: true } : {}) })
  let session: ApplicationSession | undefined, driver: SessionConsensusDriver | undefined
  try {
    let saved: Saved | null = null, genesisBytes: Uint8Array
    if (phase === 'run') {
      const created = await createLogGenesis({ privateLog: false, executionEnvironment: 'on-log', creator: { publicKey: device.identity.publicKey,
        wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        consensus: { partition: 'log', members: [device.identity.publicKey], threshold: 1, driver: { profile, engine: engine.id, faults: 0 } },
        imports: { 'app/value': source }, topics: { values: { module: 'app/value' } } })
      genesisBytes = created.genesisBytes
      await store.put('test:consensus:genesis', genesisBytes, { durability: 'strict' })
      session = await createApplicationSession({ device, genesis: genesisBytes, casNodes: created.casNodes, wasmModule })
      const operation = await session.command('values:add', 7, { operationId: 'before-driver', authorTimestampMs: 1n })
      check((await operation.materialized()).outcome === 'accepted', 'ordinary-local-authoring')
      check((await store.keys('chronolog-consensus:')).length === 0, 'no-engine-journal-before-explicit-attachment')
      check((await session.settledReadView()).kind === 'pending', 'unsettled-input-is-not-final')
    } else {
      const genesis = await store.get('test:consensus:genesis'), bytes = await store.get('test:consensus:saved')
      check(genesis !== null && bytes !== null, 'retained-owner-metadata')
      genesisBytes = genesis; saved = JSON.parse(decode.decode(bytes)) as Saved
      check(saved.profile === profile && saved.identity === device.identity.publicKey, 'same-owner-after-browser-restart')
      session = await createApplicationSession({ device, genesis: genesisBytes, wasmModule })
      check(saved.logId === session.logId && saved.frontier === session.admission.consensus()?.frontier?.id, 'same-authority-after-restart')
      await settles(session, [7, 8])
    }
    driver = await attachConsensusDriver(session, { engine, signingKey: device.identity.privateKey, store,
      owner: phase, expectedFence: saved?.fence ?? 0, ...(phase === 'run' ? { create: true } : {}) })
    if (profile === 'raft-cft') await driver.campaign()
    await drain(driver); check(driver.status().leader, 'single-member-leader')
    if (phase === 'run') {
      const proposed = await driver.propose({ throughMs: 1 })
      check(proposed.kind === 'proposed', 'first-proposal:' + JSON.stringify(proposed)); await drain(driver)
      await settles(session, [7]); await fresh(driver, [7])
      const old = await session.settledReadView(); check(old.kind === 'settled', 'captured-old-frontier')
      try {
        const op = await session.command('values:add', 8, { operationId: 'after-first-settlement', authorTimestampMs: 2n })
        check((await op.materialized()).outcome === 'accepted', 'later-local-authoring')
        check((await driver.propose({ throughMs: 2 })).kind === 'proposed', 'second-proposal'); await drain(driver)
        equal(await old.capture.view.query('values', { query: 'values', arguments: null }), [7], 'capture-remains-immutable')
      } finally { old.capture.release() }
      await settles(session, [7, 8])
    } else {
      check(driver.fence > saved!.fence, 'monotonic-durable-fence')
      let fenced = false
      try { await attachConsensusDriver(session, { engine, signingKey: device.identity.privateKey, store, owner: 'stale-owner', expectedFence: saved!.fence }) }
      catch (error) { fenced = String(error).includes('CONSENSUS_FENCED') }
      check(fenced, 'stale-owner-rejected')
      const op = await session.command('values:add', 9, { operationId: 'after-browser-restart', authorTimestampMs: 3n })
      check((await op.materialized()).outcome === 'accepted', 'restarted-local-authoring')
      check((await driver.propose({ throughMs: 3 })).kind === 'proposed', 'restarted-proposal'); await drain(driver)
      await settles(session, [7, 8, 9])
    }
    const read = await fresh(driver, phase === 'run' ? [7, 8] : [7, 8, 9])
    check(read.method === (profile === 'raft-cft' ? 'raft-read-index' : 'bft-ordered-barrier'), 'actual-profile-read-barrier')
    const authority = session.admission.consensus(); check(authority?.frontier !== null && authority?.frontier !== undefined, 'settlement-evidence')
    check(strictWrites > 0, 'strict-protocol-persistence-exercised')
    const record: Saved = { profile, identity: device.identity.publicKey, logId: session.logId,
      fence: driver.fence, frontier: authority.frontier.id, strictWrites }
    await store.put('test:consensus:saved', encode.encode(JSON.stringify(record)), { durability: 'strict' })
    return { profile, phase, logId: session.logId, identity: device.identity.publicKey, engine: engine.id,
      fence: driver.fence, strictWrites, frontier: authority.frontier.id, read, values: phase === 'run' ? [7, 8] : [7, 8, 9] }
  } finally { driver?.close(); await session?.close(); await device.close(); await store.close() }
}
