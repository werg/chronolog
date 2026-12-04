import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import console from 'node:console'
import { readFile, writeFile } from 'node:fs/promises'
import process from 'node:process'
import { URL } from 'node:url'
import { gzipSync, gunzipSync } from 'node:zlib'
import { createApplicationSession, openApplicationDevice, MemoryBytesStore } from '@chronolog/peer-session'
import { openLocalLog } from './local-log.mjs'
import { initializeSeats, reserveSeat, seatHolder, seatTopics } from './seat-log.mjs'

const file = new URL('./admission-trace.json.gz', import.meta.url)
async function replay(trace, closed) {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const session = await createApplicationSession({ device, genesis: trace.genesis, casNodes: trace.casNodes })
  try {
    await session.mergeFacts(trace.schema)
    if (closed) await session.mergeFacts(trace.policy)
    await session.mergeFacts(trace.alice)
    if (closed) await session.mergeFacts(trace.checkpoint)
    assert.equal(await seatHolder(session), 'Alice')
    await session.mergeFacts(trace.bob)
    const receipt = await session.inspectOperation(trace.bobId)
    assert.equal(receipt.stored, true)
    assert.equal(receipt.excluded, closed)
    const holder = await seatHolder(session)
    assert.equal(holder, closed ? 'Alice' : 'Bob')
    return { holder, bobId: receipt.opId, excluded: receipt.excluded,
      closedThroughMs: session.admission.status().closedThroughMs?.toString() ?? null, roots: session.partitionRoots() }
  } finally { await session.close(); await device.close() }
}

async function generate() {
  const [authority, offline] = await openLocalLog({ topics: seatTopics })
  try {
    await initializeSeats(authority)
    const { genesisBytes: genesis, casNodes, ...schema } = await authority.exportFacts({ includeGenesis: true })
    await offline.mergeFacts({ ...schema, casNodes })
    const bob = await reserveSeat(offline, 'Bob', 10n)
    const schedule = await authority.admission.schedulePolicy({ authorTimestampMs: 2n, effectiveAfterMs: 3n,
      policy: { kind: 'signed-frontier', signer: authority.identity.publicKey } })
    assert.equal((await schedule.materialized()).outcome, 'accepted')
    const alice = await reserveSeat(authority, 'Alice', 20n)
    const { evidence } = await authority.admission.createCheckpoint({ throughMs: 30n })
    const trace = { genesis, casNodes, schema: { ...schema, casNodes: [] },
      policy: await authority.exportFactsById('public', [schedule.id]),
      alice: await authority.exportFactsById('public', [alice.id]),
      checkpoint: { publicOps: [], encryptedEnvelopes: [], retentions: [], evidence: [evidence], casNodes: (await authority.exportFacts()).casNodes },
      bob: await offline.exportFactsById('public', [bob.id]), bobId: bob.id }
    trace.expected = { open: await replay(trace, false), frontier: await replay(trace, true) }
    const json = JSON.stringify(trace, (_, value) => value instanceof Uint8Array
      ? { base64: Buffer.from(value).toString('base64') } : typeof value === 'bigint' ? { bigint: String(value) } : value)
    await writeFile(file, gzipSync(json))
  } finally { await authority.close(); await offline.close() }
}
if (process.argv.includes('--generate')) await generate()
const trace = JSON.parse(gunzipSync(await readFile(file)).toString(), (_, value) =>
  value?.base64 !== undefined ? new Uint8Array(Buffer.from(value.base64, 'base64')) :
    value?.bigint !== undefined ? BigInt(value.bigint) : value)
for (const [label, closed] of [['open', false], ['frontier', true]]) {
  const result = await replay(trace, closed)
  assert.deepEqual(result, trace.expected[label])
  console.log(label, JSON.stringify(result))
}
