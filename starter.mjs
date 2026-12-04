import console from 'node:console'
import assert from 'node:assert/strict'
import { createApplicationSession, createLogGenesis, openApplicationDevice, MemoryBytesStore } from '@chronolog/peer-session'

// Change this function body and run the file again to create a fresh log.
const reducer = `export default {
  reduce(total, tx) { return { ok: true, state: total + tx.payload }; },
  query(total) { return total; }
}`

const devices = await Promise.all([0, 1].map(() =>
  openApplicationDevice({ create: true, store: new MemoryBytesStore() })))
const members = devices.map(({ identity, wrapKey }) => ({
  publicKey: identity.publicKey, wrapKey: wrapKey.publicKey, reader: true, writer: true,
}))
const log = await createLogGenesis({
  privateLog: false, creator: { ...members[0], administrator: true }, members: [members[1]],
  imports: { 'app/score': reducer }, topics: { score: { module: 'app/score', initialState: 0 } },
})
const peers = await Promise.all(devices.map(device => createApplicationSession({
  device, genesis: log.genesisBytes, casNodes: log.casNodes,
})))
try {
  for (const [i, peer] of peers.entries()) {
    const op = await peer.submit({ authorTimestampMs: BigInt(i + 10), updates: [{ topic: 'score', input: i + 2 }] })
    assert.equal((await op.materialized()).outcome, 'accepted')
  }
  const scores = () => Promise.all(peers.map(async peer => (await peer.query('score', null)).value))
  console.log('Offline scores', await scores())
  const [a, b] = await Promise.all(peers.map(peer => peer.exportFacts()))
  await peers[0].mergeFacts(b)
  await peers[1].mergeFacts(a)
  assert.deepEqual(peers[0].partitionRoots(), peers[1].partitionRoots())
  console.log('After exchange', await scores())
} finally {
  await Promise.all(peers.map(peer => peer.close()))
  await Promise.all(devices.map(device => device.close()))
}
