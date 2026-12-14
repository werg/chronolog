import console from 'node:console'
import assert from 'node:assert/strict'
import {
  createLog, createLogIdentity, LogApplicationSession, LogService, MemoryBytesStore, reconcilePeerSessions,
} from '@chronolog/peer-session'

// Change this function body and run the file again to create a fresh log.
const reducer = `export default {
  reduce(total, tx) { return { ok: true, state: total + tx.payload } },
  query(total) { return total }
}`

const host = new LogService()
const alice = createLogIdentity()
const bob = createLogIdentity()
const genesis = await createLog(host, {
  creator: alice,
  domains: [{ domain: 'app', label: 'public', topics: ['score'], isDefaultDomain: true }],
  initialAuthority: [{ relation: 'admit', principalHex: bob.publicKeyHex, role: 'writer' }],
})
const peers = []
try {
  for (const identity of [alice, bob]) {
    const peer = await LogApplicationSession.open({ identity, genesis, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    peers.push(peer)
    await peer.sync()
    if (identity === alice) {
      const hash = await peer.cas.put(new globalThis.TextEncoder().encode(reducer), [], 'public')
      await peer.bindTopic({ topic: 'score', module: 'cas:sha256-' + hash, initialState: 0 })
    }
    peer.setOnline(false)
  }
  for (const [i, peer] of peers.entries()) {
    const op = await peer.write('score', 'add', i + 2)
    assert.equal((await op.materialized()).outcome, 'accepted')
  }
  const scores = () => Promise.all(peers.map(peer => peer.query('score', null)))
  console.log('Offline scores', await scores())
  await reconcilePeerSessions(peers[0].session, peers[1].session)
  assert.equal(peers[0].session.computeStateRoot(), peers[1].session.computeStateRoot())
  console.log('After exchange', await scores())
} finally {
  await Promise.all(peers.map(peer => peer.close()))
}
