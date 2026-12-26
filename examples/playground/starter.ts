import assert from 'node:assert/strict'
import console from 'node:console'
import { TextEncoder } from 'node:util'
import {
  admitAs,
  createLog,
  createLogIdentity,
  LogApplicationSession,
  LogService,
  MemoryBytesStore,
  reconcilePeerSessions,
  type LogOperation,
} from '@chronolog/peer-session'

// The reducer: (state, operation) -> new state. Edit it and run the file again.
const reducer = `export default {
  reduce(total, tx) { return { ok: true, state: total + tx.payload } },
  query(total) { return total },
}`

// Each author signs a timestamp (ms after the offline phase starts). It decides the replay order.
const authorTime = { alice: 10, bob: 20 }

// Two devices, each with its own keys. Alice creates the log and lets Bob write.
const host = new LogService() // in memory here; in production any untrusted service
const alice = createLogIdentity()
const bob = createLogIdentity()
const genesis = await createLog(host, {
  creator: alice,
  domains: [{ domain: 'app', isDefaultDomain: true, topics: ['score'] }],
  initialAuthority: admitAs(bob.publicKeyHex, 'writer'),
})

const peers: LogApplicationSession[] = []
try {
  // Each device opens its own replica with its own store.
  for (const identity of [alice, bob]) {
    peers.push(await LogApplicationSession.open({ identity, genesis, host, store: new MemoryBytesStore(), syncIntervalMs: 0 }))
  }
  const [a, b] = peers
  assert(a && b)

  // The reducer's code goes into the log, addressed by its hash. Alice binds it to the topic.
  const module = 'cas:sha256-' + await a.cas.put(new TextEncoder().encode(reducer), [], 'public')
  await a.bindTopic({ topic: 'score', module, initialState: 0 })

  // Both devices sync once, then go offline.
  for (const peer of peers) {
    await peer.sync()
    peer.setOnline(false)
  }

  // Offline, Alice submits 2 and Bob submits 3. Each applies its own write at once.
  const start = Date.now()
  const ops: LogOperation[] = []
  const offline: readonly [LogApplicationSession, number, number][] = [[a, 2, authorTime.alice], [b, 3, authorTime.bob]]
  for (const [peer, input, time] of offline) {
    const op = await peer.submit({ authorTimeMs: start + time, updates: [{ topic: 'score', input }] })
    assert.equal((await op.materialized()).outcome, 'accepted')
    ops.push(op)
  }
  const scores = () => Promise.all(peers.map(peer => peer.query('score', null)))
  console.log('Offline scores', await scores())

  // Deliver each device's signed operations to the other. Both replay them in the same order.
  await reconcilePeerSessions(a.session, b.session)
  assert.equal(a.session.computeStateRoot(), b.session.computeStateRoot())
  console.log('After exchange', await scores())

  // Each device can look up its own operation again. Its outcome may have changed.
  const outcome = async (op: LogOperation): Promise<string> => {
    const r = await op.materialized()
    return r.rejectionCode ?? r.outcome
  }
  console.log('Outcomes', await Promise.all(ops.map(outcome)))
} finally {
  await Promise.all(peers.map(peer => peer.close()))
}
