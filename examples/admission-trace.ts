import assert from 'node:assert/strict'
import console from 'node:console'
import { LogService, notaryPolicy } from '@chronolog/peer-session'
import { deliver, openLocalLog } from './local-log.ts'
import { initializeSeats, reserveSeat, seatHolder, seatTopics } from './seat-log.ts'

// A controlled clock makes the service close the window only when we ask it to.
let clock = 1_000
const now = () => clock
const host = new LogService({ now, autoVote: false })
const finality = notaryPolicy(host.info().voterId, { quietMs: 10, intervalMs: 0 })
const peers = await openLocalLog({ topics: seatTopics, host, now, finality }, 3)
const [alice, bob, reader] = peers
assert(alice && bob && reader)
try {
  clock += 100
  const schema = await initializeSeats(alice, clock)
  await deliver(alice, bob, schema)
  await deliver(alice, reader, schema)
  const earlier = await reserveSeat(bob, 'Bob', clock + 10)
  const later = await reserveSeat(alice, 'Alice', clock + 20)
  await deliver(alice, reader, later)
  assert.equal(await seatHolder(reader), 'Alice')
  await deliver(bob, reader, earlier)
  assert.equal(await seatHolder(reader), 'Bob')
  console.log('open', JSON.stringify({ holder: await seatHolder(reader), bobId: earlier.id }))

  // The host has only Alice's facts when it signs. The reader now learns that Bob was late.
  clock += 20
  alice.setOnline(true)
  await alice.sync()
  await host.vote(alice.logId)
  clock += 100
  await host.vote(alice.logId)
  reader.setOnline(true)
  await reader.sync()
  assert.equal(reader.session.factStatus('app', later.id), 'final')
  const status = reader.session.factStatus('app', earlier.id)
  assert.equal(status, 'refused')
  assert.equal(await seatHolder(reader), 'Alice')
  console.log('final', JSON.stringify({ holder: await seatHolder(reader), bobId: earlier.id, status }))
} finally {
  await Promise.all(peers.map(peer => peer.close()))
}
