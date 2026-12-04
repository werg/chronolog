import assert from 'node:assert/strict'
import { fork } from 'node:child_process'
import console from 'node:console'
import { on, once } from 'node:events'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import process from 'node:process'
import { createInterface } from 'node:readline/promises'
import { fileURLToPath } from 'node:url'
import { createApplicationSession, createLogGenesis } from '@chronolog/peer-session'
import { openNativeDevice } from '@chronolog/peer-session/native'
import { initializeSeats, reserveSeat, seatHolder, seatTopics } from './seat-log.mjs'
import { inspectReservation } from './inspect-reservation.mjs'
import { connect, endpointTicket, localEndpoint } from './iroh-pair.mjs'

const relay = process.env.CHRONOLOG_IROH_RELAY
const bobDials = process.argv.includes('--bob-dials')
const winner = process.argv.includes('--bob-first') ? 'Bob' : 'Alice'

function membership(device) {
  return { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true }
}

async function reserve(session, name) {
  const operation = await reserveSeat(session, name, name === winner ? 10n : 20n)
  const receipt = await session.inspectOperation(operation.id)
  assert.equal(receipt.materialized.outcome, 'accepted')
  assert.equal(await seatHolder(session), name)
  console.log(name, 'offline: accepted', operation.id)
  return operation.id
}

// SQL records the winning op_id() as application data. The generic inspection API
// supplies the signed order fields and outcome for each id, including the loser.
async function inspect(session, name, id) {
  const diagnostic = await inspectReservation(session, id)
  const { seat, operation, winningOperation } = diagnostic
  assert.equal(seat.holder, winner)
  assert.equal(winningOperation.outcome, 'accepted')
  assert.equal(operation.outcome, name === winner ? 'accepted' : 'rejected')
  if (name !== winner) {
    assert.equal(operation.reason, 'already_reserved')
    assert.ok(BigInt(winningOperation.order[0]) < BigInt(operation.order[0]))
  } else assert.equal(seat.reservation, id)
  if (process.argv.includes('--json')) console.log(JSON.stringify({ peer: name, beforeSync: 'accepted', ...diagnostic }))
  else console.log(`${name} after sync: ${operation.reason ?? operation.outcome}. Seat held by ${seat.holder} through ${seat.reservation} at time ${winningOperation.order[0]}.`)
  return session.partitionRoots()
}

function inbox(source, terminal) {
  const messages = on(source, 'message', { close: [terminal] })
  return async () => {
    const { done, value } = await messages.next()
    if (done) throw new Error('Other demo process exited')
    return value[0]
  }
}

async function bob(path, resume) {
  const receive = inbox(process, 'disconnect')
  const device = await openNativeDevice({ path, ...(resume ? {} : { create: true }) })
  let session, endpoint
  try {
    process.send(membership(device))
    const input = await receive()
    if (!resume) {
      session = await createApplicationSession({ device, genesis: input.genesis, casNodes: input.casNodes })
      await session.mergeFacts(input.schema)
      process.send(await reserve(session, 'Bob'))
      return
    }
    session = await createApplicationSession({ device, logId: input.logId })
    assert.equal(await seatHolder(session), 'Bob')
    assert.equal((await session.inspectOperation(input.id)).materialized.outcome, 'accepted')
    console.log('Bob reopened offline: same signed reservation', input.id)
    endpoint = await localEndpoint(relay)
    process.send(endpointTicket(endpoint, relay))
    const ticket = await receive()
    const link = await connect(endpoint, session, bobDials ? ticket : null)
    await link.synchronize()
    process.send(await inspect(session, 'Bob', input.id))
    await receive()
  } finally {
    await session?.close()
    await endpoint?.close()
    await device.close()
    process.disconnect()
  }
}

function startBob(path, phase) {
  const child = fork(fileURLToPath(import.meta.url), [...process.argv.slice(2), '--peer', path, phase], { serialization: 'advanced' })
  return { child, receive: inbox(child, 'exit'), exited: once(child, 'exit') }
}

async function alice(directory) {
  const device = await openNativeDevice({ path: join(directory, 'alice.sqlite'), create: true })
  const path = join(directory, 'bob.sqlite')
  let peer = startBob(path, 'create'), session, endpoint
  try {
    const bobMember = await peer.receive()
    const log = await createLogGenesis({ creator: { ...membership(device), administrator: true },
      members: [bobMember], privateLog: false, topics: seatTopics })
    session = await createApplicationSession({ device, genesis: log.genesisBytes, casNodes: log.casNodes })
    await initializeSeats(session)
    peer.child.send({ genesis: log.genesisBytes, casNodes: log.casNodes, schema: await session.exportFacts() })
    const aliceId = await reserve(session, 'Alice')
    const bobId = await peer.receive()
    assert.equal((await peer.exited)[0], 0)
    peer = startBob(path, 'resume')
    assert.deepEqual(await peer.receive(), bobMember)
    peer.child.send({ logId: session.logId, id: bobId })
    const ticket = await peer.receive()
    if (process.argv.includes('--interactive')) {
      const prompt = createInterface({ input: process.stdin, output: process.stdout })
      try { await prompt.question('Bob has reopened offline. Press Enter to reconnect. ') }
      finally { prompt.close() }
    }
    endpoint = await localEndpoint(relay)
    peer.child.send(endpointTicket(endpoint, relay))
    const link = await connect(endpoint, session, bobDials ? null : ticket)
    await link.synchronize()
    const roots = await inspect(session, 'Alice', aliceId)
    assert.deepEqual(roots, await peer.receive())
    console.log('Matching partition roots:', roots)
    if (process.argv.includes('--keep'))
      console.log('Inspect Bob’s receipt:', JSON.stringify([path, session.logId, bobId]))
    peer.child.send('done')
    assert.equal((await peer.exited)[0], 0)
  } finally {
    if (peer.child.exitCode === null && peer.child.signalCode === null) {
      peer.child.kill()
      await peer.exited
    }
    await session?.close()
    await endpoint?.close()
    await device.close()
  }
}

if (process.send && process.argv.includes('--peer')) {
  const index = process.argv.indexOf('--peer')
  await bob(process.argv[index + 1], process.argv[index + 2] === 'resume')
} else {
  const directory = await mkdtemp(join(tmpdir(), 'chronolog-reservations-'))
  try { await alice(directory) } finally {
    if (process.argv.includes('--keep')) console.log('Retained demo devices:', directory)
    else await rm(directory, { recursive: true, force: true })
  }
}
