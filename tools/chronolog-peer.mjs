#!/usr/bin/env node
// Hostless public and private logs between devices. Each device keeps its own SQLite file and syncs directly over Iroh.
// A device that runs `serve` (or `follow`) holds the device open and answers local commands over a control socket,
// so `write`, `read`, `admit`, `remove`, `rotate` and `sync` from another terminal go through it. Rendezvous can use
// the BitTorrent mainline DHT. See docs/HOSTLESS.md.
import { Buffer } from 'node:buffer'
import console from 'node:console'
import { existsSync } from 'node:fs'
import { readFile, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { clearTimeout, setTimeout } from 'node:timers'
import { setTimeout as delay } from 'node:timers/promises'
import { TextDecoder, TextEncoder } from 'node:util'
import { createApplicationSession, createLogGenesis } from '@chronolog/peer-session'
import {
  connectNativeIpc, ensurePrivateDirectory, openExclusiveSqliteFence, openNativeDevice, startNativeIpcServer,
} from '@chronolog/peer-session/native'
import { acceptIrohPeer, dialIrohPeer, IROH_ALPN } from '@chronolog/peer-session/iroh'
import { DHT_REPUBLISH_MS, findTickets, openDht, publishTicket } from './chronolog-peer-dht.mjs'

// The built-in notes application: one topic holding the notes in log order.
const NOTES_SOURCE = `export default {
  reduce(state, tx) {
    if (typeof tx.payload !== 'string' || tx.payload.length === 0 || tx.payload.length > 4096) return { ok: false, code: 'note_invalid' };
    return { ok: true, state: [...state, tx.payload] };
  },
  query(state) { return state; }
}`

const APPLICATION = {
  imports: { 'app/notes': NOTES_SOURCE },
  topics: { notes: { module: 'app/notes', initialState: [] } },
}

const DIAL_TIMEOUT_MS = 60_000
const ONLINE_TIMEOUT_MS = 30_000
const REDIAL_MAX_MS = 30_000
const DHT_RETRY_MS = 60_000

// `@number0/iroh` is native (Tier 2) and loads only for the networking commands, so the others run on any platform.
let iroh = null

async function loadIroh() {
  try {
    iroh ??= await import('@number0/iroh')
  } catch (error) {
    throw new UsageError(`serve, follow and sync need @number0/iroh, which did not load on ${process.platform}-${process.arch} (${error.message}). It ships prebuilt binaries for Linux, macOS on arm64, Windows and Android. The other commands work without it.`)
  }
  return iroh
}

const b64 = value => Buffer.from(value).toString('base64')
const unb64 = value => new Uint8Array(Buffer.from(value, 'base64'))
const HEX = /^[0-9a-f]+$/u

/** A failure the user can act on. Printed without a stack. */
class UsageError extends Error {}

// ---------------------------------------------------------------- files and devices

const files = {
  device: dir => join(dir, 'device.sqlite'),
  member: dir => join(dir, 'member.json'),
  log: dir => join(dir, 'log.json'),
  join: dir => join(dir, 'join.json'),
  endpointKey: dir => join(dir, 'endpoint.key'),
  control: dir => join(dir, 'control.sock'),
  lock: dir => join(dir, 'peer.lock'),
}

async function readJson(file, what) {
  let text
  try {
    text = await readFile(file, 'utf8')
  } catch (error) {
    if (error.code === 'ENOENT') throw new UsageError(`${file} does not exist (expected ${what})`)
    throw error
  }
  try {
    return JSON.parse(text)
  } catch {
    throw new UsageError(`${file} is not valid JSON (expected ${what})`)
  }
}

async function writeJson(file, value) {
  await writeFile(file, `${JSON.stringify(value, null, 2)}\n`)
}

/** Open the device of an initialized directory. Every directory is kept private (0700): it holds the device's signing key. */
async function openDevice(dir, { create = false } = {}) {
  if (!create && !existsSync(files.device(dir))) {
    throw new UsageError(`${dir} has no device. Run \`chronolog-peer init ${dir}\` first.`)
  }
  ensurePrivateDirectory(dir)
  try {
    return await openNativeDevice({ path: files.device(dir), ...(create ? { create: true } : {}) })
  } catch (error) {
    if (error?.code === 'BYTES_STORE_IN_USE') {
      throw new UsageError(`${files.device(dir)} is in use by another chronolog-peer process that has no control socket. Wait for it to finish, or stop it.`)
    }
    throw error
  }
}

async function readMember(file) {
  const member = await readJson(file, 'a member file written by `init`')
  if (typeof member?.publicKey !== 'string' || !HEX.test(member.publicKey) || typeof member.wrapKey !== 'string' || !HEX.test(member.wrapKey)) {
    throw new UsageError(`${file} is not a member file (written by \`init\`)`)
  }
  return { publicKey: member.publicKey, wrapKey: member.wrapKey }
}

async function readLog(dir) {
  if (!existsSync(files.log(dir))) throw new UsageError(`${dir} holds no log. Run \`create\` or \`join\` first.`)
  return readJson(files.log(dir), 'the log record written by `create` or `join`')
}

async function openLogSession(dir, device) {
  const { logId } = await readLog(dir)
  // Epoch keys live in the device's key store, so a reopen needs nothing but the log ID.
  return createApplicationSession({ device, logId })
}

/** The current epoch of a private log's key, or null on a public log. */
const currentEpoch = session => session.genesis.privateLog ? session.currentEpoch() : null

/** Why this device cannot read or write the log's notes yet, or null when it can. */
function accessGap(session) {
  if (!session.isReader(session.identity.publicKey)) return 'This device is not a reader of the log: it has not been admitted, or has not synced since its admission.'
  // `create` rotates a private log's key at once, so no epoch means this device has not synced yet.
  if (session.genesis.privateLog && (session.currentEpoch() < 0 || session.status.keyState !== 'ready')) return 'This device holds no key for the log yet. Sync with a member first.'
  return null
}

const short = publicKey => `${publicKey.slice(0, 16)}…`

/** Throw unless a submitted operation was accepted. */
async function accepted(operation, what) {
  const result = await operation.materialized()
  if (result.outcome !== 'accepted') throw new UsageError(`${what} rejected: ${result.rejectionCode ?? result.outcome}`)
  return operation
}

// ---------------------------------------------------------------- operations shared by one-shot commands and the control socket

/**
 * Operations a running peer answers on its control socket. `host` is the running peer's networking state; it is
 * absent when an operation runs directly against the device, where `sync` has its own command path.
 */
const OPERATIONS = {
  async write(session, { text }) {
    if (typeof text !== 'string' || text.length === 0) throw new UsageError('write needs some text')
    const gap = session.genesis.privateLog ? accessGap(session) : null
    if (gap) throw new UsageError(gap)
    const operation = await accepted(await session.submit({ updates: [{ topic: 'notes', input: text }] }), 'write')
    return { id: operation.id }
  },
  async read(session) {
    const { value } = await session.query('notes', null)
    return { notes: value, warning: accessGap(session) }
  },
  async admit(session, { member, roles = {} }) {
    await accepted(await session.admitMember({
      publicKey: member.publicKey,
      wrapKey: member.wrapKey,
      reader: true,
      writer: roles.writer !== false,
      administrator: roles.administrator === true,
    }), 'admit')
    return { publicKey: member.publicKey }
  },
  async remove(session, { member }) {
    if (!session.isMember(member.publicKey)) throw new UsageError(`${short(member.publicKey)} is not a member of this log`)
    // On a private log this rotates the key epoch in the same operation, so the removed device gets no new key.
    await accepted(await session.removeMember(member.publicKey), 'remove')
    return { publicKey: member.publicKey, epoch: currentEpoch(session) }
  },
  async rotate(session) {
    if (!session.genesis.privateLog) throw new UsageError('rotate applies to private logs only')
    await accepted((await session.rotateEpoch()).operation, 'rotate')
    return { epoch: currentEpoch(session) }
  },
  async sync(session, args, host) {
    if (!host) throw new Error('sync runs through a running peer or its own command path')
    // A client-supplied bootstrap list means "use this DHT"; otherwise reuse the peer's own DHT client if it has one.
    const bootstrap = args.dhtBootstrap?.length > 0 ? args.dhtBootstrap : null
    await syncOnce({
      session,
      endpoint: host.endpoint,
      ticket: args.ticket,
      logId: host.logId,
      dht: bootstrap ? null : host.dht(),
      dhtBootstrap: bootstrap ?? host.dhtBootstrap,
    })
    return { synced: true }
  },
}

/** Run one operation against the directory: through a running peer's control socket if one answers, else directly. */
async function runOperation(dir, name, args) {
  const remote = await viaControl(dir, { op: name, args })
  if (remote) {
    if (remote.error) throw new UsageError(remote.error)
    return remote.result
  }
  const device = await openDevice(dir)
  try {
    const session = await openLogSession(dir, device)
    try {
      return await OPERATIONS[name](session, args)
    } finally {
      await session.close()
    }
  } finally {
    await device.close()
  }
}

const encodeJson = value => new TextEncoder().encode(JSON.stringify(value))
const decodeJson = frame => JSON.parse(new TextDecoder().decode(frame))

/** Send one request to a running peer. Resolves to null when no peer is running (no socket, or a stale one). */
async function viaControl(dir, request) {
  let connection
  try {
    connection = await connectNativeIpc(files.control(dir))
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ECONNREFUSED') return null
    throw new UsageError(`cannot reach the running peer at ${files.control(dir)}: ${error.message}`)
  }
  return new Promise((resolveReply, reject) => {
    connection.onFrame(frame => {
      try { resolveReply(decodeJson(frame)) } catch { reject(new Error('the running peer sent a malformed reply')) }
      connection.close()
    })
    connection.onClose(() => reject(new Error('the running peer closed the control connection without replying')))
    connection.send(encodeJson(request))
  })
}

// ---------------------------------------------------------------- one-shot commands

async function init(dir) {
  const device = await openDevice(dir, { create: true })
  try {
    await writeJson(files.member(dir), { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey })
    console.log(`Device ${short(device.identity.publicKey)}`)
    console.log(`Member file: ${files.member(dir)}`)
  } finally {
    await device.close()
  }
}

async function refuseSecondLog(dir) {
  if (existsSync(files.log(dir))) {
    const { logId } = await readLog(dir)
    throw new UsageError(`${dir} already holds log ${logId}. Use a new directory for another log.`)
  }
}

async function create(dir, memberFiles, { isPrivate }) {
  await refuseSecondLog(dir)
  const members = await Promise.all(memberFiles.map(readMember))
  const device = await openDevice(dir)
  try {
    const creator = { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true }
    const log = await createLogGenesis({
      ...APPLICATION,
      privateLog: isPrivate,
      creator,
      members: members.filter(member => member.publicKey !== creator.publicKey).map(member => ({ ...member, reader: true, writer: true })),
    })
    const session = await createApplicationSession({
      device, genesis: log.genesisBytes, casNodes: log.casNodes, ...(log.epoch0Key ? { epochKeys: new Map([[0, log.epoch0Key]]) } : {}),
    })
    try {
      // Genesis carries no key lockboxes. One rotation seals the first epoch's key to every genesis member.
      if (isPrivate) await accepted((await session.rotateEpoch()).operation, 'the first key rotation')
    } finally {
      await session.close()
    }
    await writeJson(files.log(dir), { logId: log.logId, private: isPrivate })
    await writeJson(files.join(dir), {
      logId: log.logId,
      private: isPrivate,
      genesis: b64(log.genesisBytes),
      casNodes: log.casNodes.map(node => ({ hash: node.hash, partition: node.partition, bytes: b64(node.bytes) })),
    })
    console.log(`Log ${log.logId}${isPrivate ? ' (private)' : ''}`)
    console.log(`Join bundle: ${files.join(dir)}`)
  } finally {
    await device.close()
  }
}

async function joinLog(dir, bundleFile) {
  const bundle = await readJson(bundleFile, 'a join bundle written by `create`')
  if (typeof bundle?.genesis !== 'string' || !Array.isArray(bundle.casNodes)) throw new UsageError(`${bundleFile} is not a join bundle (written by \`create\`)`)
  if (existsSync(files.log(dir))) {
    const { logId } = await readLog(dir)
    if (logId === bundle.logId) return console.log(`${dir} already joined ${logId}.`)
    await refuseSecondLog(dir)
  }
  const device = await openDevice(dir)
  try {
    const session = await createApplicationSession({
      device,
      genesis: unb64(bundle.genesis),
      casNodes: bundle.casNodes.map(node => ({ hash: node.hash, partition: node.partition, bytes: unb64(node.bytes) })),
    })
    // The log ID is the genesis hash, so take it from the session rather than from the bundle's label.
    const { logId } = session
    const isPrivate = session.genesis.privateLog === true
    await session.close()
    await writeJson(files.log(dir), { logId, private: isPrivate })
    console.log(`Joined ${logId}${isPrivate ? ' (private)' : ''}. Sync with a peer, then read.`)
  } finally {
    await device.close()
  }
}

// ---------------------------------------------------------------- networking

/** The endpoint's secret key, kept in the directory so the ticket and endpoint ID stay the same across restarts. */
async function endpointSecret(dir) {
  const file = files.endpointKey(dir)
  if (existsSync(file)) return Array.from(Buffer.from((await readFile(file, 'utf8')).trim(), 'hex'))
  const bytes = iroh.SecretKey.generate().toBytes()
  await writeFile(file, `${Buffer.from(bytes).toString('hex')}\n`, { mode: 0o600 })
  return bytes
}

/** Build an endpoint. Default is Iroh's N0 preset (discovery and public relays). --local binds loopback only. */
async function bindEndpoint(dir, { local, relay, port }) {
  const builder = iroh.Endpoint.builder()
  if (local) builder.applyMinimal()
  else builder.applyN0()
  builder.secretKey(await endpointSecret(dir))
  if (local || port !== undefined) builder.bindAddr(`${local ? '127.0.0.1' : '0.0.0.0'}:${port ?? 0}`)
  if (relay) builder.relayMode(iroh.RelayMode.customFromUrls([relay]))
  builder.alpns([Array.from(new TextEncoder().encode(IROH_ALPN))])
  const endpoint = await builder.bind()
  // The loopback preset has no home relay, so `online()` would never finish without --relay.
  if (!local || relay) {
    try {
      await withTimeout(endpoint.online(), ONLINE_TIMEOUT_MS, 'online')
    } catch (error) {
      await endpoint.close()
      if (error.message !== 'online timed out') throw error
      throw new UsageError(`could not reach ${relay ?? 'the Iroh relays'} within ${ONLINE_TIMEOUT_MS / 1000}s. Check the network, pass --relay <url>, or use --local between processes on one machine.`)
    }
  }
  return endpoint
}

function withTimeout(promise, ms, label) {
  let timer
  const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${label} timed out`)), ms) })
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer))
}

function parseTicket(ticket) {
  try {
    return iroh.EndpointTicket.fromString(ticket).endpointAddr()
  } catch {
    throw new UsageError(`not an endpoint ticket: ${ticket.length > 40 ? `${ticket.slice(0, 40)}…` : ticket}`)
  }
}

/** Try each ticket in turn. Resolves to the first live connection, or throws if none connects. */
async function dialFirst(endpoint, tickets) {
  if (tickets.length === 0) throw new UsageError('no peer found: the DHT holds no ticket for this log. Is a peer running `serve --dht`?')
  let lastError
  for (const ticket of tickets) {
    try {
      return await withTimeout(dialIrohPeer(endpoint, parseTicket(ticket)), DIAL_TIMEOUT_MS, 'dial')
    } catch (error) {
      lastError = error
    }
  }
  throw new UsageError(`no peer reachable (${tickets.length} tried): ${lastError?.message ?? lastError}`)
}

/** Explain a failed link in terms of membership when that is the cause: peers close links to non-members. */
function linkFailure(session, error) {
  if (session.isMember(session.identity.publicKey)) return error
  return new UsageError('the peer closed the link: this device is not a member of the log. An administrator admits it with `admit <dir> <member.json>`; then sync again.')
}

const dhtError = error => console.error(`DHT: ${error.message}`)

async function ticketsForLog(dht, logId, endpointId) {
  const found = await findTickets(dht, { logId })
  return found.filter(record => record.endpointId !== endpointId).map(record => record.ticket)
}

/** The tickets to dial: the given one, or the ones the DHT holds for the log. Pass an open `dht` to reuse it. */
async function ticketsToDial({ ticket, logId, endpoint, dht, dhtBootstrap }) {
  if (ticket) return [ticket]
  const lookup = dht ?? await openDht({ bootstrap: dhtBootstrap, onError: dhtError })
  try {
    return await ticketsForLog(lookup, logId, endpoint.id().toString())
  } finally {
    if (!dht) lookup.destroy()
  }
}

/** Dial one ticket, or the tickets the DHT holds for the log, synchronize once and close the link. */
async function syncOnce({ session, endpoint, ticket, logId, dht, dhtBootstrap }) {
  const connection = await dialFirst(endpoint, await ticketsToDial({ ticket, logId, endpoint, dht, dhtBootstrap }))
  try {
    const link = await session.connectPeer({ connection })
    try {
      await link.synchronize()
    } finally {
      await link.close()
    }
  } catch (error) {
    throw linkFailure(session, error)
  }
}

/** Synchronize over one connection and keep it open until either side closes it. */
async function holdLink(session, connection, label) {
  const link = await session.connectPeer({ connection })
  try {
    await link.synchronize()
    console.log(`${label}: synchronized`)
    await link.completion
  } finally {
    await link.close()
    console.log(`${label}: disconnected`)
  }
}

/** Print notes as they arrive from any peer. Notes are printed JSON-encoded, so a peer cannot send terminal escapes. */
async function printArrivingNotes(session) {
  let printed = (await session.query('notes', null)).value
  let running = null
  let again = false
  const refresh = async () => {
    const notes = (await session.query('notes', null)).value
    const seen = new Map()
    for (const note of printed) seen.set(note, (seen.get(note) ?? 0) + 1)
    for (const note of notes) {
      const count = seen.get(note) ?? 0
      if (count > 0) seen.set(note, count - 1)
      else console.log(`note: ${JSON.stringify(note)}`)
    }
    printed = notes
  }
  return session.onChange(() => {
    if (running) { again = true; return }
    running = (async () => {
      do {
        again = false
        await refresh().catch(error => console.error(`notes: ${error.message}`))
      } while (again)
      running = null
    })()
  })
}

// ---------------------------------------------------------------- long-running peer

/**
 * Hold the device open. Accept incoming syncs, optionally follow a peer (redialing when the link drops), optionally
 * publish to the DHT, answer the control socket, and print notes as they arrive.
 */
async function runPeer(dir, options) {
  // The fence fails fast when another peer already runs for this directory, and lets us replace a stale socket.
  ensurePrivateDirectory(dir)
  let fence
  try {
    fence = openExclusiveSqliteFence(files.lock(dir))
  } catch (error) {
    if (error.code === 'OWNER_BUSY') throw new UsageError(`a peer is already running for ${dir}. Its control socket answers write, read, admit, remove, rotate and sync.`)
    throw error
  }
  const device = await openDevice(dir)
  const session = await openLogSession(dir, device)
  const { logId } = await readLog(dir)
  const endpoint = await bindEndpoint(dir, options)
  const ticket = iroh.EndpointTicket.fromAddr(endpoint.addr()).toString()
  const endpointId = endpoint.id().toString()
  let stopping = false
  let dht = null
  let republish = null
  let control = null

  const stop = async () => {
    if (stopping) return
    stopping = true
    clearTimeout(republish)
    // A control request or link in flight must not hold the process open: give cleanup ten seconds, then exit.
    await withTimeout((async () => {
      await control?.close()
      dht?.destroy()
      await endpoint.close()
      await session.close()
      await device.close()
    })(), 10_000, 'shutdown').catch(error => console.error(`stop: ${error.message}`))
    fence.close()
    process.exit(0)
  }
  process.on('SIGINT', stop)
  process.on('SIGTERM', stop)

  // Control socket: one length-prefixed JSON request per connection, one reply. The socket is 0600 in a 0700 directory.
  const host = { endpoint, logId, dhtBootstrap: options.dhtBootstrap, dht: () => dht }
  control = await startNativeIpcServer({
    socketPath: files.control(dir),
    fence,
    onConnection: connection => {
      let answered = false
      connection.onFrame(async frame => {
        if (answered) return connection.close()
        answered = true
        let reply
        try {
          const request = decodeJson(frame)
          if (!Object.hasOwn(OPERATIONS, request?.op)) throw new Error(`unknown operation ${request?.op}`)
          reply = { result: await OPERATIONS[request.op](session, request.args ?? {}, host) }
        } catch (error) {
          reply = { error: error.message }
        }
        // The client closes the connection once it has read the reply.
        try {
          connection.send(encodeJson(reply))
        } catch (error) {
          connection.send(encodeJson({ error: `the reply could not be sent: ${error.message}` }))
        }
      })
    },
  })

  void (async () => {
    for (;;) {
      try {
        const connection = await acceptIrohPeer(endpoint)
        holdLink(session, connection, 'incoming').catch(error => {
          console.error(error.message === 'PEER_MEMBER_REQUIRED'
            ? 'incoming: refused a device that is not a member of this log (PEER_MEMBER_REQUIRED)'
            : `incoming: ${error.message}`)
        })
      } catch (error) {
        if (stopping || error.message === 'IROH_ENDPOINT_CLOSED') break
        console.error(`accept: ${error.message}`)
        await delay(1000)
      }
    }
  })()

  if (options.dht || (options.follow && !options.follow.ticket)) dht = await openDht({ bootstrap: options.dhtBootstrap, onError: dhtError })

  if (options.dht) {
    // Republish hourly; retry sooner while no DHT node has stored the record.
    const publish = async () => {
      let next = DHT_REPUBLISH_MS
      try {
        const stored = await publishTicket(dht, { logId, endpointId, ticket })
        console.log(`DHT: published ticket to ${stored} node(s)`)
        if (stored === 0) next = DHT_RETRY_MS
      } catch (error) {
        console.error(`DHT publish: ${error.message}`)
        next = DHT_RETRY_MS
      }
      if (!stopping) republish = setTimeout(publish, next)
    }
    await publish()
  }

  console.log(`Log ${logId}`)
  console.log(`Ticket: ${ticket}`)
  if (options.ticketFile) await writeFile(resolve(options.ticketFile), `${ticket}\n`)
  console.log(`Listening. Control socket: ${files.control(dir)}. Ctrl+C to stop.`)
  await printArrivingNotes(session)

  if (options.follow) {
    // Follow: hold a link to the peer, and redial with backoff whenever it drops or cannot be reached.
    let wait = 1000
    while (!stopping) {
      try {
        const connection = await dialFirst(endpoint, await ticketsToDial({ ticket: options.follow.ticket, logId, endpoint, dht }))
        wait = 1000
        await holdLink(session, connection, 'followed')
      } catch (error) {
        if (stopping) break
        console.error(`follow: ${linkFailure(session, error).message}. Retrying in ${wait / 1000}s.`)
        await delay(wait)
        wait = Math.min(wait * 2, REDIAL_MAX_MS)
        continue
      }
      await delay(1000)
    }
  }
}

/**
 * One-shot sync. If a peer is running for this directory, it does the dial through its control socket and its
 * own endpoint (so --local, --relay and --port are ignored). Otherwise this process opens the device and dials.
 */
async function sync(dir, { ticket, local, relay, port, dhtBootstrap }) {
  if (ticket) parseTicket(ticket)
  const remote = await viaControl(dir, { op: 'sync', args: { ticket, dhtBootstrap: dhtBootstrap ?? [] } })
  if (remote) {
    if (remote.error) throw new UsageError(remote.error)
    if (local || relay || port !== undefined) console.log('Note: --local, --relay and --port are ignored. The running peer\'s endpoint was used.')
    console.log('Synchronized (through the running peer).')
    return
  }
  const device = await openDevice(dir)
  try {
    const session = await openLogSession(dir, device)
    try {
      const endpoint = await bindEndpoint(dir, { local, relay, port })
      try {
        await syncOnce({ session, endpoint, ticket, logId: (await readLog(dir)).logId, dhtBootstrap })
        console.log('Synchronized.')
      } finally {
        await endpoint.close()
      }
    } finally {
      await session.close()
    }
  } finally {
    await device.close()
  }
}

// ---------------------------------------------------------------- command line

const USAGE = `Usage:
  chronolog-peer init <dir>
  chronolog-peer create <dir> --member <member.json> [--member ...] [--private]
  chronolog-peer join <dir> <join.json>
  chronolog-peer admit <dir> <member.json> [--reader-only] [--administrator]
  chronolog-peer remove <dir> <member.json>
  chronolog-peer rotate <dir>
  chronolog-peer write <dir> <text>
  chronolog-peer read <dir>
  chronolog-peer serve <dir> [--ticket-file <file>] [--dht]
  chronolog-peer follow <dir> [<ticket>] [--dht]
  chronolog-peer sync <dir> [<ticket>]

Networking options (serve, follow, sync):
  --local                 Bind loopback only (no discovery, no relay).
  --relay <url>           Use a self-hosted Iroh relay.
  --port <n>              Bind this UDP port instead of a random one.
  --dht                   Publish this peer's ticket to the BitTorrent mainline DHT under the log ID.
  --dht-bootstrap h:p     Use a private DHT bootstrap node (repeatable). Default: public mainline routers.

Without a ticket, follow and sync look the log up in the DHT.
serve and follow hold the device open and answer write, read, admit, remove, rotate and sync from other terminals.`

const VALUE_FLAGS = { '--member': 'member', '--ticket-file': 'ticketFile', '--relay': 'relay', '--dht-bootstrap': 'dhtBootstrap', '--port': 'port' }
const BOOLEAN_FLAGS = { '--private': 'isPrivate', '--reader-only': 'readerOnly', '--administrator': 'administrator', '--local': 'local', '--dht': 'dht' }

function parse(argv) {
  const flags = { member: [], dhtBootstrap: [] }
  const positional = []
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]
    // After `--`, everything is positional, so a note can start with dashes.
    if (token === '--') {
      positional.push(...argv.slice(i + 1))
      break
    }
    if (Object.hasOwn(VALUE_FLAGS, token)) {
      const value = argv[++i]
      if (value === undefined || value.startsWith('--')) throw new UsageError(`${token} needs a value`)
      const name = VALUE_FLAGS[token]
      if (name === 'member') flags.member.push(value)
      else if (name === 'dhtBootstrap') flags.dhtBootstrap.push(parseHostPort(value))
      else if (name === 'port') flags.port = parsePort(value, token)
      else flags[name] = value
    } else if (Object.hasOwn(BOOLEAN_FLAGS, token)) {
      flags[BOOLEAN_FLAGS[token]] = true
    } else if (token.startsWith('--')) {
      throw new UsageError(`unknown option ${token}`)
    } else {
      positional.push(token)
    }
  }
  return { flags, positional }
}

function parsePort(value, flag) {
  const port = Number(value)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new UsageError(`${flag} expects a port from 1 to 65535, got ${value}`)
  return port
}

function parseHostPort(value) {
  const index = value.lastIndexOf(':')
  if (index <= 0) throw new UsageError(`--dht-bootstrap expects host:port, got ${value}`)
  return { host: value.slice(0, index), port: parsePort(value.slice(index + 1), '--dht-bootstrap') }
}

/** Check the positional arguments of a command: `count` required, then up to `optional` more. */
function expect(command, args, count, optional = 0) {
  if (args.length < count || args.length > count + optional) {
    const line = USAGE.split('\n').find(text => text.trim().startsWith(`chronolog-peer ${command} `))
    throw new UsageError(`usage: ${line?.trim() ?? command}`)
  }
}

async function main() {
  const { flags, positional } = parse(process.argv.slice(2))
  const [command, ...args] = positional
  const dhtBootstrap = flags.dhtBootstrap.length > 0 ? flags.dhtBootstrap : undefined
  const network = { local: flags.local === true, relay: flags.relay, port: flags.port, dhtBootstrap }
  if (command === 'serve' || command === 'follow' || command === 'sync') await loadIroh()
  switch (command) {
    case 'init':
      expect(command, args, 1)
      return init(args[0])
    case 'create':
      expect(command, args, 1)
      if (flags.member.length === 0) throw new UsageError('create needs at least one --member <member.json>')
      return create(args[0], flags.member, { isPrivate: flags.isPrivate === true })
    case 'join':
      expect(command, args, 2)
      return joinLog(args[0], args[1])
    case 'admit': {
      expect(command, args, 2)
      const roles = { writer: !flags.readerOnly, administrator: flags.administrator === true }
      const { publicKey } = await runOperation(args[0], 'admit', { member: await readMember(args[1]), roles })
      return console.log(`Admitted ${short(publicKey)} as ${[roles.writer ? 'reader and writer' : 'reader', ...(roles.administrator ? ['administrator'] : [])].join(', ')}`)
    }
    case 'remove': {
      expect(command, args, 2)
      const { publicKey, epoch } = await runOperation(args[0], 'remove', { member: await readMember(args[1]) })
      return console.log(`Removed ${short(publicKey)}${epoch === null ? '' : `. The log key rotated to epoch ${epoch}.`}`)
    }
    case 'rotate': {
      expect(command, args, 1)
      const { epoch } = await runOperation(args[0], 'rotate', {})
      return console.log(`Rotated to key epoch ${epoch}`)
    }
    case 'write': {
      if (args.length < 2) expect(command, args, 2)
      const result = await runOperation(args[0], 'write', { text: args.slice(1).join(' ') })
      return console.log(`Accepted ${result.id}`)
    }
    case 'read': {
      expect(command, args, 1)
      const { notes, warning } = await runOperation(args[0], 'read', {})
      if (warning) console.error(warning)
      return console.log(JSON.stringify(notes, null, 2))
    }
    case 'serve':
      expect(command, args, 1)
      return runPeer(args[0], { ...network, ticketFile: flags.ticketFile, dht: flags.dht === true })
    case 'follow':
      expect(command, args, 1, 1)
      if (args[1]) parseTicket(args[1])
      return runPeer(args[0], { ...network, dht: flags.dht === true, follow: { ticket: args[1] } })
    case 'sync':
      expect(command, args, 1, 1)
      return sync(args[0], { ...network, ticket: args[1] })
    case undefined:
    case 'help':
      return console.log(USAGE)
    default:
      throw new UsageError(`unknown command ${command}. Run \`chronolog-peer help\` for the commands.`)
  }
}

try {
  await main()
} catch (error) {
  console.error(`chronolog-peer: ${error?.message ?? error}`)
  process.exit(1)
}
