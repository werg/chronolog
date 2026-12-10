// Log-ID rendezvous on the BitTorrent mainline DHT (BEP44 mutable items, pure JS + node:crypto ed25519).
// A log has SLOTS signing keys derived from its log ID. A serving peer publishes its Iroh ticket into one slot
// (chosen by its endpoint ID). A joiner reads every slot and gets the tickets. Anyone who knows the log ID can
// read and overwrite these records. Records only point at an endpoint. Sync still verifies every fact.
import { createHash, createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from 'node:crypto'
import { Buffer } from 'node:buffer'
import { clearTimeout, setTimeout } from 'node:timers'
import DHT from 'bittorrent-dht'

export const DHT_SLOTS = 8
export const DHT_RECORD_VERSION = 1
// BEP44 values must stay under 1000 bytes. Iroh tickets are a few hundred bytes, so a single ticket fits.
const MAX_VALUE_BYTES = 900
// Mainline nodes discard values after about two hours. Republish hourly while serving.
export const DHT_REPUBLISH_MS = 60 * 60 * 1000

// PKCS#8 wrapper for a 32-byte ed25519 seed.
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')

function sha256(text) {
  return createHash('sha256').update(text).digest()
}

/** Deterministic ed25519 key pair for a log and slot. Anyone who knows the log ID derives the same pair. */
export function slotKeyPair(logId, slot) {
  const seed = sha256(`chronolog-peer/dht/v1\0${logId}\0${slot}`)
  const privateKey = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' })
  const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' })
  return { privateKey, publicKey: Buffer.from(spki.subarray(spki.length - 32)) }
}

/** The slot a peer publishes into: a function of its endpoint ID, so peers spread across slots. */
export function slotFor(endpointId) {
  return sha256(`slot\0${endpointId}`)[0] % DHT_SLOTS
}

function signer(privateKey) {
  return buffer => edSign(null, buffer, privateKey)
}

function verifier(signature, buffer, publicKey) {
  try {
    return edVerify(null, buffer, createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), publicKey]), format: 'der', type: 'spki' }), signature)
  } catch {
    return false
  }
}

/**
 * Open a DHT client. `bootstrap` defaults to the public mainline routers; pass a list of `{ host, port }` for a
 * private DHT, or `false` for a node that bootstraps from nobody (a private DHT's first node). `onError` receives
 * socket errors after startup, which would otherwise crash the process.
 */
export function openDht({ bootstrap, port = 0, onError = () => {} } = {}) {
  const options = { verify: verifier }
  if (bootstrap !== undefined) options.bootstrap = bootstrap
  const dht = new DHT(options)
  return new Promise((resolve, reject) => {
    dht.once('error', reject)
    dht.listen(port, () => {
      dht.off('error', reject)
      dht.on('error', onError)
      resolve(dht)
    })
  })
}

function readyOrTimeout(dht, ms) {
  if (dht.ready) return Promise.resolve()
  return new Promise(resolve => {
    const timer = setTimeout(resolve, ms)
    dht.once('ready', () => { clearTimeout(timer); resolve() })
  })
}

/** Publish one ticket for one endpoint into its slot. Resolves to the number of DHT nodes that stored it. */
export function publishTicket(dht, { logId, endpointId, ticket, seq = Date.now() }) {
  if (typeof endpointId !== 'string' || typeof ticket !== 'string') throw new TypeError('DHT_RECORD_FIELDS_MUST_BE_STRINGS')
  const slot = slotFor(endpointId)
  const { privateKey, publicKey } = slotKeyPair(logId, slot)
  const value = Buffer.from(JSON.stringify({ v: DHT_RECORD_VERSION, endpointId, ticket }))
  if (value.length > MAX_VALUE_BYTES) throw new Error('DHT_VALUE_TOO_LARGE')
  return new Promise((resolve, reject) => {
    dht.put({ v: value, k: publicKey, seq, sign: signer(privateKey) }, (error, _hash, stored) => {
      if (error) reject(error)
      else resolve(stored ?? 0)
    })
  })
}

/** Read every slot of a log. Resolves to the unique `{ endpointId, ticket }` records found. */
export async function findTickets(dht, { logId, waitMs = 5000 } = {}) {
  await readyOrTimeout(dht, waitMs)
  const found = new Map()
  await Promise.all(Array.from({ length: DHT_SLOTS }, (_, slot) => new Promise(resolve => {
    const { publicKey } = slotKeyPair(logId, slot)
    // The mutable target is sha1(public key). Use dht.get's target form for mutable items.
    const target = createHash('sha1').update(publicKey).digest('hex')
    dht.get(target, (error, result) => {
      if (!error && result?.v) {
        try {
          const record = JSON.parse(Buffer.from(result.v).toString('utf8'))
          if (record?.v === DHT_RECORD_VERSION && typeof record.endpointId === 'string' && typeof record.ticket === 'string') {
            found.set(record.endpointId, { endpointId: record.endpointId, ticket: record.ticket })
          }
        } catch { /* Ignore malformed records. */ }
      }
      resolve()
    })
  })))
  return [...found.values()]
}
