/**
 * Membership at scale: one administrator admits hybrid-PQ members (Ed25519 + X25519 + X-Wing)
 * up to each count of the ladder, then removes one (a key rotation of the default group). Reports
 * per step the admitMember op size and time, the removal op size and time (against
 * MAX_CONTROL_OP_BYTES, the per-op bound hosts enforce), the CAS the rotation wrote, and whether a
 * sample of remaining members opens the new epoch.
 *
 *   pnpm tsx bench/members.bench.ts --members 100,250,500,1000 [--no-pq] [--json out.json]
 */
import { performance } from 'node:perf_hooks'
import { writeFile } from 'node:fs/promises'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { epochKeyCommitment } from '@chronolog/crypto'
import { MAX_CONTROL_OP_BYTES } from '@chronolog/protocol'
import { createLogGenesis, hpkeOpenEpochKey } from '../packages/peer-session/src/genesis.js'
import { openApplicationDevice } from '../packages/peer-session/src/device.js'
import { createApplicationSession } from '../packages/peer-session/src/runtime.js'
import { createPqWrapKeyPair, createWrapKeyPair, importWrapPrivateKey } from '../packages/peer-session/src/wrap-keys.js'
import { keyedMapGet } from '../packages/peer-session/src/keyed-map.js'
import { readLockboxFromSet, resolveGrantedBox } from '../packages/peer-session/src/lockbox-set.js'

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const ladder = arg('members', '100,250,500,1000').split(',').map(Number)
const pq = !process.argv.includes('--no-pq')
const jsonOut = process.argv.includes('--json') ? arg('json', 'members-results.json') : undefined

interface Member { readonly publicKey: string; readonly wrapKey: string; readonly wrapPrivate: CryptoKey; readonly pqWrapKey?: string; readonly pqSecret?: Uint8Array }
async function member(): Promise<Member> {
  const identity = await createSigningIdentity()
  const wrap = await createWrapKeyPair()
  const pqPair = pq ? createPqWrapKeyPair() : null
  return {
    publicKey: identity.publicKey, wrapKey: wrap.publicKey, wrapPrivate: await importWrapPrivateKey(wrap.privateKey),
    ...(pqPair === null ? {} : { pqWrapKey: pqPair.publicKey, pqSecret: pqPair.secretKey }),
  }
}

const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
const created = await createLogGenesis({
  creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, ...(pq && device.pqWrapKey ? { pqWrapKey: device.pqWrapKey.publicKey } : {}), reader: true, writer: true, administrator: true },
  privateLog: true,
  imports: { 'app/kv': 'export default { reduce(s, tx) { return { ok: true, state: tx.payload } } }' },
  topics: { kv: { module: 'app/kv', initialState: null } },
})
const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })

async function newPublicOps(before: ReadonlySet<string>): Promise<{ n: number; total: number; max: number }> {
  const ids = session.factIds('public').ids('').filter(id => !before.has(id))
  const sizes = (await session.exportFactsById('public', ids)).publicOps.map(op => op.byteLength)
  return { n: sizes.length, total: sizes.reduce((a, b) => a + b, 0), max: Math.max(0, ...sizes) }
}

const members: Member[] = []
const rows: unknown[] = []
for (const target of ladder) {
  const admitMs: number[] = []
  let lastAdmitOp: Awaited<ReturnType<typeof newPublicOps>> | null = null
  while (members.length < target) {
    const m = await member()
    const before = new Set(session.factIds('public').ids(''))
    const started = performance.now()
    const done = await (await session.admitMember({ publicKey: m.publicKey, wrapKey: m.wrapKey, ...(m.pqWrapKey ? { pqWrapKey: m.pqWrapKey } : {}), reader: true, writer: true, label: 'bench' })).materialized()
    if (done.outcome !== 'accepted') throw new Error(`admit rejected: ${done.rejectionCode}`)
    admitMs.push(performance.now() - started)
    if (members.length === target - 1) lastAdmitOp = await newPublicOps(before)
    members.push(m)
  }
  const victim = members.shift()!
  const before = new Set(session.factIds('public').ids(''))
  const casBefore = session.cas.bytesWritten
  const started = performance.now()
  let removal: Record<string, unknown>
  try {
    const done = await (await session.removeMember(victim.publicKey, { rotateEpoch: true })).materialized()
    const ms = performance.now() - started
    const ops = await newPublicOps(before)
    // A sample of remaining members (first, middle, last) opens the new epoch from its lockbox.
    const epoch = session.currentEpoch()
    const entry = (session.topic('$keys') as { groups: Record<string, { epochs: Record<string, { keyCommitment: string; boxes: unknown; boxesRef?: string }> }> }).groups.default!.epochs[String(epoch)]!
    const get = async (h: string): Promise<Uint8Array | null> => (await session.cas.get(h, 'public'))?.bytes ?? null
    let opened = 0
    for (const m of [members[0]!, members[Math.floor(members.length / 2)]!, members.at(-1)!]) {
      const inline = keyedMapGet(entry.boxes as never, m.publicKey) as unknown
      const found = inline !== undefined ? await resolveGrantedBox(inline, epoch, get) : entry.boxesRef !== undefined ? await readLockboxFromSet(entry.boxesRef, m.publicKey, get) : { box: null }
      const box = 'box' in found ? found.box : null
      if (box === null) continue
      const key = await hpkeOpenEpochKey(m.wrapPrivate, m.wrapKey, box as never, session.logId, epoch, m.pqSecret)
      if (epochKeyCommitment(key) === entry.keyCommitment) opened++
    }
    const keysBytes = JSON.stringify(session.topic('$keys')).length
    removal = { outcome: done.outcome, keysStateBytes: keysBytes, ms: Math.round(ms), ops, withinBound: ops.max <= MAX_CONTROL_OP_BYTES, casBytes: session.cas.bytesWritten - casBefore, epoch, sampleOpened: `${opened}/3` }
  } catch (error) {
    removal = { error: (error as { code?: string }).code ?? String(error), ms: Math.round(performance.now() - started) }
  }
  const row = { members: target, pq, admitMsMean: Math.round(admitMs.reduce((a, b) => a + b, 0) / Math.max(1, admitMs.length)), lastAdmitOp, removal }
  rows.push(row)
  console.log(JSON.stringify(row))
}
if (jsonOut !== undefined) await writeFile(jsonOut, JSON.stringify(rows, null, 2))
await session.close()
process.exit(0)
