/**
 * The fact store keeps its kernel inputs incrementally (touched op ids only) and the kernel keeps a
 * running canonical order. Differential: a replica fed a private page's facts in random batches,
 * in random order, with a warm reopen midway, ends in exactly the state of one full merge.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'
import type { SessionFacts } from './session-model.js'

const LIST = `
export default {
  reduce(state, tx) { const list = Array.isArray(state) ? state : []; return { ok: true, state: [...list, tx.payload.v].slice(-16) }; },
  query(state) { return state; },
};
`

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}
type Member = Awaited<ReturnType<typeof member>>

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

describe('incremental kernel inputs', () => {
  it('equal one full merge under random out-of-order batches and a warm reopen', async () => {
    const [a, b, c] = await Promise.all([member(), member(), member()])
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [
        { publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true },
        { publicKey: c.identity.publicKey, wrapKey: c.wrap.publicKey, reader: true, writer: true },
      ],
      privateLog: true,
      imports: { 'app/list': LIST },
      topics: { list: { module: 'app/list', initialState: [] } },
    })
    const epochKeys = new Map([[0, created.epoch0Key!]])
    const open = async (m: Member, store = new MemoryBytesStore()): Promise<ApplicationSession> => {
      const session = await createApplicationSession({
        device: await openApplicationDevice({ store, create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
        genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys,
      })
      closes.push(() => session.close())
      return session
    }
    // Two authors with interleaved, partly out-of-order timestamps, and a key rotation midway.
    const sa = await open(a)
    const sb = await open(b)
    let seed = 4242
    const rand = (): number => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648 }
    for (let i = 0; i < 40; i++) {
      const author = i % 3 === 0 ? sb : sa
      await (await author.command('set', { v: i }, { authorTimestampMs: BigInt(1_000 + Math.floor(rand() * 200)) })).materialized()
      if (i === 20) await (await sa.rotateEpoch({ authorTimestampMs: 1_150n })).operation.materialized()
    }
    await sa.mergeFacts(await sb.exportFacts())
    const all = await sa.exportFacts()

    const shuffle = <T,>(xs: readonly T[]): T[] => { const out = [...xs]; for (let i = out.length - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); [out[i], out[j]] = [out[j]!, out[i]!] } return out }
    const pieces: SessionFacts[] = []
    const pub = shuffle(all.publicOps)
    const env = shuffle(all.encryptedEnvelopes)
    while (pub.length > 0 || env.length > 0) {
      pieces.push({ publicOps: pub.splice(0, Math.floor(rand() * 4)), encryptedEnvelopes: env.splice(0, 1 + Math.floor(rand() * 6)), casNodes: all.casNodes, retentions: [], evidence: [] })
    }
    const store = new MemoryBytesStore()
    let replica = await open(c, store)
    for (let i = 0; i < pieces.length; i++) {
      await replica.mergeFacts(pieces[i]!)
      if (i === Math.floor(pieces.length / 2)) {
        // Warm reopen midway: held ops come back as deferred inputs from the store.
        await replica.close()
        replica = await open(c, store)
      }
    }
    const full = await open(c)
    await full.mergeFacts(all)
    expect(full.revision().digest).toBe(sa.revision().digest)
    expect(replica.revision()).toEqual(full.revision())
    expect((await replica.query('list', null)).value).toEqual((await full.query('list', null)).value)
  })
})
