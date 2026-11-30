import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore, type FramedPeerConnection } from '@chronolog/records'
import type { InBandSignalingHandle, InBandSignalingOptions, RtcSignalMessage } from '@chronolog/transport-webrtc'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { defineApplication, defineCommand } from './definition.js'
import { createFramedPeerConnectionPair } from './network-wire.js'
import type { ApplicationPeerLink } from './network.js'
import type { ApplicationSession } from './session.js'

const definition = defineApplication({
  id: 'network-rtc-signals', version: '1',
  commands: {
    add: defineCommand({
      description: 'Add',
      input: { type: 'object', properties: { i: { type: 'integer' } }, required: ['i'], additionalProperties: false },
      prepare: input => [{ topic: 'items', input }],
    }),
  },
  queries: {},
})

/** In-band signaling capability that records what the link delivers and exposes its sender. */
function signaling(connection: FramedPeerConnection, onAttach?: (options: InBandSignalingOptions) => void) {
  const received: RtcSignalMessage[] = []
  const waiters: Array<() => void> = []
  let options: InBandSignalingOptions | undefined
  return {
    received,
    send: (message: RtcSignalMessage) => options!.send(message),
    /** Resolves once `count` signals have been delivered to this side. */
    receivedCount: (count: number) => new Promise<void>(resolve => {
      const check = (): void => { if (received.length >= count) resolve(); else waiters.push(check) }
      check()
    }),
    connection: {
      ...connection,
      attachInBandSignaling(attached: InBandSignalingOptions & { readonly peerId: string }): InBandSignalingHandle {
        options = attached
        onAttach?.(attached)
        return {
          async receive(message) { received.push(message); for (const wake of waiters.splice(0)) wake() },
          close() {},
        }
      },
    },
  }
}

const closes: (() => Promise<void> | void)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await Promise.resolve(close()).catch(() => undefined) })

async function twoMembers(): Promise<readonly [ApplicationSession, ApplicationSession]> {
  const deviceA = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const deviceB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: deviceA.identity.publicKey, wrapKey: deviceA.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
    members: [{ publicKey: deviceB.identity.publicKey, wrapKey: deviceB.wrapKey.publicKey, reader: true, writer: true }],
    privateLog: true,
    imports: { 'app/items': 'export default { reduce(state, tx) { return { ok: true, state: { n: ((state && state.n) || 0) + 1 } } } }' },
    topics: { items: { module: 'app/items' } },
  })
  const open = (device: typeof deviceA) => createApplicationSession({ device, definition, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
  const a = await open(deviceA); closes.push(() => a.close())
  const b = await open(deviceB); closes.push(() => b.close())
  return [a, b]
}

describe('in-band WebRTC signals on a peer link', () => {
  it('delivers signals a peer sends before this side has verified it as a member', async () => {
    const [a, b] = await twoMembers()
    const [ca, cb] = createFramedPeerConnectionPair()
    const sideA = signaling(ca)
    // B renegotiates the moment its end of the link authenticates, before either side has run
    // its public reconciliation round (where membership is verified).
    const sideB = signaling(cb, options => {
      queueMicrotask(() => {
        void options.send({ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=early\r\n' } })
        void options.send({ kind: 'candidate', candidate: { candidate: 'candidate:early' } })
      })
    })
    const links: ApplicationPeerLink[] = await Promise.all([a.connectPeer({ connection: sideA.connection }), b.connectPeer({ connection: sideB.connection })])
    closes.push(async () => { await Promise.allSettled(links.map(link => link.close())) })
    await sideA.receivedCount(2)
    expect(sideA.received).toEqual([
      { kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=early\r\n' } },
      { kind: 'candidate', candidate: { candidate: 'candidate:early' } },
    ])
    expect(links[0]!.stats.rtcSignals).toMatchObject({ delivered: 2, held: 0, droppedExpired: 0, droppedOverflow: 0, droppedForbidden: 0 })
  })

  it('delivers signals while the link is busy with sync work', async () => {
    const [a, b] = await twoMembers()
    const [ca, cb] = createFramedPeerConnectionPair()
    const sideA = signaling(ca), sideB = signaling(cb)
    const links: ApplicationPeerLink[] = await Promise.all([a.connectPeer({ connection: sideA.connection }), b.connectPeer({ connection: sideB.connection })])
    closes.push(async () => { await Promise.allSettled(links.map(link => link.close())) })
    await links[1]!.synchronize()

    // A's ingest of B's next facts hangs: the link's processor is stuck behind sync work.
    const merge = a.ingestFacts.bind(a)
    let release!: () => void
    const released = new Promise<void>(resolve => { release = resolve })
    let entered!: () => void
    const busy = new Promise<void>(resolve => { entered = resolve })
    a.ingestFacts = async (...args: Parameters<typeof merge>) => { entered(); await released; return merge(...args) }
    try {
      await b.command('add', { i: 1 })
      await busy
      await sideB.send({ kind: 'candidate', candidate: { candidate: 'candidate:busy' } })
      await sideA.receivedCount(1)
      expect(sideA.received).toEqual([{ kind: 'candidate', candidate: { candidate: 'candidate:busy' } }])
    } finally {
      a.ingestFacts = merge
      release()
    }
  })
})
