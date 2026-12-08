import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { encodeSignedFact, ephemeralStreamPart, signFact, type DomainProgram } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { ChannelFrame, LiveRuntimeDiagnostic } from './live-runtime.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'

const COUNTER_MODULE = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' ? state : { count: 0 };
    return { ok: true, state: { count: cur.count + Number(tx.payload?.by ?? 1) } };
  },
};
`

/** Records what durable state the program could see. */
const probe: DomainProgram = {
  hash: '7'.repeat(64),
  reduce(_state, _command, _input, ctx) {
    return { state: { readable: Object.keys(ctx.readableTopics()).sort(), counter: ctx.readTopic('counter') ?? null } }
  },
}

async function until(check: () => boolean, timeoutMs = 20_000): Promise<void> {
  const end = Date.now() + timeoutMs
  while (!check()) {
    if (Date.now() > end) throw new Error('timed out')
    await new Promise(resolve => setTimeout(resolve, 20))
  }
}

async function openApp() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity({ accountId: 'alice' })
  const genesis = await createLog(host, {
    creator: owner,
    domains: [{ domain: 'counter', label: 'public', isDefaultDomain: true, topics: ['counter', 'other'], order: 'arrival' }],
  })
  const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const modRef = `cas:sha256-${await setupCas.put(utf8(COUNTER_MODULE), [], 'public')}`
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas: setupCas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  for (const topic of ['counter', 'other']) {
    expect((await setup.bindTopic({ domain: 'counter', topic, module: modRef, imports: { 'app/counter': modRef }, initialState: { count: 0 } })).ok).toBe(true)
  }
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await app.sync()
  const bob = createLogIdentity({ accountId: 'bob' })
  await app.admitMember({ principalHex: bob.publicKeyHex, role: 'writer' })
  const peer = await LogApplicationSession.open({ genesis, identity: bob, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await peer.sync()
  return { app, peer }
}

describe('createLiveRuntime', () => {
  it('takes a frame author from the signature, captures only declared reads, reduces at the anchor, and reports stale anchors and bad relays', async () => {
    const { app, peer } = await openApp()
    const diagnostics: LiveRuntimeDiagnostic[] = []
    const live = app.live({ onDiagnostic: d => diagnostics.push(d) })
    try {
      expect((await (await app.write('counter', 'add', { by: 10 })).materialized()).outcome).toBe('accepted')
      await app.sync()
      const anchor = await app.readView()
      await peer.sync()
      const peerAnchor = await peer.readView()
      expect(peerAnchor.stateRoot).toBe(anchor.stateRoot)
      expect((await (await app.write('counter', 'add', { by: 25 })).materialized()).outcome).toBe('accepted')

      // A frame claiming another author is stored under the verified signer.
      const channel = live.openChannel({ channelId: 'c', tier: 'ephemeral-local' })
      const frames: ChannelFrame[] = []
      channel.onFrame(f => frames.push(f))
      const forged = { channelId: 'c', streamId: 's', seq: 1, anchorStateRoot: '0'.repeat(64), kind: 'preview', encoding: 'utf8', data: 'x', authorId: 'f'.repeat(64), sentAtMs: 0 }
      expect((await live.submitEphemeral({ topic: 'channel/c', command: 'frame', input: forged })).ok).toBe(true)
      expect(frames.at(-1)?.authorId).toBe(app.publicKeyHex)

      // Undeclared reads see nothing; declared reads see only what they name.
      live.registerEphemeralTopic({ topic: 'blind', label: 'public', persistence: 'ephemeral-local', program: probe })
      expect((await live.submitEphemeral({ topic: 'blind', command: 'p', input: null })).state).toEqual({ readable: [], counter: null })
      live.registerEphemeralTopic({ topic: 'local', label: 'public', persistence: 'ephemeral-local', program: probe, reads: ['counter'] })
      expect((await live.submitEphemeral({ topic: 'local', command: 'p', input: null })).state).toEqual({ readable: ['counter'], counter: { count: 35 } })
      expect((await live.submitEphemeral({ topic: 'local', command: 'p', input: 1, anchor })).state).toEqual({ readable: ['counter'], counter: { count: 10 } })

      // Relayed facts reduce at their anchor when the receiver holds it, else at current state flagged stale.
      const peerDiagnostics: LiveRuntimeDiagnostic[] = []
      const peerLive = peer.live({ onDiagnostic: d => peerDiagnostics.push(d) })
      peerLive.registerEphemeralTopic({ topic: 'shared', label: 'public', persistence: 'ephemeral-shared', program: probe, reads: ['counter'] })
      peerLive.openChannel({ channelId: 'held', tier: 'ephemeral-local', anchor: peerAnchor })
      await app.sync()
      await peer.sync()
      expect(peer.topic('counter')).toEqual({ count: 35 })
      const events: { state: unknown; stale?: boolean }[] = []
      peerLive.onEphemeralChange('shared', e => events.push(e))
      await new Promise(resolve => setTimeout(resolve, 200))
      const relay = async (anchorStateRoot: string, n: number) => {
        const fact = signFact({
          v: 1, author: app.identity.publicKey, authorTime: n, target: { kind: 'log', logId: app.logId }, label: 'public',
          // The author signs the stream metadata into the fact; relay framing carries none
          parts: [{ kind: 'command', topic: 'shared', command: 'p', input: n }, ephemeralStreamPart({ streamId: `s${n}`, seq: 1, anchorStateRoot })],
        }, app.identity.signingSeed)
        await app.signals.send('ephemeral/shared', { kind: 'chronolog-ephemeral-fact/v1', topic: 'shared', factHex: bytesToHex(encodeSignedFact(fact)) })
      }
      await relay(anchor.stateRoot, 1)
      await until(() => events.length === 1)
      expect(events[0]).toEqual(expect.objectContaining({ state: { readable: ['counter'], counter: { count: 10 } } }))
      expect(events[0]!.stale).toBeUndefined()
      await relay('e'.repeat(64), 2)
      await until(() => events.length === 2)
      expect(events[1]).toEqual(expect.objectContaining({ state: { readable: ['counter'], counter: { count: 35 } }, stale: true }))
      expect(peerDiagnostics).toContainEqual(expect.objectContaining({ kind: 'stale-anchor', topic: 'shared', anchorStateRoot: 'e'.repeat(64) }))

      // A malformed relay frame is reported, not swallowed.
      await app.signals.send('ephemeral/shared', { kind: 'chronolog-ephemeral-fact/v1', topic: 'shared', factHex: 'zz' })
      await until(() => peerDiagnostics.some(d => d.kind === 'relay-malformed'))
      expect(peerLive.diagnostics().map(d => d.kind)).toEqual(peerDiagnostics.map(d => d.kind))
      expect(diagnostics).toEqual([])
    } finally {
      await peer.close()
      await app.close()
    }
  }, 120_000)
})
