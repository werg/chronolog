import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createApplicationSession, createLogGenesis, openApplicationDevice, type ApplicationSession } from '@chronolog/peer-session'
import { consensusContractId, signSettlementStatement, type ConsensusContract } from '@chronolog/authority/settlement'
import { MemoryBytesStore } from '@chronolog/records'
import { NativeBytesStore } from '@chronolog/records/native'
import { attachConsensusDriver, type SessionConsensusDriver } from '../../peer-session/src/consensus-driver.js'
import { signConsensusTransport, type SignedConsensusTransport } from '../../peer-session/src/consensus-config.js'
import { createNativeProtocolEngine } from '../../materializer/src/native-protocol.js'
import { createWasiProtocolEngine } from '../../materializer/src/protocol-wasi.js'
import {
  createEffectDeliverySupervisor,
  createSessionEffects,
  createTransactionalEffectSink,
  effectPayloadDigest,
  effectReleaseProgram,
  type EffectSink,
} from '../../peer-session/src/effects.js'
import { builtProtocolManifest, nativeProtocolFixture } from '../../../test/native-protocol-fixture.js'

const BINARY = resolve('protocols/target/release/chronolog-consensus-step')
async function makeEngines(profile: 'raft-cft' | 'tendermint-bft', count: number, wasmIndex = count - 1) {
  const manifest = await builtProtocolManifest(profile, BINARY)
  const wasmBytes = new Uint8Array(await readFile('packages/materializer/wasm/engine.wasm'))
  const native = await createNativeProtocolEngine({ path: BINARY, profile, manifest })
  const wasm = await createWasiProtocolEngine({ bytes: wasmBytes, manifest })
  return Array.from({ length: count }, (_, idx) => idx === wasmIndex ? wasm : native)
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const PAYMENT_SOURCE = `
import { defineReducer } from 'chronolog/reducer';
export default defineReducer({
  initialState: null,
  commands: {
    pay: {
      input: { type: 'object', properties: { amount: { type: 'integer' } }, required: ['amount'] },
      run(state, args, tx, ctx) {
        return {
          state: { id: ctx.effectId('payment'), topic: 'payment', payload: args },
          events: [{ slot: 'payment', topic: 'payment', payload: args }],
        };
      },
    },
  },
  queries: {
    intention: {
      input: { type: 'object', properties: { effectId: { type: 'string' } }, required: ['effectId'] },
      run(state, input) { return state && state.id === input.effectId ? state : null; },
    },
  },
});
`.trim()

describe('adversarial multi-node Raft & BFT network/Byzantine chaos', () => {
  const cleanups: (() => Promise<void>)[] = []
  afterEach(async () => { for (const cleanup of cleanups.splice(0).reverse()) await cleanup() })

  it('converges 3-node Raft under seeded drops, duplicates, reordering, asymmetric partitions, crash/reopen, and concurrent fresh reads', async () => {
    const engines = await makeEngines('raft-cft', 3)
    const f = await nativeProtocolFixture({ members: 3, profile: 'raft-cft', engines, cleanup: fn => cleanups.push(fn) })
    const rng = mulberry32(0xC0FFEE42)

    await f.drivers[0]!.campaign()
    await f.pump()
    expect(f.drivers[0]!.status().leader).toBe(true)

    // Submit 3 commands and run adversarial network rounds: drops, duplicates, shuffling, partition, and reopen.
    for (const v of [10, 20, 30]) await f.command(v, v)
    await f.syncFacts(0, [1]) // Node 2 intentionally lags on facts initially

    expect((await f.drivers[0]!.propose({ throughMs: 10 })).kind).toBe('proposed')
    const r1 = await f.drivers[0]!.beginRead()
    if (!('format' in r1)) throw new Error(`expected read requirement: ${JSON.stringify(r1)}`)

    // Adversarial delivery: shuffle, duplicate 25%, drop 35%, partition node 2 out for 6 rounds.
    const inFlight: { from: number; to: number; wire: SignedConsensusTransport }[] = []
    for (let step = 0; step < 12; step++) {
      const online = step < 6 ? [0, 1] : [0, 1, 2]
      for (const from of online) {
        for (const wire of await f.drivers[from]!.outbound()) {
          const targets = wire.message.recipient === null
            ? online.filter(idx => idx !== from)
            : [f.members.indexOf(wire.message.recipient)].filter(idx => online.includes(idx))
          for (const to of targets) {
            if (rng() < 0.35) continue // drop
            inFlight.push({ from, to, wire })
            if (rng() < 0.25) inFlight.push({ from, to, wire }) // duplicate
          }
        }
      }
      // Shuffle inFlight deterministically
      for (let i = inFlight.length - 1; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1))
        ;[inFlight[i], inFlight[j]] = [inFlight[j]!, inFlight[i]!]
      }
      const batch = inFlight.splice(0, Math.min(inFlight.length, 24))
      for (const msg of batch) {
        await f.syncCas(msg.from, msg.to)
        await f.drivers[msg.to]!.receive(msg.wire)
      }
      for (const idx of online) await f.drivers[idx]!.tick()
      if (step === 6) {
        // Crash & cold reopen follower 1 mid-flight, then heal facts to node 2.
        await f.reopen(1)
        await f.syncFacts(0)
      }
    }

    // Heal network & pump to quiescence.
    await f.syncFacts(0)
    await f.pump()
    for (let t = 0; t < 8; t++) {
      for (const d of f.drivers) await d.tick()
      await f.pump()
      if (f.drivers.some(d => d.status().leader)) break
    }
    const leader = f.drivers.findIndex(d => d.status().leader)
    expect(leader).toBeGreaterThanOrEqual(0)

    // Propose remaining commands and verify fresh reads & all 3 nodes converge identically.
    expect((await f.drivers[leader]!.propose({ throughMs: 30 })).kind).toBe('proposed')
    const r2 = await f.drivers[leader]!.beginRead()
    if (!('format' in r2)) throw new Error(`expected read requirement: ${JSON.stringify(r2)}`)
    await f.pump()

    const r1View = await f.drivers[0]!.readView(r1)
    if (r1View.kind === 'ready') {
      const vals = await r1View.capture.view.query('values', { query: 'values', arguments: null }) as number[]
      expect(vals.includes(10)).toBe(true)
      r1View.capture.release()
    }
    const r2View = await f.drivers[leader]!.readView(r2)
    expect(r2View.kind).toBe('ready')
    if (r2View.kind === 'ready') {
      expect(await r2View.capture.view.query('values', { query: 'values', arguments: null })).toEqual([10, 20, 30])
      r2View.capture.release()
    }
    for (let i = 0; i < 3; i++) {
      expect(await f.values(i)).toEqual([10, 20, 30])
      expect(f.sessions[i]!.admission.equivocations()).toEqual([])
    }
  })

  it('resists a Byzantine validator in 4-node BFT (forged frames, wrong epoch/contract, equivocating messages, and withholding) and converges all honest nodes', async () => {
    // Node 3 withholds its votes. Exercise WASI inside the participating quorum.
    const engines = await makeEngines('tendermint-bft', 4, 1)
    expect(engines[1]!.artifact.target).toBe('wasm32-wasip1-step')
    const f = await nativeProtocolFixture({ members: 4, profile: 'tendermint-bft', engines, cleanup: fn => cleanups.push(fn) })

    await f.command(1, 10)
    await f.command(2, 20)
    await f.syncFacts(0)

    const auth = f.sessions[0]!.admission.consensus()!
    const contractId = consensusContractId(auth.contract)

    // Byzantine node 3 injects forged / wrong-epoch / wrong-contract / malformed frames at honest nodes 0..2.
    const badEpoch = await signConsensusTransport({
      format: 'chronolog-consensus-transport/v1',
      contract: contractId,
      epoch: 99,
      sender: f.members[3]!,
      recipient: null,
      slot: 'byz/bad-epoch',
      kind: 'bft',
      body: { kind: 'vote', height: 1, round: 0 },
    }, f.identities[3]!.device.identity.privateKey)
    const badContract = await signConsensusTransport({
      format: 'chronolog-consensus-transport/v1',
      contract: 'f'.repeat(64),
      epoch: 0,
      sender: f.members[3]!,
      recipient: null,
      slot: 'byz/bad-contract',
      kind: 'bft',
      body: { kind: 'vote', height: 1, round: 0 },
    }, f.identities[3]!.device.identity.privateKey)
    const tamperedSig: SignedConsensusTransport = {
      message: badEpoch.message,
      signature: '00'.repeat(3309),
    }
    const forgedSettlement = await signConsensusTransport({
      format: 'chronolog-consensus-transport/v1',
      contract: contractId,
      epoch: 0,
      sender: f.members[3]!,
      recipient: null,
      slot: 'byz/forged-settlement',
      kind: 'settlement',
      body: { statement: { bogus: true }, readiness: null, signature: { signer: f.members[3]!, signature: '00'.repeat(3309) } },
    }, f.identities[3]!.device.identity.privateKey)

    for (const honest of [0, 1, 2]) {
      expect((await f.drivers[honest]!.receive(badEpoch)).kind).toBe('invalid')
      expect((await f.drivers[honest]!.receive(badContract)).kind).toBe('invalid')
      expect((await f.drivers[honest]!.receive(tamperedSig)).kind).toBe('invalid')
      expect((await f.drivers[honest]!.receive(forgedSettlement)).kind).toBe('invalid')
    }

    // Honest quorum (nodes 0, 1, 2 — Byzantine node 3 completely withheld!) proposes, settles, and completes concurrent fresh reads.
    const proposer = f.drivers.findIndex((d, idx) => idx < 3 && d.status().leader)
    expect(proposer).toBeGreaterThanOrEqual(0)
    expect((await f.drivers[proposer]!.propose({ throughMs: 20 })).kind).toBe('proposed')
    const rA = await f.drivers[0]!.beginRead()
    const rB = await f.drivers[1]!.beginRead()
    if (!('format' in rA) || !('format' in rB)) throw new Error('expected read requirements')

    // Byzantine node 3 also sends signed equivocating BFT frames (two conflicting votes at height 1, round 0).
    const equivVoteA = await signConsensusTransport({
      format: 'chronolog-consensus-transport/v1',
      contract: contractId,
      epoch: 0,
      sender: f.members[3]!,
      recipient: null,
      slot: 'byz/equiv-a',
      kind: 'bft',
      body: { kind: 'vote', sender: 4, height: 1, round: 0, voteType: 'prevote', id: 'a'.repeat(64) },
    }, f.identities[3]!.device.identity.privateKey)
    const equivVoteB = await signConsensusTransport({
      format: 'chronolog-consensus-transport/v1',
      contract: contractId,
      epoch: 0,
      sender: f.members[3]!,
      recipient: null,
      slot: 'byz/equiv-b',
      kind: 'bft',
      body: { kind: 'vote', sender: 4, height: 1, round: 0, voteType: 'prevote', id: 'b'.repeat(64) },
    }, f.identities[3]!.device.identity.privateKey)
    for (const honest of [0, 1, 2]) {
      expect((await f.drivers[honest]!.receive(equivVoteA)).kind).toBe('received')
      expect(await f.drivers[honest]!.receive(equivVoteB)).toMatchObject({ kind: 'invalid', reason: 'equivocating vote' })
    }

    // Deliver only among honest 3 nodes (node 3 withholds completely!) with drops (first 8 rounds), ticks (view recovery), shuffled order & duplicates.
    const rng = mulberry32(0xBEEF2026)
    let readyA: Awaited<ReturnType<SessionConsensusDriver['readView']>> | null = null
    let readyB: Awaited<ReturnType<SessionConsensusDriver['readView']>> | null = null
    for (let round = 0; round < 48; round++) {
      const honest = [0, 1, 2]
      const queue: { from: number; to: number; wire: SignedConsensusTransport }[] = []
      for (const from of honest) {
        for (const wire of await f.drivers[from]!.outbound()) {
          for (const to of honest) if (to !== from) {
            if (round < 8 && rng() < 0.2) continue // force BFT packet-loss / timeout recovery
            queue.push({ from, to, wire })
            if (rng() < 0.2) queue.push({ from, to, wire })
          }
        }
      }
      for (let i = queue.length - 1; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1))
        ;[queue[i], queue[j]] = [queue[j]!, queue[i]!]
      }
      for (const item of queue) {
        await f.syncCas(item.from, item.to)
        await f.drivers[item.to]!.receive(item.wire)
      }
      for (const idx of honest) {
        if (round < 10 && round % 2 === 1) await f.drivers[idx]!.tick()
        await f.drivers[idx]!.poll()
      }
      if (readyA === null) {
        const res = await f.drivers[0]!.readView(rA)
        if (res.kind === 'ready') readyA = res
      }
      if (readyB === null) {
        const res = await f.drivers[1]!.readView(rB)
        if (res.kind === 'ready') readyB = res
      }
      if (readyA !== null && readyB !== null) break
    }
    await f.pump([0, 1, 2])
    if (readyA === null) readyA = await f.drivers[0]!.readView(rA)
    if (readyB === null) readyB = await f.drivers[1]!.readView(rB)

    for (const honest of [0, 1, 2]) {
      expect(await f.values(honest)).toEqual([1, 2])
      expect(f.sessions[honest]!.admission.equivocations()).toEqual([])
    }
    for (const view of [readyA, readyB]) {
      expect(view.kind).toBe('ready')
      if (view.kind === 'ready') {
        expect(await view.capture.view.query('values', { query: 'values', arguments: null })).toEqual([1, 2])
        view.capture.release()
      }
    }
  })

  it('couples real 3-node Raft+WASI cluster + epoch rollover under packet loss + reopen directly to sealed effect release & transactional sink with exactly-once execution', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'chronolog-raft-effects-'))
    const engines = await makeEngines('raft-cft', 3)
    const nodes = await Promise.all(Array.from({ length: 3 }, async (_, i) => {
      const path = join(dir, `node-${i}.sqlite`)
      const store = await NativeBytesStore.open(path)
      const device = await openApplicationDevice({ store, create: true })
      return { path, store, device }
    }))
    nodes.sort((a, b) => a.device.identity.publicKey < b.device.identity.publicKey ? -1 : 1)
    const members = nodes.map(n => n.device.identity.publicKey)
    const effectsProgram = effectReleaseProgram({
      format: 'chronolog-effect-program/v1',
      source: { topic: 'payment', query: 'intention' },
      capability: 'administrator',
      destinations: ['ledger'],
    })
    const genesis = await createLogGenesis({
      privateLog: false,
      executionEnvironment: 'on-log',
      creator: { publicKey: members[0]!, administrator: true, writer: true },
      members: members.slice(1).map(pk => ({ publicKey: pk, reader: true, writer: false })),
      consensus: { partition: 'log', members, threshold: 2, driver: { profile: 'raft-cft', engine: engines[0]!.id, faults: 1 } },
      imports: { 'app/payment': PAYMENT_SOURCE, ...effectsProgram.imports },
      topics: { payment: { module: 'app/payment' }, ...effectsProgram.topics },
      seals: effectsProgram.seals,
    })
    const sessions: ApplicationSession[] = []
    const drivers: SessionConsensusDriver[] = []
    cleanups.push(async () => {
      for (const d of drivers) d.close()
      for (const s of sessions) await s.close()
      for (const n of nodes) { await n.device.close(); await n.store.close() }
      await rm(dir, { recursive: true, force: true })
    })
    for (let i = 0; i < 3; i++) {
      const s = await createApplicationSession({ device: nodes[i]!.device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
      sessions.push(s)
      drivers.push(await attachConsensusDriver(s, { engine: engines[i]!, signingKey: nodes[i]!.device.identity.privateKey, store: nodes[i]!.store, owner: `d-${i}`, expectedFence: 0, create: true }))
    }
    const syncAll = async () => {
      for (let i = 1; i < 3; i++) await sessions[i]!.mergeFacts(await sessions[0]!.exportFacts())
    }
    const pump = async () => {
      for (let round = 0; round < 128; round++) {
        let moved = 0
        for (let from = 0; from < 3; from++) {
          for (const wire of await drivers[from]!.outbound()) {
            const targets = wire.message.recipient === null ? [0, 1, 2].filter(i => i !== from) : [members.indexOf(wire.message.recipient)]
            let ok = true
            for (const to of targets) {
              const { casNodes } = await sessions[from]!.exportFacts()
              await sessions[to]!.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes, retentions: [], evidence: [] })
              const res = await drivers[to]!.receive(wire)
              if (res.kind !== 'received' && res.kind !== 'retired' && res.kind !== 'invalid') ok = false
            }
            if (ok) { await drivers[from]!.acknowledge(wire); moved++ }
          }
        }
        for (const d of drivers) await d.poll()
        if (moved === 0) return
      }
      throw new Error('pump did not quiesce')
    }

    await drivers[0]!.campaign()
    await pump()

    // Author payment & effect release request, settle through 3-node Raft + epoch rollover 0 -> 1!
    const pay = await sessions[0]!.command('payment:pay', { amount: 77 }, { authorTimestampMs: 10n })
    expect((await pay.materialized()).outcome).toBe('accepted')
    const ev = sessions[0]!.readEvents({ topics: ['payment'] }).events.at(-1)!
    const effects = createSessionEffects(sessions[0]!)
    expect((await (await effects.request({ effectId: ev.id, payloadDigest: effectPayloadDigest(ev.payload), destination: 'ledger' }, { authorTimestampMs: 20n })).materialized()).outcome).toBe('accepted')
    await syncAll()

    const currentContract = sessions[0]!.admission.consensus()!.contract
    const nextContract: ConsensusContract = { ...currentContract, epoch: 1 }
    const prepared = await sessions[0]!.admission.prepareSettlement({ throughMs: 20, next: nextContract })
    expect(prepared.kind).toBe('prepared')
    if (prepared.kind !== 'prepared') return
    const readiness = {
      signatures: await Promise.all([0, 1].map(i => signSettlementStatement(prepared.statement, nodes[i]!.device.identity.privateKey, 'readiness'))),
    }
    expect((await drivers[0]!.propose({ throughMs: 20, next: nextContract, readiness })).kind).toBe('proposed')
    await pump()
    expect(sessions[0]!.admission.consensus()?.contract.epoch).toBe(1)

    // Deliver effect across simulated lost reply and restart on a transactional sink -> exactly 77!
    const released = await effects.release(ev.id)
    expect(released.kind).toBe('released')
    if (released.kind !== 'released') return

    const senderStore = new MemoryBytesStore()
    const sinkStore = new MemoryBytesStore()
    const target = createTransactionalEffectSink({
      store: sinkStore,
      session: sessions[0]!,
      destination: 'ledger',
      initialState: 0,
      transition: (s, p) => ({ state: Number(s) + Number((p as { amount: number }).amount), result: { settled: true } }),
    })
    let dropped = false
    const flakySink: EffectSink = {
      contract: target.contract,
      lookup: req => target.lookup(req),
      dispatch: async req => {
        const receipt = await target.dispatch(req)
        if (!dropped) { dropped = true; throw new Error('network-drop-after-commit') }
        return receipt
      },
    }
    const sup1 = createEffectDeliverySupervisor({ store: senderStore, owner: effects.owner, sink: flakySink, now: () => 1000, dispatchTimeoutMs: 100 })
    expect((await sup1.execute({ release: released.release })).status).toBe('outcomeUnknown')
    expect(await target.readState()).toBe(77)

    // Reconcile on restarted supervisor after epoch 0->1 rollover -> completes without double-applying!
    const sup2 = createEffectDeliverySupervisor({ store: senderStore, owner: effects.owner, sink: target, now: () => 2000, dispatchTimeoutMs: 100 })
    expect((await sup2.execute({ release: released.release })).status).toBe('completed')
    expect(await target.readState()).toBe(77)
  })

  it('runs a real 3-node Raft + WASI consensus driver scoped strictly to one topic partition while another topic stays open and eventually consistent', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'chronolog-raft-partition-'))
    const engines = await makeEngines('raft-cft', 3)
    const nodes = await Promise.all(Array.from({ length: 3 }, async (_, i) => {
      const store = await NativeBytesStore.open(join(dir, `p-${i}.sqlite`))
      const device = await openApplicationDevice({ store, create: true })
      return { store, device }
    }))
    nodes.sort((a, b) => a.device.identity.publicKey < b.device.identity.publicKey ? -1 : 1)
    const members = nodes.map(n => n.device.identity.publicKey)
    const ledgerScope = { kind: 'topics' as const, topics: ['ledger'] }
    const SIMPLE_LIST = `export default { reduce(s, tx) { return { ok: true, state: [...(Array.isArray(s) ? s : []), tx.payload] }; }, query(s) { return Array.isArray(s) ? s : []; } };`
    const genesis = await createLogGenesis({
      privateLog: false,
      executionEnvironment: 'on-log',
      creator: { publicKey: members[0]!, administrator: true, writer: true },
      members: members.slice(1).map(pk => ({ publicKey: pk, reader: true, writer: true })),
      consensus: { partition: ledgerScope, members, threshold: 2, driver: { profile: 'raft-cft', engine: engines[0]!.id, faults: 1 } },
      imports: { 'app/list': SIMPLE_LIST },
      topics: { ledger: { module: 'app/list' }, notes: { module: 'app/list' } },
    })
    const sessions: ApplicationSession[] = []
    const drivers: SessionConsensusDriver[] = []
    cleanups.push(async () => {
      for (const d of drivers) d.close()
      for (const s of sessions) await s.close()
      for (const n of nodes) { await n.device.close(); await n.store.close() }
      await rm(dir, { recursive: true, force: true })
    })
    for (let i = 0; i < 3; i++) {
      const s = await createApplicationSession({ device: nodes[i]!.device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
      sessions.push(s)
      drivers.push(await attachConsensusDriver(s, {
        engine: engines[i]!,
        signingKey: nodes[i]!.device.identity.privateKey,
        store: nodes[i]!.store,
        owner: `part-${i}`,
        expectedFence: 0,
        create: true,
        partition: ledgerScope,
      }))
    }
    const syncAll = async () => {
      const snaps = await Promise.all(sessions.map(s => s.exportFacts()))
      for (const s of sessions) for (const snap of snaps) await s.mergeFacts(snap)
      for (const d of drivers) await d.poll()
    }
    const pump = async () => {
      for (let step = 0; step < 64; step++) {
        let delivered = 0
        for (let from = 0; from < 3; from++) {
          for (const wire of await drivers[from]!.outbound()) {
            const targets = wire.message.recipient === null ? [0, 1, 2].filter(i => i !== from) : [members.indexOf(wire.message.recipient)]
            let complete = true
            for (const to of targets) {
              if (to < 0) continue
              const refs = await sessions[from]!.exportFacts()
              await sessions[to]!.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: refs.casNodes, retentions: [], evidence: [] })
              const res = await drivers[to]!.receive(wire)
              if (res.kind !== 'received' && res.kind !== 'retired' && res.kind !== 'invalid') complete = false
            }
            if (complete) { await drivers[from]!.acknowledge(wire); delivered++ }
          }
        }
        for (const d of drivers) await d.poll()
        if (delivered === 0) break
      }
    }

    await drivers[0]!.campaign()
    await pump()
    const leader = drivers.findIndex(d => d.status().leader)
    expect(leader).toBeGreaterThanOrEqual(0)

    // Author both an open `notes` op and a settled `ledger` op, then settle ONLY `ledgerScope` via Raft under asymmetric partition + drops + follower crash/reopen!
    await (await sessions[0]!.submit({ updates: [{ topic: 'notes', input: 'open-draft-1' }], authorTimestampMs: 5n })).materialized()
    await (await sessions[leader]!.submit({ updates: [{ topic: 'ledger', input: 'settled-tx-1' }], authorTimestampMs: 10n })).materialized()
    await syncAll()
    expect((await drivers[leader]!.propose({ throughMs: 10 })).kind).toBe('proposed')

    // Partition follower 2 out and drop 25% of frames across 4 chaos rounds, then crash & reopen follower 1 before healing!
    const followerToReopen = leader === 1 ? 0 : 1
    const isolatedFollower = [0, 1, 2].find(idx => idx !== leader && idx !== followerToReopen)!
    const partRng = mulberry32(0x7091C5)
    for (let step = 0; step < 4; step++) {
      const online = [leader, followerToReopen]
      for (const from of online) {
        for (const wire of await drivers[from]!.outbound()) {
          const targets = wire.message.recipient === null
            ? online.filter(i => i !== from)
            : [members.indexOf(wire.message.recipient)].filter(i => online.includes(i))
          for (const to of targets) {
            if (partRng() < 0.25) continue
            const refs = await sessions[from]!.exportFacts()
            await sessions[to]!.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: refs.casNodes, retentions: [], evidence: [] })
            await drivers[to]!.receive(wire)
          }
        }
      }
      for (const idx of online) { await drivers[idx]!.tick(); await drivers[idx]!.poll() }
    }
    // Crash & cold reopen follower mid-partition, then heal isolated follower 2 and pump to quiescence!
    drivers[followerToReopen]!.close()
    await sessions[followerToReopen]!.close()
    nodes[followerToReopen]!.device = await openApplicationDevice({ store: nodes[followerToReopen]!.store })
    const reopenedSession = await createApplicationSession({ device: nodes[followerToReopen]!.device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
    sessions[followerToReopen] = reopenedSession
    drivers[followerToReopen] = await attachConsensusDriver(reopenedSession, {
      engine: engines[followerToReopen]!,
      signingKey: nodes[followerToReopen]!.device.identity.privateKey,
      store: nodes[followerToReopen]!.store,
      owner: `part-${followerToReopen}-reopen`,
      expectedFence: 1,
      partition: ledgerScope,
    })
    await syncAll()
    await pump()
    // Ensure a leader is active after reopen, and verify settled read view + convergence on ALL 3 nodes (including previously isolated node).
    const activeLeader = drivers.findIndex(d => d.status().leader)
    const readNode = activeLeader >= 0 ? activeLeader : leader

    // Author another open `notes` write on isolated follower while requesting a linearizable fresh read on `ledgerScope`!
    await (await sessions[isolatedFollower]!.submit({ updates: [{ topic: 'notes', input: 'open-draft-2' }], authorTimestampMs: 7n })).materialized()
    const req = await drivers[readNode]!.beginRead()
    if (!('format' in req)) throw new Error(`expected read requirement: ${JSON.stringify(req)}`)
    await pump()
    const fresh = await drivers[readNode]!.readView(req)
    expect(fresh.kind).toBe('ready')
    if (fresh.kind === 'ready') {
      try {
        expect(fresh.capture.stability).toBe('prefix')
        expect(await fresh.capture.view.query('ledger', null)).toEqual(['settled-tx-1'])
      } finally {
        fresh.capture.release()
      }
    }
    await syncAll()
    for (let i = 0; i < 3; i++) {
      expect((await sessions[i]!.query('notes', null)).value).toEqual(['open-draft-1', 'open-draft-2'])
      expect((await sessions[i]!.query('ledger', null)).value).toEqual(['settled-tx-1'])
    }
  })
})
