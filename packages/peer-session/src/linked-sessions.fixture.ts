import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { decodeAnyEntry, decodeKernelCbor, type DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { admitAs, AUTHORITY_DOMAIN } from './datalog-authority.js'
import { give } from './entries.fixture.js'
import { votedOn } from './entry-log.js'
import { committeePolicy } from './log-anchors.js'
import { memoryFrameLanePair, PeerFactLink, type PeerFactMessage } from './log-peer-facts.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import type { LogSessionOptions } from './log-session-types.js'
import { loadCommitteeEngine } from './native.js'
import { steppedClock } from './stepped-clock.fixture.js'

/** Sessions of the voters of one log, and of others, on links that stay, as a mesh keeps them. What each message costs is counted. */
const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state as readonly unknown[] : []), input] } },
}
const START = 1_766_400_000_000
type Identity = ReturnType<typeof createLogIdentity>
export interface Device { readonly identity: Identity; readonly store: MemoryBytesStore; session: LogSession; readonly stops: Map<Device, () => void> }

export async function linkedSessions(n: number, others = 0, linked: (a: number, b: number) => boolean = () => true, options: Pick<LogSessionOptions, 'validates' | 'tagsFrom'> & { readonly roots?: boolean } = {}, topics: readonly string[] = ['one', 'two']) {
  const { roots = false, ...sessionOptions } = options
  const clock = steppedClock(START), owner = createLogIdentity(), k = Array.from({ length: n }, () => createLogIdentity()).sort((a, b) => (a.id < b.id ? -1 : 1)), ids = k.map(x => x.publicKeyHex)
  const extra = Array.from({ length: others }, () => createLogIdentity())
  const { genesis, entries } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t,
    ...(roots ? { signers: { roots: { keys: k.map(x => x.id), quorum: 'majority' } } } : {}),
    domains: [{ domain: 'notes', isDefaultDomain: true, topics, finality: committeePolicy(ids, 'majority', { settles: 'topics' }) }],
    initialAuthority: [
      ...k.flatMap((x, i) => [...admitAs(x.publicKeyHex, 'writer', `voter-${i}`), { relation: 'member_wrap_key' as const, principalHex: x.publicKeyHex, wrapKeyHex: bytesToHex(x.wrapPublicKey) }]),
      ...extra.flatMap((x, i) => [...admitAs(x.publicKeyHex, 'reader', `reader-${i}`), { relation: 'member_wrap_key' as const, principalHex: x.publicKeyHex, wrapKeyHex: bytesToHex(x.wrapPublicKey) }]),
    ],
    finality: committeePolicy(ids, 'majority', { quietMs: 100, intervalMs: 0 }),
  })
  const sent: { readonly from: Identity; readonly to: Identity; readonly message: PeerFactMessage; readonly bytes: number }[] = []
  const open = async (identity: Identity, store = new MemoryBytesStore()): Promise<Device> => {
    const session = await LogSession.open({
      logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], store, ...sessionOptions, now: clock.now, after: clock.after, engine: loadCommitteeEngine,
      initialBindings: genesis.domains.flatMap(d => d.topics.map(topic => ({ domain: d.domain, topic, programHash: LIST.hash, initialState: [] }))),
    })
    return { identity, store, session, stops: new Map() }
  }
  const devices = await Promise.all([...k, ...extra].map(identity => open(identity)))
  for (const d of devices) await give(d.session, AUTHORITY_DOMAIN, entries)
  const links: { readonly facts: PeerFactLink; readonly lane: { queued(): number }; readonly over: AbortSignal }[] = []
  let wrong: Error | null = null
  const quiet = async (): Promise<void> => {
    for (let still = 0; still < 3;) {
      if (wrong !== null) throw wrong
      await new Promise(r => setTimeout(r, 1))
      for (const { facts } of links) await facts.settled()
      still = links.some(({ facts, lane, over }) => !over.aborted && (facts.busy || lane.queued() > 0)) ? 0 : still + 1
    }
  }
  /** Link the two as the mesh does: what comes to one goes on to the other. */
  const link = (a: Device, b: Device): void => {
    const lanes = memoryFrameLanePair(), stop = new AbortController()
    const ends = ([[a, b, lanes[0]], [b, a, lanes[1]]] as const).map(([self, peer, lane], i) => {
      const send = lane.send.bind(lane)
      lane.send = frame => { sent.push({ from: self.identity, to: peer.identity, message: decodeKernelCbor(frame) as PeerFactMessage, bytes: frame.length }); return send(frame) }
      const facts = new PeerFactLink({ session: self.session, lane, peerMayRead: () => true, selfReads: () => true, initiator: i === 0, signal: stop.signal, peer: peer.identity.id, onViolation: error => { wrong ??= error } })
      const off = self.session.onPeerFacts(({ domain, copies, source, from }) => {
        if (source === 'store' || facts === from) return
        const on = votedOn(domain)
        if (on === null) facts.push(domain, copies); else facts.pushVotes(on, copies)
      })
      stop.signal.addEventListener('abort', off)
      links.push({ facts, lane, over: stop.signal })
      return facts
    })
    for (const facts of ends) facts.start()
    for (const [d, other] of [[a, b], [b, a]] as const) d.stops.set(other, () => { stop.abort() })
  }
  for (const [i, a] of devices.entries()) for (const [j, b] of devices.entries()) if (i < j && linked(i, j)) link(a, b)
  /** Time goes on by `ms` at once, until `done`. How long that took by the clock. */
  const until = async (done: () => boolean, ms = 50, turns = 600): Promise<number> => {
    const from = clock.t
    for (let turn = 0; turn < turns; turn++) {
      if (done()) return clock.t - from
      clock.t += ms
      for (const d of devices) await d.session.publishVotes()
      await quiet()
    }
    throw new Error(`not in ${turns} turns: ${JSON.stringify(devices.map(({ session: s }) => [s.finality('authority').finalThroughMs, s.finality('notes').finalThroughMs, s.votingError]))}`)
  }
  const cost = (t: PeerFactMessage['t']) => sent.filter(m => m.message.t === t)
  return { clock, owner, entries, devices, open, link, quiet, until, sent, cost }
}
export const write = async (d: Device, topic: string, text: string): Promise<string> => (await d.session.authorCommand({ domain: 'notes', topic, command: 'add', input: text })).factId
/** Whether `ids` came so far with all of them; what is final was accepted. */
export const all = (devices: readonly Device[], at: 'accepted' | 'final', ...ids: string[]) => () => devices.every(({ session }) => ids.every(id => { const is = session.factStatus('notes', id); return is === at || is === 'final' }))
export const states = (d: Device) => ['one', 'two'].map(t => d.session.getEngine('notes').getTopicState(t))
export const unsigned = (entry: Uint8Array): boolean => decodeAnyEntry(entry).seal === null

