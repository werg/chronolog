import { expect } from 'vitest'
import { bytesToHex, NO_STEP } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { MemoryBytesStore } from '@chronolog/records'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import type { SettlementKey } from './log-anchors.js'
import type { BatchVerdict, MemberEquivocation, SequenceCommitteeOptions, SequenceCommitteeStatus } from './sequence-committee.js'
import { SequenceRuntime, type SequenceBinding } from './sequence-runtime.js'
import {
  sequenceBatchDigest, sequenceCommitteeId, sequenceGenesis,
  type BatchState, type bftPolicy, type SequenceBatch, type SequenceCertificate, type SequenceChain, type SequencePolicy,
} from './settled-sequence.js'

export const LOG = 'a'.repeat(64), DOMAIN = 'pay'
export const factId = (n: number) => n.toString(16).padStart(64, '0')
export const keys = Array.from({ length: 7 }, (_, i) => {
  const signingSeed = new Uint8Array(32).fill(i + 1)
  return { signingSeed, key: bytesToHex(mldsa65PublicKeyFromSeedSync(signingSeed)) }
})

/** Time that moves only when the network is quiet. */
export class Clock {
  time = 1_000_000
  readonly timers = new Set<{ at: number; run: () => void }>()
  now = () => this.time
  after = (ms: number, run: () => void) => {
    const timer = { at: this.time + ms, run }
    this.timers.add(timer)
    return () => { this.timers.delete(timer) }
  }
  /** Fire the next timer due at or before `until`. */
  next(until: number): boolean {
    const due = [...this.timers].filter(t => t.at <= until).sort((a, b) => a.at - b.at)[0]
    if (due === undefined) return false
    this.time = Math.max(this.time, due.at)
    this.timers.delete(due)
    due.run()
    return true
  }
}

/** What `signer` signed in the log, opened anew, which shuts out whoever had it open. */
export const journalIn = (store: MemoryBytesStore, signer: string, create?: true | 'lost', logId = LOG): Promise<ProtocolStepJournal> =>
  ProtocolStepJournal.open({ store, logId, signer, owner: 'test', ...(create === undefined ? {} : { create }) })

/** What a committee's members run. */
export interface Driver { poke(): void; receive(frame: Uint8Array, from?: unknown): void; settled(): Promise<void>; status(): SequenceCommitteeStatus; close(): void }
export interface Kind<D extends Driver> {
  readonly policy: typeof bftPolicy
  readonly open: (options: SequenceCommitteeOptions) => Promise<D>
  readonly engine: () => ProtocolEngineFactory
}

export interface Member<D extends Driver> {
  readonly index: number
  readonly store: MemoryBytesStore
  /** As its driver has it open. */
  journal: ProtocolStepJournal | null
  chain: SequenceChain
  readonly settled: SequenceBatch[]
  readonly certificates: SequenceCertificate[]
  readonly facts: Set<string>
  readonly equivocations: MemberEquivocation[]
  driver: D | null
  /** The number in the entry it wrote after it lost its journal. */
  number: string | null
  /** The application's state at a height, where the policy asks for it; null while this member does not know it. */
  appState: (height: number) => string | null
  /** New keys for the state that this member holds. */
  stateKeys: readonly number[]
  /** How far this member's clock is from the network's. */
  skew: number
  /** How far ahead of its clock this member dates its batches: a lie, which its own driver lets pass. */
  ahead: number
}

/** The state every member that computes it right gets at a height. */
export const stateAt = (height: number) => (0xa000 + height).toString(16).padStart(64, '0')

/** What every test's domain runs, and the authority's state. */
export const PROGRAMS = 'c'.repeat(64), AUTHORITY = 'd'.repeat(64)
export const stateNamed = (root: string, format = 'test/state/v1'): BatchState => ({ format, root, key: 0, authority: AUTHORITY })
/** The next batch over `chain`. */
export const batchOver = (chain: Pick<SequenceChain, 'height' | 'head'>, batch: Pick<SequenceBatch, 'atMs' | 'ids'> & Partial<SequenceBatch>): SequenceBatch =>
  ({ height: chain.height + 1, prev: chain.head, step: NO_STEP, authorityMs: batch.atMs, programs: PROGRAMS, ...batch })

/** A committee over a network that loses whatever `cut` says, with every member's chain kept as a session would. */
export class Network<D extends Driver> {
  readonly clock = new Clock()
  readonly members: Member<D>[]
  readonly policy: SequencePolicy
  readonly frames: { from: number; to: number; frame: Uint8Array }[] = []
  /** Every frame ever sent. */
  readonly sent: { from: number; frame: Uint8Array }[] = []
  cut: (from: number, to: number) => boolean = () => false
  constructor(readonly kind: Kind<D>, readonly weights: readonly number[], options: Parameters<typeof bftPolicy>[1] = {}) {
    const policyKeys: SettlementKey[] = weights.map((weight, i) => weight === 1 ? keys[i]!.key : { key: keys[i]!.key, weight })
    this.policy = kind.policy(policyKeys, { intervalMs: 0, ...options })
    this.members = weights.map((_, index) => ({
      index, store: new MemoryBytesStore(), journal: null, chain: sequenceGenesis(LOG, DOMAIN), settled: [], certificates: [], facts: new Set(), equivocations: [], driver: null, number: null, appState: stateAt, stateKeys: [], skew: 0, ahead: 0,
    }))
  }
  get committee() { return sequenceCommitteeId(LOG, DOMAIN, this.policy, NO_STEP, 0) }
  async start(index: number, options: { create?: true | 'lost'; seed?: number } = { create: true }): Promise<D> {
    const m = this.members[index]!, signer = keys[index]!
    m.journal = await journalIn(m.store, signer.key, options.create)
    m.driver = await this.kind.open({
      logId: LOG, domain: DOMAIN, policy: m.ahead > 0 ? { ...this.policy, maxLeadMs: this.policy.maxFutureSkewMs } : this.policy, step: NO_STEP, epoch: 0, signer, engine: this.kind.engine(), journal: m.journal, clock: { now: () => this.clock.now() + m.skew, after: this.clock.after },
      host: {
        chain: () => m.chain,
        stateKeys: () => m.stateKeys.filter(key => key > m.chain.stateKey),
        propose: (chain, agreed = () => true) => {
          const root = this.policy.stateBefore === undefined ? undefined : m.appState(chain.height)
          const open = [...m.facts].filter(id => !m.settled.some(b => b.ids.includes(id))).sort()
          const atMs = Math.max(chain.atMs + 1, this.clock.now() + m.skew + m.ahead)
          if (open.length === 0) return null
          return root === null ? 'app-state' : batchOver(chain, { atMs, ids: open, ...(root === undefined ? {} : { stateBefore: { ...stateNamed(root, this.policy.stateBefore), key: Math.max(chain.stateKey, ...m.stateKeys.filter(agreed)) } }) })
        },
        appState: chain => m.appState(chain.height),
        validate: (batch, chain): BatchVerdict => batch.ids.every(id => m.facts.has(id)) && ((batch.stateBefore?.key ?? 0) <= chain.stateKey || m.stateKeys.includes(batch.stateBefore!.key)) ? 'valid' : 'wait',
        decided: c => { this.settle(m, c); for (const other of this.members) if (other !== m && !this.cut(index, other.index)) this.settle(other, c) },
        send: (frame, to) => {
          this.sent.push({ from: index, frame })
          for (const other of this.members) if (other !== m && (to === undefined || to === other.index)) this.frames.push({ from: index, to: other.index, frame })
        },
        equivocation: proof => { m.equivocations.push(proof) },
        ownEntry: number => {
          m.number = number
          if (!m.facts.has(number)) for (const other of this.members) if (other === m || !this.cut(index, other.index)) { other.facts.add(number); other.driver?.poke() }
          return m.settled.find(b => b.ids.includes(number))?.height ?? null
        },
      },
    })
    return m.driver
  }
  /** A session settles a certificate once it is the next one, and tells its driver. */
  settle(m: Member<D>, c: SequenceCertificate): void {
    if (!m.certificates.some(x => x.batch.height === c.batch.height)) m.certificates.push(c)
    if (c.batch.height !== m.chain.height + 1) return
    expect(c.batch.prev).toBe(m.chain.head)
    m.chain = { height: c.batch.height, head: sequenceBatchDigest(LOG, DOMAIN, c.batch), atMs: c.batch.atMs, authorityMs: c.batch.authorityMs, floorMs: 0, stateKey: c.batch.stateBefore?.key ?? m.chain.stateKey }
    m.settled.push(c.batch)
    m.driver?.poke()
  }
  fact(n: number, to: readonly { readonly facts: Set<string>; readonly driver: Driver | null }[] = this.members): void { for (const m of to) { m.facts.add(factId(n)); m.driver?.poke() } }
  async quiet(): Promise<void> {
    for (;;) {
      for (const m of this.members) await m.driver?.settled()
      const batch = this.frames.splice(0)
      if (batch.length === 0) return
      for (const f of batch) if (!this.cut(f.from, f.to)) this.members[f.to]!.driver?.receive(f.frame, f.from)
    }
  }
  /** Run until `done`, or for `ms` of the network's time. */
  async run(ms: number, done: () => boolean = () => false): Promise<void> {
    const until = this.clock.time + ms
    for (;;) {
      await this.quiet()
      if (done() || !this.clock.next(until)) break
    }
  }
  settledBy(height: number, who: readonly { readonly chain: SequenceChain }[] = this.members): () => boolean { return () => who.every(m => m.chain.height >= height) }
  close(): void { for (const m of this.members) m.driver?.close() }
}

/** The pinned verifier's answer: nothing the driver says about itself counts. */
export async function verified(net: { readonly policy: SequencePolicy }, c: SequenceCertificate): Promise<boolean> {
  const binding: SequenceBinding = { from: 0, policy: net.policy, program: SEQUENCE_PROGRAM, step: NO_STEP }
  return await new SequenceRuntime({ logId: LOG }).take(c, [binding]) === 'added'
}
