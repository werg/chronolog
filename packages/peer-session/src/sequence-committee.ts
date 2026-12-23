/**
 * What a member of a committee needs that settles the batches of one `settled-sequence` domain,
 * whichever driver it runs (docs/CONSENSUS_ENGINES.md): `BatchVoter` for `bft-qc`, `CrashCommittee` for
 * `crash-quorum`. Neither knows a session. The host tells it where the chain stands, what could settle
 * next and whether a peer's batch is acceptable, and carries its frames, which may be lost, repeated,
 * reordered or forged.
 */
import type { StepName } from '@chronolog/authority'
import { assertKnownOptions, optionKeys, utf8 } from '@chronolog/canonical'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import type { BytesStore } from '@chronolog/records'
import { systemClock, type AgreementKind, type AgreementTiming, type AnswerVerdict, type CommitteeClock } from './agreement.js'
import type { ByteReader, ByteWriter } from './finality-call.js'
import {
  maxLeadOf, certificateProblem, sequenceId, sequenceMembers,
  type SequenceBatch, type SequenceCertificate, type SequenceChain, type SequencePolicy,
} from './settled-sequence.js'

/** What a member makes of a batch. `wait`: a fact or an authority cut is missing; it is asked again on `poke`. */
export type BatchVerdict = AnswerVerdict

/** Two signed messages of one member for one place: proof that it broke the protocol. */
export interface MemberEquivocation {
  readonly member: string
  readonly height: number
  readonly round: number
  readonly step: AgreementKind | 'commit'
  /** The two frames, as sent: each verifies on its own. */
  readonly frames: readonly [Uint8Array, Uint8Array]
}

/** What the driver needs of its surroundings. It calls none of these before `open` has resolved. */
export interface SequenceCommitteeHost {
  /** Where the chain this device settled stands. */
  chain(): SequenceChain
  /**
   * The whole batch to propose over `chain`: null while there is nothing to settle, `app-state` while the application's
   * state it has to name is not known here (`appState`). Members with nothing to settle stay quiet.
   * `agreed`: whether enough members hold a new state key, where the driver knows (`stateKeys`).
   */
  propose(chain: SequenceChain, agreed?: (key: number) => boolean): SequenceBatch | 'app-state' | null | Promise<SequenceBatch | 'app-state' | null>
  /**
   * The application's state over everything final at `chain`, or null while this device does not know
   * it. One value for one chain head, for good; before a private domain's first batch, for the `key` that batch names.
   * Asked only under a policy with `stateBefore`.
   */
  appState?(chain: SequenceChain, format: string, key?: number): string | null
  /** Judge a peer's batch over `chain`. Its height, `prev`, times, form and the application's state are checked already. */
  validate(batch: SequenceBatch, chain: SequenceChain): BatchVerdict | Promise<BatchVerdict>
  /** The new state keys this member holds, for a driver whose members tell each other. */
  stateKeys?(): readonly number[]
  /** This member puts `batch` to the vote (what `propose` gave). */
  proposed?(batch: SequenceBatch): void
  /** A height is decided: keep the certificate, publish it, settle it and `poke`. May be called again after a restart. */
  decided(certificate: SequenceCertificate): void | Promise<void>
  /** Send a frame to one peer (the `from` of a frame it sent) or to every other member. */
  send(frame: Uint8Array, to?: unknown): void
  equivocation?(proof: MemberEquivocation): void
  /**
   * This member's journal was lost, or is an old copy (`bft-qc`). Write an entry of its own with this random
   * number into the domain, unless it is there. The answer is the height of the batch that holds it, or
   * null until then. A batch after that one was made after the loss, so the member votes again there.
   * Without this a member that lost its journal needs a new key.
   */
  ownEntry?(number: string): number | null
}

export type { CommitteeClock }
export { systemClock }

export interface CommitteeTiming extends AgreementTiming {
  /** How often a member still deciding asks for what it lacks. */
  readonly wantMs: number
  /** One tick of Raft (`CrashCommittee`): a leader is heard every 2, and missed after 10 to 19. */
  readonly tickMs: number
}
export const DEFAULT_COMMITTEE_TIMING: CommitteeTiming = Object.freeze({ proposeMs: 3_000, voteMs: 1_000, roundMs: 500, wantMs: 1_000, tickMs: 250 })

export interface SequenceCommitteeOptions {
  readonly logId: string
  readonly domain: string
  /** A policy of the driver's kind, the log's last step under it, and the authority position its binding is in force from. */
  readonly policy: SequencePolicy
  readonly step: StepName
  readonly epoch: number
  /** This member's signing seed. Its public key must be in the policy. */
  readonly signer: { readonly key: string; readonly signingSeed: Uint8Array }
  readonly engine: ProtocolEngineFactory
  readonly store: BytesStore
  /** Names this writer in the journal; opening it shuts out whoever had it before. */
  readonly owner: string
  /**
   * Start a new journal. Only for a key that has never voted on this domain. A `bft-qc` member whose
   * journal is lost opens without it, and votes again behind an entry of its own (`ownEntry`). A
   * `crash-quorum` one can't (`CONSENSUS_SAFETY_STATE_MISSING`), and needs a new key.
   */
  readonly create?: true
  readonly host: SequenceCommitteeHost
  readonly clock?: CommitteeClock
  readonly timing?: Partial<CommitteeTiming>
}
const OPTIONS = optionKeys<SequenceCommitteeOptions>()(['logId', 'domain', 'policy', 'step', 'epoch', 'signer', 'engine', 'store', 'owner', 'create', 'host', 'clock', 'timing'])
const TIMING = optionKeys<CommitteeTiming>()(['proposeMs', 'voteMs', 'roundMs', 'wantMs', 'tickMs'])

/** A batch this member gave no vote, because it names another application state than this device's. */
export interface AppStateMismatch {
  readonly height: number
  readonly own: string
  readonly proposed: string
}

/** Weights, and keys of members. */
export type CommitteeWaiting =
  /** After a start: for what the others have of this member. */
  | { readonly state: 'asking'; readonly answered: number; readonly needed: number; readonly silent: readonly string[] }
  /** This member's journal is lost. It votes again behind the batch that holds its own entry, or under a new key where the host can't write one. */
  | { readonly state: 'journal-lost'; readonly until: 'next-batch' | 'new-key' }
  /** So many journals are lost that those left can't settle this batch: it takes a step of the log. */
  | { readonly state: 'needs-step'; readonly lost: readonly string[]; readonly needed: number }

export interface SequenceCommitteeStatus {
  readonly height: number
  /** `idle`: nothing to settle. `behind`: this member left the height already and waits for its certificate. `silent`: `waiting` says for what. `stopped`: it gives no more votes at this height (`error`), and the others settle it. */
  readonly phase: 'idle' | 'silent' | 'deciding' | 'decided' | 'behind' | 'stopped' | 'failed' | 'closed'
  readonly round: number | null
  readonly error: string | null
  /** What an operator can do something about, or null. Always null for Raft. */
  readonly waiting: CommitteeWaiting | null
  /**
   * Null under a policy without `stateBefore`. `known`: this device knows its state at the chain's head;
   * until it does it neither proposes nor votes. `mismatch`: the last one seen since the driver opened.
   */
  readonly appState: { readonly known: boolean; readonly mismatch: AppStateMismatch | null } | null
}

/** Little-endian u64 as two halves: heights stay below 2^53. */
export function readHeight(r: ByteReader): number {
  const lo = r.u32(), n = r.u32() * 2 ** 32 + lo
  if (!Number.isSafeInteger(n) || n < 1) throw new Error('COMMITTEE_FRAME_INVALID: height')
  return n
}
/** A batch in a frame, whose head states the height. */
export function writeBatch(w: ByteWriter, b: SequenceBatch): ByteWriter {
  const s = b.stateBefore
  w.id(b.prev).u32(b.step.number).id(b.step.hash).time(b.atMs).time(b.authorityMs).id(b.programs).u32(b.ids.length)
  for (const id of b.ids) w.id(id)
  return s === undefined ? w.u8(0) : w.u8(1).bytes(utf8(s.format)).id(s.root).u32(s.key).id(s.authority)
}
export function readBatch(r: ByteReader, height: number): SequenceBatch {
  const prev = r.id(), step = { number: r.u32(), hash: r.id() }, atMs = r.time(), authorityMs = r.time(), programs = r.id()
  const ids = Array.from({ length: r.count(32) }, () => r.id())
  const flag = r.u8()
  if (flag > 1) throw new Error('COMMITTEE_FRAME_INVALID: batch')
  return { height, prev, step, atMs, authorityMs, programs, ids, ...(flag === 1 ? { stateBefore: { format: new TextDecoder().decode(r.bytes()), root: r.id(), key: r.u32(), authority: r.id() } } : {}) }
}

export function checkCommitteeOptions(options: SequenceCommitteeOptions, driver: { readonly kind: SequencePolicy['kind']; readonly profile: string; readonly name: string }): void {
  assertKnownOptions(options, OPTIONS, driver.name)
  assertKnownOptions(options.timing ?? {}, TIMING, 'committee timing')
  if (options.policy.kind !== driver.kind) throw new Error(`COMMITTEE_POLICY_UNSUPPORTED: a ${driver.kind} policy`)
  if (options.engine.manifest.profile !== driver.profile) throw new Error(`COMMITTEE_ENGINE_UNSUPPORTED: a ${driver.profile} engine`)
  if (!sequenceMembers(options.policy).some(m => m.key === options.signer.key)) throw new Error('COMMITTEE_MEMBER_REQUIRED: the signer is not in the policy')
}

/** One journal per domain and key: members of several domains run side by side. */
/** `lost`: what a new journal says under a key that may have voted already; without it such a one is refused. */
export async function openCommitteeJournal(options: SequenceCommitteeOptions, lost?: { readonly records: readonly { readonly key: string; readonly value: unknown }[] }): Promise<ProtocolStepJournal> {
  const identity = { store: options.store, logId: sequenceId(options.logId, options.domain), signer: options.signer.key }
  const fence = await ProtocolStepJournal.fenceOf(identity)
  return ProtocolStepJournal.open({ ...identity, owner: options.owner, expectedFence: fence ?? 0, ...(fence !== null ? {} : options.create === true ? { create: true as const } : lost !== undefined ? { create: lost } : {}) })
}

/** Take part at `height` and never below it again; the answer is the new floor. The journals of heights left behind go. */
export async function enterHeight(journal: ProtocolStepJournal, committee: string, height: number, floor: number): Promise<number> {
  // After a write whose outcome is unknown, what the journal reads back may not be durable yet:
  // nothing is resumed, so nothing signed, until it is opened again
  await journal.assertCurrent()
  if (height <= floor && await journal.get(`${committee}/height`) !== null) return floor
  await journal.write([{ key: `${committee}/height`, value: height }])
  const old = (await journal.entries(`${committee}/`)).filter(e => e.key !== `${committee}/height` && !e.key.startsWith(`${committee}/${height}/`))
  for (let i = 0; i < old.length; i += 100) await journal.write(old.slice(i, i + 100).map(e => ({ key: e.key, value: null })))
  return height
}

/** The application's state here at `chain`; null while it is not known. */
export function ownAppState({ host, policy }: SequenceCommitteeOptions, chain: SequenceChain, batch?: SequenceBatch): string | null {
  return policy.stateBefore === undefined ? null : host.appState?.(chain, policy.stateBefore, batch?.stateBefore?.key) ?? null
}

/** What `batch` over `chain` names where this member knows another state; null while they agree or it knows none. */
export function otherAppState(options: SequenceCommitteeOptions, chain: SequenceChain, batch: SequenceBatch): AppStateMismatch | null {
  const own = batch.stateBefore === undefined ? null : ownAppState(options, chain, batch)
  return own === null || own === batch.stateBefore!.root ? null : { height: batch.height, own, proposed: batch.stateBefore!.root }
}

/**
 * How long until this member may begin the height after `chain` by itself; null with nothing to
 * settle. A batch's time is past the last one's, and no honest member dates one ahead of its clock.
 */
export async function beginsIn(options: SequenceCommitteeOptions, now: number, retryMs: number, chain: SequenceChain): Promise<number | null> {
  const due = chain.atMs + Math.max(1, options.policy.intervalMs) - now
  if (due > 0) return due
  const batch = await options.host.propose(chain)
  // The host may say sooner that it knows the state
  return batch === null ? null : batch === 'app-state' ? retryMs : 0
}

/** What `batchVerdict` found on the way. */
export interface VerdictNotes {
  mismatch(m: AppStateMismatch): void
  /** The batch waits for this member's clock alone, for `ms` more. */
  early?(ms: number): void
}

/** What a member makes of a batch over `chain`: its place, form, time and application state here, the rest by the host. */
export async function batchVerdict(options: SequenceCommitteeOptions, now: number, chain: SequenceChain, batch: SequenceBatch, seen: VerdictNotes): Promise<BatchVerdict> {
  if (batch.height !== chain.height + 1 || batch.prev !== chain.head || batch.atMs <= chain.atMs || batch.authorityMs < chain.authorityMs) return 'invalid'
  if (certificateProblem({ v: 1, logId: options.logId, domain: options.domain, batch, proof: new Uint8Array() }) !== null) return 'invalid'
  if (batch.stateBefore?.format !== options.policy.stateBefore) return 'invalid'
  // A proposer's clock may run ahead of this one, or it lies: the batch waits for the rest, and is not
  // given up, so a clock that is far behind delays its member's votes and loses none
  const early = batch.atMs - now - maxLeadOf(options.policy)
  if (early > 0) { seen.early?.(early); return 'wait' }
  if (batch.stateBefore !== undefined) {
    // Not known yet is no mismatch: `invalid` could give up a batch this member would certify in a moment
    if (ownAppState(options, chain, batch) === null) return 'wait'
    const other = otherAppState(options, chain, batch)
    if (other !== null) { seen.mismatch(other); return 'invalid' }
  }
  return await options.host.validate(batch, chain)
}

export function appStateStatus(options: SequenceCommitteeOptions, mismatch: AppStateMismatch | null): SequenceCommitteeStatus['appState'] {
  return options.policy.stateBefore !== undefined ? { known: ownAppState(options, options.host.chain()) !== null, mismatch } : null
}
