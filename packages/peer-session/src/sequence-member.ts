/**
 * This device's seat in the committees of a `settled-sequence` domain (docs/CONSENSUS_ENGINES.md).
 *
 * `joinCommittee` runs the committee driver of whichever `bft-qc` (Malachite) or `crash-quorum`
 * (Raft) binding certifies the session's next height while the session's ordering key is in it, and none
 * otherwise. A rotation closes the driver of the old committee and opens one for the new. A driver and
 * its engine load when the device first takes such a seat: a session that joins no committee loads none.
 *
 * Where the domain's policy asks for the application's state (`SequencePolicy.stateBefore`), attach it to
 * the session first (`LogSession.attachAppState`): a member that does not know it certifies nothing.
 *
 * The driver's only way into the session is a certificate (`LogSession.ingestCertificates`), judged
 * like a stranger's. Its frames go over the session's links to other members; certificates reach
 * everyone, members that were away included, by the links' own certificate exchange.
 */
import { assertKnownOptions, optionKeys, sameStep, type StepName } from '@chronolog/canonical'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import type { LogSession } from './log-session.js'
import type { CrashCommittee } from './crash-committee.js'
import type { BatchVoter } from './batch-voter.js'
import type { CommitteeClock, CommitteeTiming, MemberEquivocation, SequenceCommitteeStatus } from './sequence-committee.js'
import { certificateSigners, sequenceCommitteeId, type SequencePolicy } from './settled-sequence.js'

export type CommitteeKind = 'bft-qc' | 'crash-quorum'

/**
 * The engine a committee of `kind` runs (Malachite or Raft) from the bytes of this package's
 * `engine.wasm`, which must be the build this version pins. Loaded and compiled only here.
 */
export async function createCommitteeEngine(kind: CommitteeKind, bytes: Uint8Array): Promise<ProtocolEngineFactory> {
  const [{ createWasiProtocolEngine }, { PROTOCOL_ENGINE_MANIFESTS }] = await Promise.all([
    import(/*! @chronolog-lazy */ '@chronolog/materializer/protocol-wasi'), import(/*! @chronolog-lazy */ '@chronolog/materializer/protocol-artifacts'),
  ])
  return createWasiProtocolEngine({ bytes, manifest: kind === 'bft-qc' ? PROTOCOL_ENGINE_MANIFESTS.bft : PROTOCOL_ENGINE_MANIFESTS.raft })
}

export interface CommitteeMemberOptions {
  readonly domain: string
  /** The engine of the policy's kind, or how to load it once a seat is taken: `loadCommitteeEngine` of `./native`, or `createCommitteeEngine` over bytes the caller fetches. */
  readonly engine: ProtocolEngineFactory | ((kind: CommitteeKind) => Promise<ProtocolEngineFactory>)
  readonly clock?: CommitteeClock
  readonly timing?: Partial<CommitteeTiming>
  readonly onEquivocation?: (proof: MemberEquivocation) => void
}
const OPTIONS = optionKeys<CommitteeMemberOptions>()(['domain', 'engine', 'clock', 'timing', 'onEquivocation'])

export interface CommitteeMember {
  /** The driver's state (`appState` tells a member that does not know its application's state, or saw another one); null while the session's ordering key has no seat at the next height. `error` says why a seat could not be taken. */
  status(): { readonly committee: SequenceCommitteeStatus | null; readonly error: string | null }
  /** Resolves when everything given to the driver so far is dealt with. */
  settled(): Promise<void>
  close(): Promise<void>
}

const after = (ms: number, run: () => void): (() => void) => {
  const timer = setTimeout(run, Math.min(ms, 2 ** 31 - 1))
  ;(timer as { unref?: () => void }).unref?.()
  return () => clearTimeout(timer)
}

/** Take part in `options.domain`'s committees with `session`'s ordering key (`ORDERING_KEY_MISSING` without one), whose votes stand in the session's `signing` journal (`SIGNING_JOURNAL_MISSING`). Rejects when a seat it has now cannot be taken. */
export async function joinCommittee(session: LogSession, options: CommitteeMemberOptions): Promise<CommitteeMember> {
  assertKnownOptions(options, OPTIONS, 'joinCommittee')
  const { domain } = options, { orderingKey, signing } = session
  if (orderingKey === null) throw new Error('ORDERING_KEY_MISSING: a session votes with its orderingKey')
  // It must outlast the process: a member that forgets what it voted for could vote twice at one height
  if (signing === null) throw new Error('SIGNING_JOURNAL_MISSING: a session votes only with a journal of what its orderingKey signed (`signing`)')
  const side = await session.sequenceHost(domain)
  const clock = options.clock ?? { now: side.now, after }
  let driver: BatchVoter | CrashCommittee | null = null
  /** The committee the driver was opened for, or that refused to open: each is tried once. */
  let seated: string | null = null
  let error: string | null = null
  let closed = false
  let timer: (() => void) | null = null
  let queue: Promise<void> = Promise.resolve()

  // Frames that come before the driver runs are lost, like any other: it asks for them
  const frames = session.attachCommittee(domain, (frame, from) => driver?.receive(frame, from))

  const open = async ({ policy, step, epoch }: { readonly policy: SequencePolicy; readonly step: StepName; readonly epoch: number }): Promise<void> => {
    const kind = policy.kind === 'crash-quorum' ? 'crash-quorum' : 'bft-qc'
    const Driver = kind === 'crash-quorum'
      ? (await import(/*! @chronolog-lazy */ './crash-committee.js')).CrashCommittee
      : (await import(/*! @chronolog-lazy */ './batch-voter.js')).BatchVoter
    const engine = typeof options.engine === 'function' ? await options.engine(kind) : options.engine
    if (closed) return
    const opened = await Driver.open({
      logId: session.logId, domain, policy, step, epoch, engine, journal: signing, clock,
      signer: { key: orderingKey.publicKeyHex, signingSeed: orderingKey.signingSeed },
      ...(options.timing !== undefined ? { timing: options.timing } : {}),
      host: {
        chain: side.chain, propose: side.propose, proposed: side.proposed, stateKeys: side.stateKeys, appState: side.appState, validate: side.validate, decided: side.decided, send: frames.send,
        votedAfter: height => side.certificates().some(c => c.batch.height > height && sameStep(c.batch.step, step) && certificateSigners(policy, c.proof).includes(orderingKey.publicKeyHex)),
        ...(options.onEquivocation !== undefined ? { equivocation: options.onEquivocation } : {}),
      },
    })
    if (closed) opened.close()
    else driver = opened
  }

  /** Open, replace or poke the driver, as the chain now stands. */
  const look = async (): Promise<void> => {
    if (closed) return
    const seat = side.seat()
    const wanted = seat !== null && seat.policy.kind !== 'sequencer' ? seat : null
    const id = wanted === null ? null : sequenceCommitteeId(session.logId, domain, wanted.policy, wanted.step, wanted.epoch)
    if (id !== seated) {
      driver?.close()
      // Its last step ends before another driver reads the journal
      await driver?.settled()
      driver = null
      error = null
      seated = id
      if (wanted !== null) {
        try { await open(wanted) } catch (err) {
          error = err instanceof Error ? err.message : String(err)
          throw err
        }
      }
    } else driver?.poke()
    timer?.()
    timer = null
    const due = driver === null || closed ? null : side.dueAt()
    if (due === null) return
    // A timer may go off a little before its time, when there is nothing to propose yet: so it looks again, and is set again then
    if (due > clock.now()) timer = clock.after(due - clock.now(), () => { timer = null; void next().catch(() => undefined) })
    // Its time may have come while the driver opened
    else driver?.poke()
  }
  const next = (): Promise<void> => {
    const run = queue.then(look)
    queue = run.catch(() => undefined)
    return run
  }

  const detach = session.onSequence(changed => { if (changed === domain) void next().catch(() => undefined) })
  const detachAppState = side.onAppState(() => { void next().catch(() => undefined) })
  const close = async (): Promise<void> => {
    closed = true
    detach()
    detachAppState()
    frames.detach()
    timer?.()
    timer = null
    driver?.close()
    await queue
    await driver?.settled()
  }
  try { await next() } catch (err) { await close(); throw err }
  return {
    status: () => ({ committee: driver?.status() ?? null, error }),
    settled: async () => { await queue; await driver?.settled() },
    close,
  }
}
