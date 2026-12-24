import { opensWrites, type GuestEntry } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import { sealFor, type EntryLogs, type KeptEntry } from './entry-log.js'
import { metadataHiddenAt } from './log-session-genesis.js'
import type { FoldScratch } from './log-session-types.js'
import { hexToBytes, bytesToHex, principalIdHexSync, type PrincipalId } from '@chronolog/canonical'
import {
  decodeAnyEntry, decodeEntry, decodeKernelCbor, draftOf, draftParts, encodeEntry, encodeKernelCbor, encodeSentEntry, entryContents, entryCopy, entryFromPart, entryId, entryPart, entryRoot,
  MAX_ENTRIES_TOGETHER, MAX_ENTRY_CONTENT, readContents, readEntry, sealEntries, sealingDigest, showPart,
  type AuthorityOracle, type CommandOutcomeRecord, type DomainFoldEngine, type Entry, type EntryCommand, type EntryDraft, type EntryExpectation, type EntryPart, type EntryRequest,
  type EntrySeal, type EntryStatement, type FoldInterruptedError, type FoldInterruption, type FoldRow, type KeyOf, type LogEntry, type PendingStep, type SentEntry,
} from '@chronolog/kernel'
import type { LogAuthorityView } from './log-authority-view.js'
import type { ModulePrograms } from './log-programs.js'
import { declaredContent, sealedEntryContent } from './log-programs.js'
import type { LogSessionStore } from './log-session-store.js'
import { previewNote, previewsOf, type PreviewAttachment } from './log-previews.js'
import type { ApprovedSigner, Approver } from './log-approver.js'
import type { ActUntil, AttestedFold, LogSessionDerivationsAccess, OwnDraft, PreparedFold } from './log-session-derivations.js'
import { claimsFor, commandTopics } from './log-session-derivations.js'
import type { FoldedCut, PendingOutboxItem, ShownWithKeys } from './log-session-types.js'
import type { DomainRecord } from './log-session-types.js'
import { checkEntrySize } from './log-session-wire-limits.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'

/** The date of a write of this device that isn't out yet. No vote of this device closes past it for a moment, and then again once it is taken for good. */
export interface WritingDate {
  /** Whether no vote can have closed past it. */
  still(): boolean
  /** Take it for good, where no vote can have closed past it. */
  keep(): boolean
  /** Take this one instead, for good. */
  take(at: number): void
  /** Votes go on: its programs run again. */
  free(): void
  end(): void
}

export interface LogSessionAuthoringAccess {
  readonly keyOf: KeyOf
  /** The author time for a new fact of `domain`: the clock, kept above the newest anchor and the last write. */
  authorNow(domain: string): number
  /** Throws `AUTHOR_TIME_BEFORE_GENESIS` for an explicit author time before the log's genesis. */
  assertAfterGenesis(authorTimeMs: number): void
  /** Throws `AUTHOR_TIME_BEFORE_BINDING` for an explicit author time before a commanded topic's on-log binding. */
  assertBoundAt(domain: string, topics: readonly string[], authorTimeMs: number): void
  readonly domainSpecs: Map<string, DomainRecord>
  readonly now: () => number
  readonly getGroupKey: LogSession['getGroupKey']
  /** Whether the log takes a write of `atMs` under this epoch of a group. */
  readonly sealsAt: (group: string, epoch: string, atMs: number) => boolean
  readonly authorityView: LogAuthorityView | null
  mayWriteIn(domain?: string): boolean
  guestCredentialNotes(spec: DomainRecord): readonly EntryStatement[]
  readonly identity: LogSession['identity']
  readonly logId: LogSession['logId']
  readonly wantKeys: LogSession['wantKeys']
  /** The keys of these are here from now on: something that stays names them. */
  keepKeys(ids: readonly Uint8Array[]): void
  /** Who began the log. */
  readonly creator: () => PrincipalId
  /** An approver, with this device's key beside it where the log takes two (`ApprovalRule.need`). */
  /** Keep the whole key of somebody whose entry goes out from here. */
  learnKey(publicKey: Uint8Array): void
  readonly service: LogServiceApi | null
  readonly online: boolean
  withDomainLock<T>(domain: string, fn: () => Promise<T>): Promise<T>
  /**
   * Mark a write of `domain` dated `at` as being written, so that this device's votes don't close past it (`LogSession.publishVotes`).
   * Called before the first await after the time was taken.
   */
  writing(domain: string, at: number): WritingDate
  /**
   * Note this device's write `factId` of `domain` (an entry with commands), before anything can decide it: its signers'
   * decision is looked for after each fold (one refused as late is written again, unless
   * explicitly dated at a time asked for: that one stays refused).
   */
  ownWrite(domain: string, factId: string, origin: number | null): void
  canIAttest(entry: GuestEntry): boolean
  /** `known`: with what is known already; it rejects where something would have to run. */
  attestDerivations(domain: string, entry: LogEntry, signal?: AbortSignal, known?: boolean): Promise<AttestedFold>
  readonly entries: EntryLogs
  /** Run the steps left pending that `until` rests on (this device acts on it), folding on. */
  actOnPending(domain: string, until?: ActUntil): Promise<boolean>
  /** How often the domain's fold moved on so far. */
  foldMoves(domain: string): number
  /** The steps each stopped fold waits for. */
  readonly pendingSteps: ReadonlyMap<string, readonly PendingStep[]>
  readonly interruptedFolds: ReadonlyMap<string, FoldInterruption>
  readonly deferredAttestFacts: Set<string>
  readonly engines: Map<string, DomainFoldEngine>
  syncBindings(engine: DomainFoldEngine, domain: string, cutTimeMs: number): Promise<void>
  fold(engine: DomainFoldEngine, rows: readonly FoldRow[], tried?: Set<string>, scratch?: FoldScratch): Promise<readonly CommandOutcomeRecord[]>
  makeAuthorityOracle(): AuthorityOracle
  setInterruption(domain: string, err: FoldInterruptedError | null): void
  readonly liveFold: Map<string, Omit<FoldedCut, 'engine'>>
  readonly store: LogSessionStore | null
  rebuildDomainEngine(domain: string): Promise<void>
  /** Refold a domain from what it holds; under its lock. */
  rebuildDomainEngineNow(domain: string): Promise<void>
  /** `fn` alone in `domain`, while its fold may go on: for short steps that start or join it. */
  inDomain<T>(domain: string, fn: () => Promise<T>): Promise<T>
  /** Resolves once the authority answers for a write in `domain` at `atMs` (rejects where its history is not to be had); undefined where it does already. */
  coverAuthority(domain: string, atMs: number): Promise<void> | undefined
  /** Fold an authored entry held by now, at its place; `outcomes` follows (null: the fold stopped before it). Within `inDomain`. */
  appendLive(domain: string, entry: LogEntry, prepared?: PreparedFold): Promise<{ readonly outcomes: Promise<readonly CommandOutcomeRecord[] | null> }>
  readonly pendingOutbox: PendingOutboxItem[]
  /** This session's name on its unsent writes, when others share its store. */
  readonly outboxWriter: string | undefined
  notifyChange(domains: readonly string[]): void
  /** Tell the peer fabric of this device's new write. */
  hintOperation(domain: string, entry: LogEntry): void
  notifyAuthored(domain: string, factIds: readonly string[]): void
  /** Whether nobody is given the write just signed for now, so it can still be moved (`StoredOutboxItem.unsent`). */
  writesUnsent(domain: string, entry: LogEntry): boolean
  /** Entries held and not stored yet: links are not given them. */
  readonly storing: Set<string>
  readonly privacyAt: LogSession['privacyAt']
  /** The seed of this member's pseudonym, and its id; null: it was given none. */
  pseudonymFor(group: string, epoch: string): { readonly seed: Uint8Array; readonly by: Uint8Array } | null
  readonly modulePrograms: ModulePrograms | null
  readonly hostHolds: Set<string>
  readonly publishContent: LogSession['publishContent']
  readonly claimed: LogSessionDerivationsAccess['claimed']
  readonly claimAnySize: boolean
}

/**
 * Offline-first authoring: an entry is signed at once without the network, folded here (provisional), and
 * queued for the service and the links.
 */
export async function authorCommand(session: LogSessionAuthoringAccess, params: {
  readonly domain: string
  readonly topic: string
  readonly command: string
  readonly input: unknown
  readonly authorTimeMs?: number
  /**
   * The `authorTimeMs` given is this device's clock (`nextAuthorTime`), not a time the caller asked
   * for: refused as late, the write is written again in the open window, as one dated here is.
   */
  readonly datedByClock?: boolean
  /** What the clock said when a simulation ran just these commands: what it found needn't run again where it still holds. */
  readonly ranAtMs?: number
  /** The most fuel the command may use. */
  readonly fuel?: number
  /** The family's root log (`familyRootOf`), if its other logs may take the write over. A guest's never may. */
  readonly family?: string | null
  /** Seal it for this epoch of the domain's group, not for the newest this device has a key of. */
  readonly authoredEpoch?: string
  /** More commands of the same domain in the same entry (one atomic write). */
  readonly more?: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  /** The write's final id, before it is folded or shown (`commitAuthored`'s `onFactId`). */
  readonly onFactId?: (factId: string, entry: LogEntry) => void
  /** What it asks for (docs/ENTRY_FORMAT.md section 3): a retry keeps it. A random one if it is left out. */
  readonly request?: EntryRequest
  /** The topics' last writes its author relies on: refused whole once one moved. */
  readonly expects?: readonly EntryExpectation[]
  /**
   * Content ids the write declares beyond what its parts name. A sealed write declares the private
   * content references its parts carry by itself (`declarations`).
   */
  readonly content?: readonly string[]
  /** What it shows of other logs, and the keys behind the words in it. */
  readonly shown?: ShownWithKeys
  /**
   * The person was shown these commands and agreed to them: only an app that asked them itself says so (`LogEntry.approved`). An
   * `Approver` is asked, and signs it with a key this session doesn't hold: such a write is dated then, goes to this log alone, claims
   * nothing it computed, and is never written again by itself.
   */
  readonly approved?: boolean | Approver
  /**
   * Previews of what the author saw, each on a topic the write commands (public domains only): a
   * signed reference to at most `PREVIEW_MAX_BYTES` of public content (`log-previews.ts`).
   */
  readonly previews?: readonly PreviewAttachment[]
  /**
   * Attest the write's derivations (`chronolog:derive`):
   * - `true`: fold it once before signing, run every derivation it asks for, and carry a signed
   *   execution claim for each in the entry itself.
   * - `'deferred'`: shared-machine fast path — sign and enqueue the intent to the sequencer
   *   immediately without blocking on local computation; once settled in global order, execute
   *   once against settled state (or adopt a faster peer's claim) and publish the claim
   *   asynchronously via `publishAttestations()`. Falls back to normal local fold when offline.
   */
  readonly attest?: boolean | 'deferred'
  /**
   * Abort this write while it is prepared on this device: checked before signing and after each
   * local run of its derivations (`attest: true`), before anything is stored or sent. An aborted
   * write rejects with the signal's reason and leaves no entry and no claim. A one-shot run in
   * progress stops at once on a run lane (`modules.derive.runLane`: its worker is terminated);
   * otherwise it finishes first (a sliced job step is bounded by its slice) and its answer is dropped.
   */
  readonly signal?: AbortSignal
}): Promise<AuthoredWrite> {
  const spec = session.domainSpecs.get(params.domain)
  if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${params.domain}`)

  if (params.authorTimeMs !== undefined) {
    session.assertAfterGenesis(params.authorTimeMs)
    // A time the caller chose (not this device's clock): one before a topic's binding fails now
    if (params.datedByClock !== true) session.assertBoundAt(params.domain, [params.topic, ...(params.more ?? []).map(m => m.topic)], params.authorTimeMs)
  }
  // A device that holds no write here writes as a guest where the page opens writes (`opensWrites`):
  // to this log only, with its sign-in credential when it has one (`writeAsGuest`)
  const asGuest = domainLabel(spec) === 'public' && session.authorityView !== null && !session.mayWriteIn(spec.domain) &&
    opensWrites(session.authorityView.latest().registers)
  const previews = (params.previews ?? []).map(p => {
    // Preview content is public: a private domain's would show what its readers alone may see
    if (domainLabel(spec) !== 'public') throw new Error(`PREVIEW_PRIVATE_DOMAIN:${params.domain}`)
    if (p.topic !== params.topic && !(params.more ?? []).some(m => m.topic === p.topic)) throw new Error(`PREVIEW_TOPIC_NOT_WRITTEN:${p.topic}`)
    return previewNote(p)
  })
  // Further commands in the same domain commit with the first, or not at all
  const commands: EntryCommand[] = [{ topic: params.topic, command: params.command, input: params.input, ...(params.fuel !== undefined ? { fuel: params.fuel } : {}) }, ...params.more ?? []]
  const approver = typeof params.approved === 'object' ? params.approved : undefined
  const said: EntryDraft = {
    commands,
    ...(params.request !== undefined ? { request: params.request } : {}),
    ...(params.expects !== undefined ? { expects: params.expects } : {}),
    ...(params.content !== undefined ? { content: params.content } : {}),
    ...(params.shown !== undefined ? { shown: params.shown.rows } : {}),
  }
  if (approver !== undefined) {
    if (params.authorTimeMs !== undefined && params.datedByClock !== true) throw new Error('APPROVAL_DATED: whoever approves a write dates it')
    const signers = session.engines.get(params.domain)?.signersOf(openOwn(session, params.domain, { ...said, at: session.authorNow(params.domain) }).entry) ?? []
    if (signers.length > 0) await haveKeys(session, signers)
    const { draft, signer } = await (await import(/*! @chronolog-lazy */ './session-approvals.js')).askApprover(session, approver, params.domain, { ...said, ...(signers.length > 0 ? { signers } : {}) })
    params.signal?.throwIfAborted()
    return commitAuthored(session, params.domain, { ...draft, at: session.authorNow(params.domain) }, {
      signer, attest: false,
      ...(params.signal !== undefined ? { signal: params.signal } : {}),
      ...(params.onFactId !== undefined ? { onFactId: params.onFactId } : {}),
    })
  }
  return commitAuthored(session, params.domain, {
    ...said, at: params.authorTimeMs ?? session.authorNow(params.domain), ...(params.ranAtMs !== undefined ? { clock: params.ranAtMs } : {}), notes: [...previews, ...session.guestCredentialNotes(spec)],
    ...(asGuest || params.family == null ? {} : { family: params.family }),
    ...(params.approved === true ? { approved: true } : {}),
  }, {
    ...(params.authorTimeMs !== undefined && params.datedByClock !== true ? { backdated: true } : {}),
    attest: params.attest ?? false,
    ...(params.authoredEpoch !== undefined ? { epoch: params.authoredEpoch } : {}),
    ...(params.signal !== undefined ? { signal: params.signal } : {}),
    ...(params.onFactId !== undefined ? { onFactId: params.onFactId } : {}),
  })
}

export interface AuthoredWrite {
  readonly entry: LogEntry
  readonly factId: string
  readonly provisionalOutcome: CommandOutcomeRecord | undefined
  /** Every command's outcome, in order. */
  readonly provisionalOutcomes: readonly CommandOutcomeRecord[]
  /** Why it has no outcome yet: what the fold here stopped at before it (`interruptedFolds`). Null for one that has, or that is folded in a moment. */
  readonly pending: FoldInterruption | null
}

/** An entry of this device before anybody signed it. `seal`: a hidden author's own, made already. */
interface OwnEntry { readonly domain: string; readonly open: Omit<Entry, 'seal'>; readonly seal?: EntrySeal; readonly epoch?: string; readonly signer?: ApprovedSigner }

interface PendingSignature {
  readonly own: OwnEntry
  readonly resolve: (row: KeptEntry) => void
  readonly reject: (error: unknown) => void
}
/** How often a signed write runs again for what other writes changed under it, before its claims go apart from it. */
const ATTEST_TRIES = 3

const turns = new WeakMap<LogSessionAuthoringAccess['engines'], Map<string, Promise<void>>>()

/** Wait for the writes given a turn on any of `topics` before; the returned function ends this one's. */
async function turnOn(session: LogSessionAuthoringAccess, domain: string, topics: readonly string[]): Promise<() => void> {
  let taken = turns.get(session.engines)
  if (taken === undefined) turns.set(session.engines, taken = new Map<string, Promise<void>>())
  const all = taken, keys = [...new Set(topics)].map(t => `${domain}\0${t}`)
  const before = keys.flatMap(k => all.get(k) ?? [])
  let end!: () => void
  const turn = new Promise<void>(resolve => { end = resolve })
  for (const k of keys) all.set(k, turn)
  await Promise.all(before)
  return () => {
    end()
    for (const k of keys) if (all.get(k) === turn) all.delete(k)
  }
}

const pendingSignatures = new WeakMap<LogSessionAuthoringAccess['engines'], Map<string, PendingSignature[]>>()

/**
 * Sign an entry together with the session's other writes of this turn (docs/PQC_AT_SCALE.md).
 * Nothing waits for more writes: those already queued when the current microtasks have run are
 * signed then, with one signature. One signature is for one label's entries, so no reader of one
 * label sees the shape of another's writes.
 */
function signAuthored(session: LogSessionAuthoringAccess, own: OwnEntry): Promise<KeptEntry> {
  // Somebody else signs it, so no other write waits for them
  if (own.signer !== undefined) return signOwn(session, [own]).then(([row]) => row!)
  return new Promise((resolve, reject) => {
    let labels = pendingSignatures.get(session.engines)
    if (labels === undefined) {
      pendingSignatures.set(session.engines, labels = new Map<string, PendingSignature[]>())
      queueMicrotask(() => {
        pendingSignatures.delete(session.engines)
        for (const group of labels!.values()) {
          signOwn(session, group.map(p => p.own)).then(rows => { group.forEach((p, n) => { p.resolve(rows[n]!) }) }, (error: unknown) => { for (const p of group) p.reject(error) })
        }
      })
    }
    const label = domainLabel(session.domainSpecs.get(own.domain))!, group = labels.get(label)
    if (group === undefined) labels.set(label, [{ own, resolve, reject }])
    else group.push({ own, resolve, reject })
  })
}

/** Seals under as few signatures by `seed` as there can be. */
function sealAll(copies: readonly Uint8Array[], seed: Uint8Array): EntrySeal[] {
  const seals: EntrySeal[] = []
  for (let i = 0; i < copies.length; i += MAX_ENTRIES_TOGETHER) seals.push(...sealEntries(copies.slice(i, i + MAX_ENTRIES_TOGETHER), seed))
  return seals
}

const idOf = (open: Omit<Entry, 'seal'>): Uint8Array => entryId(open.head, entryRoot(open.seed, open.parts))

/**
 * Entries of this device, of domains with one label, as everybody gets them: signed, and in a private
 * domain sealed for its readers. Without a key of the group they stay here (`unsealed`) until it comes. An entry that
 * somebody else signs (`signer`) comes alone.
 */
export async function signOwn(session: Pick<LogSessionAuthoringAccess, 'domainSpecs' | 'identity' | 'getGroupKey' | 'privacyAt' | 'pseudonymFor' | 'keyOf'>, own: readonly OwnEntry[]): Promise<KeptEntry[]> {
  const labelOf = (domain: string) => domainLabel(session.domainSpecs.get(domain))!, { signingSeed } = session.identity
  if (own.length === 0) return []
  const label = labelOf(own[0]!.domain), ids = own.map(({ open }) => idOf(open))
  const row = (i: number, id: Uint8Array, copy: Uint8Array, at: number) => ({ domain: own[i]!.domain, label, id: bytesToHex(id), copy: bytesToHex(copy), at })
  const { signer } = own[0]!
  /** By the author: this device, or whoever signs for it. */
  const byAuthor = async (copies: readonly Uint8Array[], sealing?: Uint8Array): Promise<EntrySeal[]> =>
    signer === undefined ? sealAll(copies, signingSeed) : copies.length === 0 ? [] : [await (await import(/*! @chronolog-lazy */ './session-approvals.js')).sealApproved(signer, own[0]!.open, sealing && { copy: copies[0]!, sealing })]
  const inClear = async (which: readonly number[], field: 'entry' | 'unsealed'): Promise<Map<number, KeptEntry>> => {
    const seals = await byAuthor(which.map(i => ids[i]!))
    return new Map(which.map((i, n) => [i, { ...row(i, ids[i]!, ids[i]!, own[i]!.open.head.at!), [field]: encodeEntry({ ...own[i]!.open, seal: seals[n]! }) }]))
  }
  const all = own.map((_, i) => i)
  if (label === 'public') return [...(await inClear(all, 'entry')).values()]

  const hides = own.map(({ domain, open }) => metadataHiddenAt(session, domain, open.head.at!))
  // One who hides needs a pseudonym as much as the key
  const keys = own.map(({ epoch }, i) => { const held = session.getGroupKey(label, epoch); return held !== null && hides[i] && session.pseudonymFor(label, held.epoch) === null ? null : held })
  // It would be signed once more when the key comes, and nobody else is there to do it then
  if (signer !== undefined && keys[0] === null) throw new Error(`EPOCH_KEY_MISSING:${label}`)
  const rows = await inClear(all.filter(i => keys[i] === null), 'unsealed'), sealed = all.filter(i => keys[i] !== null)
  const hidden = sealed.filter(i => hides[i]), unsigned = hidden.filter(i => own[i]!.seal === undefined)
  const inner = new Map(hidden.map(i => [i, own[i]!.seal]))
  ;(await byAuthor(unsigned.map(i => ids[i]!))).forEach((seal, n) => { inner.set(unsigned[n]!, seal) })
  const bySigner = new Map<Uint8Array, { i: number; at: number; id: Uint8Array; copy: Uint8Array; sent: Omit<SentEntry, 'seal'>; contents: Uint8Array }[]>()
  for (const i of sealed) {
    const { epoch, key } = keys[i]!, seal = inner.get(i)
    let { open } = own[i]!, seed = signingSeed
    if (seal !== undefined) {
      const as = session.pseudonymFor(label, epoch)!
      seed = as.seed
      open = hiddenAround({ ...open, seal }, as.by)
    }
    const id = idOf(open), contents = entryContents(open.seed, open.parts, session.keyOf), sealing = await sealFor(label, key, contents, id), copy = entryCopy(id, sealing)
    const sent = { head: open.head, root: entryRoot(open.seed, open.parts), content: open.parts[0]![0] === 'content' ? showPart(open.seed, open.parts, 0) : null, sealing }
    bySigner.set(seed, [...bySigner.get(seed) ?? [], { i, at: open.head.at ?? 0, id, copy, sent, contents }])
  }
  for (const [seed, some] of bySigner) {
    const copies = some.map(e => e.copy), seals = seed === signingSeed ? await byAuthor(copies, sealingDigest(some[0]!.sent.sealing)) : sealAll(copies, seed)
    for (const [n, { i, at, id, copy, sent, contents }] of some.entries()) rows.set(i, { ...row(i, id, copy, at), entry: encodeSentEntry({ ...sent, seal: seals[n]! }), contents })
  }
  return all.map(i => rows.get(i)!)
}

/** What others than the group's members see of an entry whose author hides: a pseudonym's, without a date. */
function hiddenAround(inner: Entry, by: Uint8Array): Omit<Entry, 'seal'> {
  const parts: EntryPart[] = [...inner.parts[0]![0] === 'content' ? [inner.parts[0]!] : [], entryPart(inner)]
  return { head: { log: inner.head.log, domain: inner.head.domain, by, at: null }, seed: globalThis.crypto.getRandomValues(new Uint8Array(32)), parts }
}

/** An entry of this device as it was before it was sealed, for `signOwn` to seal again. */
export function ownEntryOf(row: KeptEntry): OwnEntry {
  if (row.unsealed !== undefined) { const { seal, ...open } = decodeEntry(row.unsealed); return { domain: row.domain, open, seal } }
  const entry = decodeAnyEntry(row.entry!)
  if (!('sealing' in entry)) { const { seal, ...open } = decodeEntry(row.entry!); return { domain: row.domain, open, seal } }
  const inside = readContents(entry, row.contents!)!
  if (entry.head.at !== null) return { domain: row.domain, open: { head: entry.head, seed: inside.seed, parts: inside.parts } }
  const { seal, ...open } = entryFromPart(inside.parts.at(-1)!)
  return { domain: row.domain, open, seal }
}

/** Sign, fold, store and queue one write (`authorCommand`, `publishAttestations`). */
export async function commitAuthored(session: LogSessionAuthoringAccess, domain: string, draft: OwnDraft, options: {
  readonly attest: boolean | 'deferred'
  /** Seal it for this epoch, not for the newest one this device has a key of. */
  readonly epoch?: string
  /** Abort before the entry is stored (`authorCommand`'s `signal`). */
  readonly signal?: AbortSignal
  /**
   * Called with the write's final id (after any claims went into it), in the domain's lock, before
   * it is folded or any change names it: whatever shows the write can find it by then.
   */
  readonly onFactId?: (factId: string, entry: LogEntry) => void
  /** Dated at a time the caller asked for (`authorTimeMs`), not the clock's. */
  readonly backdated?: boolean
  /** Somebody else is its author, and signs it. */
  readonly signer?: ApprovedSigner
}): Promise<AuthoredWrite> {
  options.signal?.throwIfAborted()
  const writing = session.writing(domain, draft.at)
  if (options.backdated === true) writing.keep()
  const group: PendingOutboxItem[] = []
  try {
    // A sync or a link meanwhile must not see an entry before this device has it for good, with its place in the outbox
    let result: AuthoredWrite
    let seqs: number[] | undefined
    try {
      result = await stageAuthored(session, domain, draft, { ...options, writing }, group)
      const origin = options.backdated ? null : result.entry.head.at
      const writer = session.outboxWriter
      if (writer !== undefined) group.splice(0, group.length, ...group.map(item => ({ ...item, writer })))
      // Decided before it is stored: a mark missing there can never be given it later
      seqs = session.store?.putAuthored(group.map(item => session.writesUnsent(domain, item.entry) ? { ...item, row: { ...item.row, unsent: true } } : item), origin)
      await session.store?.flush()
    } catch (error) {
      if (group.length > 0) {
        for (const item of group) { session.entries.drop(domain, item.factId); session.storing.delete(item.factId) }
        await session.rebuildDomainEngine(domain)
      }
      throw error
    }
    session.pendingOutbox.push(...group.map((item, i) => seqs ? { ...item, seq: seqs[i]! } : item))
    for (const item of group) session.storing.delete(item.factId)
    session.notifyAuthored(domain, group.map(item => item.factId))
    session.notifyChange([domain])
    return result
  } finally {
    writing.end()
  }
}

/** `draft` as an entry of this device, as every reader finds it: decoded from its canonical bytes, never the caller's objects. `seed`: only of one nobody else gets. */
export function openOwn(session: Pick<LogSessionAuthoringAccess, 'domainSpecs' | 'logId' | 'identity'>, domain: string, draft: OwnDraft, seed: Uint8Array = globalThis.crypto.getRandomValues(new Uint8Array(32)), by: PrincipalId = session.identity.id): { readonly open: Omit<Entry, 'seal'>; readonly entry: LogEntry } {
  const { at, ...says } = draft, content = declarations(domainLabel(session.domainSpecs.get(domain))!, says, [...draft.content ?? []])
  const head = { log: hexToBytes(session.logId), domain, by: hexToBytes(by), at }
  const parts = decodeKernelCbor(encodeKernelCbor(draftParts({ ...says, content }, seed))) as EntryPart[]
  const open = { head, seed, parts }, id = idOf(open)
  const entry = readEntry(open, { id, copy: id })
  if (entry.wrong !== null) throw new Error(`ENTRY_VALUE_WRONG:${entry.wrong}`)
  return { open, entry }
}

/** Whoever takes an entry needs the keys of all whom it names, so its author has to have them first. */
async function haveKeys(session: LogSessionAuthoringAccess, ids: readonly Uint8Array[]): Promise<void> {
  const lacking = () => ids.filter(id => session.keyOf(id) === null).map(bytesToHex)
  if (lacking().length > 0) await session.wantKeys(lacking())
  const [missing] = lacking()
  if (missing !== undefined) throw new Error(`ENTRY_KEY_UNKNOWN:${missing}: it holds a signature of somebody whose key neither this device nor the service has: give it to passKeys first`)
}

async function stageAuthored(session: LogSessionAuthoringAccess, domain: string, asked: OwnDraft, options: Parameters<typeof commitAuthored>[3] & { writing: WritingDate }, group: PendingOutboxItem[]): Promise<AuthoredWrite> {
  const label = domainLabel(session.domainSpecs.get(domain))!, { writing } = options
  // A run the abort stopped fails the fold that asked for it: the write rejects with the reason.
  const attest = (entry: LogEntry, known = false) => session.attestDerivations(domain, entry, options.signal, known).catch((error: unknown) => {
    options.signal?.throwIfAborted()
    throw error
  })
  if (options.signer !== undefined) session.learnKey(options.signer.publicKey)
  /** What its programs come to where nothing has to run for it. Null: something would. */
  const known = (entry: LogEntry) => attest(entry, true).catch(() => { options.signal?.throwIfAborted(); return null })
  const deferExecution = options.attest === 'deferred' && session.service !== null && session.online
  // One request, however often the entry is made anew here
  const { clock: ran, ...draft } = { ...asked, request: asked.request ?? { id: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))) } }
  const author = options.signer === undefined ? undefined : principalIdHexSync(options.signer.publicKey)
  let { open, entry } = openOwn(session, domain, draft, undefined, author)
  // A write that names nothing waits for nothing here: its date and this device's votes go by when it was asked for
  const named = label === 'public' ? declaredContent(entry, label) : []
  if (named.length > 0) await refusePrivate(session, named)
  const signers = (session.engines.get(domain)?.signersOf(entry) ?? []).filter(id => bytesToHex(id) !== session.identity.id)
  if (signers.length > 0) {
    await haveKeys(session, signers)
    ;({ open, entry } = openOwn(session, domain, { ...draft, signers }, undefined, author))
  }
  const unasked = entry.approved ? undefined : entry.commands.find(({ topic }) => session.engines.get(domain)?.approves(topic) === true)
  if (unasked !== undefined) throw new Error(`ENTRY_NEEDS_APPROVAL:${unasked.topic}`)
  // A write that can still be cancelled is promised to be shown to nobody before it is stored
  if (options.attest === true && !options.signal && label === 'public') session.hintOperation(domain, entry)
  // A command folds on the state every replica reaches: the steps this replica left pending that it
  // rests on run now (the user acts on its topics). Claims and other notes act on nothing.
  const topics = commandTopics(entry)
  if (topics.length > 0 && session.pendingSteps.has(domain)) {
    await session.withDomainLock(domain, () => session.actOnPending(domain, { topics, done: () => session.engines.get(domain)?.waits(entry) !== true }))
  }

  // Its date, and what the clock said when its programs ran. It is dated when it goes out: one that ran for longer than the voters wait would come too
  // late for good. The two are apart only as far as its topics allow
  const behindMs = session.engines.get(domain)?.clockBehindMs(topics) ?? 0
  let at = draft.at, clock = ran != null && at - ran <= behindMs ? ran : at
  // Its claims go to what it said when it was asked for: the caller may change its objects meanwhile
  const said = draftOf(entry)
  const make = (claims: readonly EntryStatement[] = []) => {
    ;({ open, entry } = openOwn(session, domain, { ...said, at, clock: clock < at && at - clock <= behindMs ? clock : null, notes: [...said.notes ?? [], ...claims] }, undefined, author))
    prepared = undefined
  }
  /** It goes out now, unless something has to run once more. */
  const date = (): boolean => {
    if (writing.keep()) return false
    writing.take(at = session.authorNow(domain))
    return true
  }
  /** Its programs run anew, on what is there now. */
  const anew = (): void => {
    writing.free()
    at = clock = session.authorNow(domain)
    make()
  }

  // Its programs run on a copy, while the domain folds on: other writes wait for none of it
  let prepared: PreparedFold | undefined
  let separateClaims: readonly EntryStatement[] = []
  // What it computes counts in this log alone: a write other logs may take over has its claims beside it
  const attesting = options.attest === true && session.canIAttest({ ...entry, family: null })
  // One after another on a topic: each claims what it computes on the state the one before it left
  const covering = session.coverAuthority(domain, at)
  if (covering !== undefined) await covering
  const release = attesting ? await turnOn(session, domain, topics) : undefined
  let movedAt = session.foldMoves(domain)
  let placed: { readonly folded: Awaited<ReturnType<LogSessionAuthoringAccess['appendLive']>> | null; readonly row: KeptEntry }
  try {
    // What a simulation found is asked first. Whatever has to run runs by the clock of now
    let found: AttestedFold | null = null, ran = clock < at
    if (ran) {
      make()
      if (!deferExecution && (found = await known(entry)) === null) { anew(); ran = false }
    } else if (attesting && !writing.still()) anew()
    if (attesting) {
      found ??= await attest(entry)
      let executions = found.answers, claims = await claimsFor(session, domain, executions, at), ranOn = at, byDate = false
      ran ||= executions.size > 0
      prepared = found.prepared
      // Its id changes with the claims in it, and a program may read that: checked with them before anybody gets it.
      // A run that goes by the request finds its answer.
      if (entry.family !== null) separateClaims = claims
      else for (let tries = 0; claims.length > 0;) {
        // Dated anew it asks for the same only where its programs go by the clock
        const dated = !byDate && date()
        // Sealed for who may read at its date
        if (dated && label !== 'public') claims = await claimsFor(session, domain, executions, at)
        make(claims)
        const moved = session.foldMoves(domain) !== movedAt
        const final = await known(entry) ?? (dated || moved ? null : await attest(entry))
        const confirmed: AttestedFold['answers'] = final?.answers ?? new Map<string, never>()
        if (final !== null && executions.size === confirmed.size && [...executions].every(([key, a]) => {
          const b = confirmed.get(key)
          return b?.outputRoot === a.outputRoot && b.readsRoot === a.readsRoot
        })) {
          prepared = final.prepared
          break
        }
        const now = session.foldMoves(domain)
        if (now === movedAt) {
          if (!dated) throw new Error('ATTESTATION_REQUEST_CHANGED')
          if (final === null) {
            // One goes by the date and would have to run again: it keeps the one they ran with. Where that comes too late it is written again (`LogSession.#writeAgain`)
            byDate = true
            writing.take(at = clock = ranOn)
          } else {
            // At its new date it asks for less, for one because a limit has passed and it refuses: it claims what is left
            executions = final.answers
            ranOn = at
          }
          claims = await claimsFor(session, domain, executions, at)
          if (claims.length === 0) make()
          continue
        }
        // Other writes folded meanwhile, and it asks something else on what they left: it claims that
        movedAt = now
        byDate = false
        anew()
        executions = (await attest(entry)).answers
        claims = await claimsFor(session, domain, executions, at)
        ranOn = at
        if (tries++ === ATTEST_TRIES) {
          // They keep coming: its claims follow it, as true wherever it folds
          separateClaims = claims
          break
        }
      }
    }
    if (date()) {
      if (!ran) clock = at
      make()
    }
    const row = await signAuthored(session, { domain, open, ...(options.epoch !== undefined ? { epoch: options.epoch } : {}), ...(options.signer !== undefined ? { signer: options.signer } : {}) })
    entry = { ...entry, copy: row.copy }
    checkEntrySize(row.entry ?? row.unsealed!)
    placed = await session.inDomain(domain, async () => {
      // Aborted while it was prepared here (its derivations ran): nothing is stored, sent or claimed.
      options.signal?.throwIfAborted()
      // Before anything can refuse it: a write dated where the caller asked is never written again
      // at another time (a late one stays refused); a write dated by the clock is (`#requeueNow`).
      // A write of commands: an entry of claims alone answers to the write it serves
      options.onFactId?.(entry.id, entry)
      if (topics.length > 0 && options.signer === undefined) session.ownWrite(domain, entry.id, options.backdated ? null : at)
      session.storing.add(entry.id)
      session.entries.hold(domain, row, entry)
      if (entry.signers.length > 0) session.keepKeys(entry.signers)
      // Others moved the fold since it ran: where that is what its programs read, it claims what they
      // compute there too, once it is folded
      if (attesting && session.foldMoves(domain) !== movedAt) session.deferredAttestFacts.add(entry.id)
      if (deferExecution) {
        // Shared-machine fast path: queue the signed write at once, without waiting for it to run here
        // or holding the domain's lock. Once it is ordered, the settled fold runs it
        // once on the true settled state (or takes a faster peer's claim) and publishes the claim.
        session.deferredAttestFacts.add(entry.id)
        return { folded: null, row }
      }
      // At its authored place, as every replica folds it: joined to the fold going on, or onto it
      return { folded: await session.appendLive(domain, entry, prepared), row }
    })
  } finally { release?.() }
  const { folded, row } = placed, factId = entry.id
  // No outcome until the fold gets to it, when it stopped before an earlier entry it rests on
  let outcomes = (await folded?.outcomes) ?? []
  if (folded !== null && topics.length > 0 && outcomes.length === 0 && session.pendingSteps.has(domain)) {
    // Its programs read a topic it does not write, where a step waits. It is written by now: where
    // the step cannot run here, the write stays pending with it (`interruptedFolds`)
    const held = () => topics.flatMap((_, i) => session.engines.get(domain)?.ahead.getOutcome(factId, i) ?? [])
    await session.withDomainLock(domain, () => session.actOnPending(domain, { topics, done: () => held().length > 0 })).catch(() => false)
    outcomes = held()
  }
  group.push({ domain, factId, entry, row })

  if (separateClaims.length > 0) {
    const claims: OwnDraft = { at, notes: [...separateClaims, ...session.guestCredentialNotes(session.domainSpecs.get(domain)!)] }
    if (session.canIAttest({ by: session.identity.id, notes: claims.notes!, head: { log: hexToBytes(session.logId), domain, by: hexToBytes(session.identity.id), at }, family: null })) {
      await stageAuthored(session, domain, claims, { writing, backdated: options.backdated === true, attest: false, ...(options.epoch !== undefined ? { epoch: options.epoch } : {}) }, group)
    }
  }
  return { entry, factId, provisionalOutcome: outcomes[0], provisionalOutcomes: outcomes, pending: outcomes.length < topics.length ? session.interruptedFolds.get(domain) ?? null : null }
}

/** A write of this device said again at another time (`LogSession.#writeAgain`): the same request, a new entry. */
export async function signAgain(session: LogSessionAuthoringAccess, domain: string, made: readonly ReturnType<typeof openOwn>[]): Promise<PendingOutboxItem[]> {
  const rows = await signOwn(session, made.map(({ open }) => ({ domain, open })))
  return made.map(({ entry }, i) => ({ domain, factId: entry.id, entry: { ...entry, copy: rows[i]!.copy }, row: rows[i]! }))
}

/**
 * Private writes that wait in the outbox, each sealed for the newest epoch this device has a key of, under one
 * signature: one written without a key, or before a rotation. Its id stays. The copy before stays too where the log still
 * takes it: a link may have it, and a signer may have listed it.
 */
export async function sealForNow(session: LogSessionAuthoringAccess, items: readonly PendingOutboxItem[]): Promise<void> {
  const old = items.flatMap(item => {
    const { row } = item
    // What somebody else signed stays as they signed it, unless its author hides: then only a pseudonym of this device seals it again
    if (row.label === 'public' || (item.entry.by !== session.identity.id && !metadataHiddenAt(session, row.domain, row.at))) return []
    const newest = session.getGroupKey(row.label)
    if (newest === null || (metadataHiddenAt(session, row.domain, row.at) && session.pseudonymFor(row.label, newest.epoch) === null)) return []
    const sent = row.entry === undefined ? null : decodeAnyEntry(row.entry)
    return sent === null || ('sealing' in sent && bytesToHex(sent.sealing.epoch) !== newest.epoch) ? [{ item, sent }] : []
  })
  const rows = await signOwn(session, old.map(({ item: { row } }) => ownEntryOf(row)))
  for (const [i, { item, sent }] of old.entries()) {
    const row = { ...rows[i]!, ...(item.row.unsent === true ? { unsent: true as const } : {}) }, before = item.row.copy
    // Refused or taken back meanwhile: it isn't held any more
    if (session.entries.row(item.domain, before) === undefined) continue
    item.row = row
    item.entry = { ...item.entry, copy: row.copy }
    session.entries.hold(item.domain, row, item.entry)
    if (sent === null || !('sealing' in sent) || !session.sealsAt(row.label, bytesToHex(sent.sealing.epoch), row.at)) session.entries.forget(item.domain, [before])
    if (session.store !== null) await session.store.putSealedAgain(item)
  }
}

/** Public content roots declared by entries of `domain` (including previews) that are held locally and not yet known held by the host. */
export async function unpublishedDeclaredRoots(session: LogSessionAuthoringAccess, domain: string, entries: readonly LogEntry[]): Promise<string[]> {
  const cas = session.modulePrograms?.options.cas
  if (cas === undefined) return []
  const roots = new Set<string>(), label = domainLabel(session.domainSpecs.get(domain))!
  for (const entry of entries) {
    for (const root of declaredContent(entry, label)) {
      if (!session.hostHolds.has(root)) roots.add(root)
    }
    for (const p of previewsOf(entry)) {
      const hash = p.ref.startsWith('cas:sha256-') ? p.ref.slice('cas:sha256-'.length) : null
      if (hash && !session.hostHolds.has(hash)) roots.add(hash)
    }
  }
  const available: string[] = []
  for (const root of roots) {
    if (await cas.ensureLoaded(root, 'public')) available.push(root)
  }
  return available
}

/**
 * Put the content that entries declare (`declaredContent`) on the log before they go out, when
 * this device holds it: the service refuses an entry whose declared content it lacks
 * (`CONTENT_UNAVAILABLE`). Content this device lacks, or may not put, is left for the service to judge.
 */
export async function publishDeclaredContent(session: LogSessionAuthoringAccess, domain: string, entries: readonly LogEntry[]): Promise<void> {
  const available = await unpublishedDeclaredRoots(session, domain, entries)
  if (available.length === 0) return
  try {
    // One graph walk, host probe and bounded upload stream for the whole submission.
    await session.publishContent(available)
  } catch {
    // An incomplete tree or a refused root must not prevent its siblings reaching the
    // service. The service still decides whether each entry has all its content.
    if (available.length === 1) return
    for (const root of available) {
      if (!session.hostHolds.has(root)) await session.publishContent([root]).catch(() => undefined)
    }
  }
}

/** Throws where something of `hashes` would have to go out openly that this device keeps as private content alone: no service would ever get it. */
export async function refusePrivate(session: Pick<LogSessionAuthoringAccess, 'modulePrograms' | 'hostHolds'>, hashes: readonly string[]): Promise<void> {
  const cas = session.modulePrograms?.options.cas
  if (cas !== undefined) for (const hash of hashes) if (!session.hostHolds.has(hash) && await cas.getRaw(hash, 'public') === null && await cas.getRaw(hash, 'private') !== null) {
    throw new Error(`CONTENT_UNAVAILABLE:${hash}: this device keeps ${hash} as private content, which never goes out openly`)
  }
}

/**
 * What a write declares beyond its parts: `extra`, and for a sealed
 * write the private content references its parts carry (`sealedEntryContent`: encrypted manifest
 * roots, which the service stores and cannot read from the sealed parts). A sealed write never
 * declares a `cas:` reference by itself, since it may name plaintext: name one in `extra`.
 */
export function declarations(label: string, says: Pick<EntryDraft, 'commands' | 'says' | 'notes' | 'takes'>, extra: readonly string[] = []): readonly string[] {
  const ids = new Set(extra)
  if (label !== 'public') for (const id of sealedEntryContent(says.takes === undefined ? says : readEntry(says.takes))) ids.add(id)
  if (ids.size > MAX_ENTRY_CONTENT) throw new Error(`ENTRY_CONTENT_TOO_LARGE:${ids.size}>${MAX_ENTRY_CONTENT} (declare at most MAX_ENTRY_CONTENT content ids)`)
  return [...ids].sort()
}
