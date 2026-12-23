import { opensWrites } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import { metadataHiddenAt } from './log-session-genesis.js'
import type { FoldScratch } from './log-session-types.js'
import type { DomainFoldEngine, FoldInterruptedError, PendingStep } from '@chronolog/kernel'
import {
  computeFactId,
  computeIntentId,
  decodeSignedFact,
  MAX_FACT_CONTENT,
  MAX_FACT_BATCH,
  encodeSignedFact,
  mapText,
  signFact,
  signFactBatch,
  withoutByteOrderMark,
  type FoldRow,
  type AuthorityOracle,
  type CommandOutcomeRecord,
  type EncryptedFactEnvelope,
  type FactAssumption,
  type FactTarget,
  type SignedFact,
  type FactPart,
  type UnsignedFact,
} from '@chronolog/kernel'
import type { LogAuthorityView } from './log-authority-view.js'
import type { ModulePrograms } from './log-programs.js'
import { declaredContent, sealedPartContent } from './log-programs.js'
import type { LogSessionStore } from './log-session-store.js'
import { previewOfPart, previewPart, previewsOf, previewsOfWrites, type PreviewAttachment } from './log-previews.js'
import type { ActUntil, AttestedFold, PreparedFold } from './log-session-derivations.js'
import { buildClaimPart } from '@chronolog/derivations'
import { claimContext, commandTopics } from './log-session-derivations.js'
import { encodeLogWire } from './log-wire.js'
import {
  type NotificationViewSpec,
  buildSignedOuterNoticeHeader,
  encryptFactForGroup,
} from './log-session-identity.js'
import type { DomainRecord, FoldedCut, PendingOutboxItem } from './log-session-types.js'
import { LOG_BATCH_BYTES } from './log-session-wire-limits.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'

export interface LogSessionAuthoringAccess {
  /** The author time for a new fact of `domain`: the clock, kept above the newest anchor and the last write. */
  authorNow(domain: string): number
  /** Throws `AUTHOR_TIME_BEFORE_GENESIS` for an explicit author time before the log's genesis. */
  assertAfterGenesis(authorTimeMs: number): void
  /** Throws `AUTHOR_TIME_BEFORE_BINDING` for an explicit author time before a commanded topic's on-log binding. */
  assertBoundAt(domain: string, topics: readonly string[], authorTimeMs: number): void
  readonly domainSpecs: Map<string, DomainRecord>
  readonly now: () => number
  readonly getGroupKey: LogSession['getGroupKey']
  readonly authorityView: LogAuthorityView | null
  authorityAllowsMe(action: string): boolean
  guestCredentialParts(spec: DomainRecord): readonly FactPart[]
  readonly identity: LogSession['identity']
  readonly logId: LogSession['logId']
  readonly service: LogServiceApi | null
  readonly online: boolean
  readonly simulatedNonces: Map<string, Uint8Array>
  withDomainLock<T>(domain: string, fn: () => Promise<T>): Promise<T>
  /**
   * Mark a write of `domain` dated `authorTime` as being written (signed, folded, stored): until the
   * returned function runs, this device's statements never close that write's window
   * (`LogSession.publishAnchors`). Called before the first await after the time was taken.
   */
  writing(domain: string, authorTime: number): () => void
  /**
   * Note this device's write `factId` of `domain` (a fact of commands), before anything can decide it: its signers'
   * decision is looked for after each fold (one refused as late is written again, unless
   * explicitly dated at a time asked for: that one stays refused).
   */
  ownWrite(domain: string, factId: string, origin: number | null): void
  canIAttest(fact: Pick<SignedFact, 'author' | 'parts' | 'target'>, timeMs: number): boolean
  attestDerivations(domain: string, fact: SignedFact, nowMs: number, signal?: AbortSignal): Promise<AttestedFold>
  readonly knownFacts: Map<string, Map<string, SignedFact>>
  ingestClaims(fact: SignedFact, timeMs?: number): void
  /** Run the steps left pending that `until` rests on (this device acts on it), folding on. */
  actOnPending(domain: string, until?: ActUntil): Promise<boolean>
  /** How often the domain's fold moved on so far. */
  foldMoves(domain: string): number
  /** The steps each stopped fold waits for. */
  readonly pendingSteps: ReadonlyMap<string, readonly PendingStep[]>
  readonly deferredAttestFacts: Set<string>
  readonly engines: Map<string, DomainFoldEngine>
  syncBindings(engine: DomainFoldEngine, domain: string, cutTimeMs: number): Promise<void>
  fold(engine: DomainFoldEngine, rows: readonly FoldRow[], tried?: Set<string>, scratch?: FoldScratch): Promise<readonly CommandOutcomeRecord[]>
  makeAuthorityOracle(): AuthorityOracle
  setInterruption(domain: string, err: FoldInterruptedError | null): void
  readonly liveFold: Map<string, Omit<FoldedCut, 'engine'>>
  readonly activeNotificationView: NotificationViewSpec | null
  readonly store: LogSessionStore | null
  rebuildDomainEngine(domain: string): Promise<void>
  /** Refold a domain from what it holds; under its lock. */
  rebuildDomainEngineNow(domain: string): Promise<void>
  /** `fn` alone in `domain`, while its fold may go on: for short steps that start or join it. */
  inDomain<T>(domain: string, fn: () => Promise<T>): Promise<T>
  /** Fold an authored fact held by now, at its place; `outcomes` follows (null: the fold stopped before it). Within `inDomain`. */
  appendLive(domain: string, fact: SignedFact, factId: string, prepared?: PreparedFold): Promise<{ readonly outcomes: Promise<readonly CommandOutcomeRecord[] | null> }>
  readonly pendingOutbox: PendingOutboxItem[]
  notifyChange(domains: readonly string[]): void
  /** Tell the peer fabric of this device's new write. */
  hintOperation(domain: string, fact: SignedFact): void
  notifyAuthored(domain: string, factIds: readonly string[]): void
  /** Whether nobody is given the write just signed for now, so it can still be moved (`StoredOutboxItem.unsent`). */
  writesUnsent(domain: string, factId: string, fact: SignedFact): boolean
  /** Facts held and not stored yet: links are not given them. */
  readonly storing: Set<string>
  readonly privacyAt: LogSession['privacyAt']
  pseudonymFor(group: string, epoch: number): Uint8Array
  readonly modulePrograms: ModulePrograms | null
  readonly hostHolds: Set<string>
  readonly publishContent: LogSession['publishContent']
}

/**
 * Offline-first authoring (§1.1, §4.8):
 * Signs an ML-DSA-65 fact immediately with zero network I/O, evaluates locally in
 * `DomainFoldEngine` (provisional), and queues for sync on reconnect.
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
  readonly gasLimit?: number
  readonly target?: FactTarget
  readonly authoredEpoch?: number
  readonly authoredView?: NotificationViewSpec
  readonly overrideNoticeTags?: readonly string[]
  /** More commands of the same domain in the same fact (one atomic write). */
  readonly more?: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  /** The write's final fact id, before it is folded or shown (`commitAuthored`'s `onFactId`). */
  readonly onFactId?: (factId: string, fact: SignedFact) => void
  /** The request's command id (`COMMAND_ID_RE`), signed into the fact: a retry of it keeps it. */
  readonly commandId?: string
  /** Topics' last writes the fact assumes (`UnsignedFact.assumes`): refused whole once one moved. */
  readonly assumes?: readonly FactAssumption[]
  /**
   * Content ids the write declares beyond what its parts name (`UnsignedFact.content`). A sealed
   * write declares the private content references its parts carry by itself (`#declarations`).
   */
  readonly content?: readonly string[]
  /**
   * Previews of what the author saw, each on a topic the write commands (public domains only): a
   * signed reference to at most `PREVIEW_MAX_BYTES` of public content (`log-previews.ts`).
   */
  readonly previews?: readonly PreviewAttachment[]
  /**
   * Attest the write's derivations (`chronolog:derive`):
   * - `true`: fold it once before signing, run every derivation it asks for, and carry a signed
   *   execution claim for each in the fact itself.
   * - `'deferred'`: shared-machine fast path — sign and enqueue the intent to the sequencer
   *   immediately without blocking on local computation; once settled in global order, execute
   *   once against settled state (or adopt a faster peer's claim) and publish the claim
   *   asynchronously via `publishAttestations()`. Falls back to normal local fold when offline.
   */
  readonly attest?: boolean | 'deferred'
  /**
   * Abort this write while it is prepared on this device: checked before signing and after each
   * local run of its derivations (`attest: true`), before anything is stored or sent. An aborted
   * write rejects with the signal's reason and leaves no fact and no claim. A one-shot run in
   * progress stops at once on a run lane (`modules.derive.runLane`: its worker is terminated);
   * otherwise it finishes first (a sliced job step is bounded by its slice) and its answer is dropped.
   */
  readonly signal?: AbortSignal
}): Promise<{
  readonly fact: SignedFact
  readonly factId: string
  readonly provisionalOutcome: CommandOutcomeRecord | undefined
  /** Every part's outcome, in order. */
  readonly provisionalOutcomes: readonly CommandOutcomeRecord[]
}> {
  const spec = session.domainSpecs.get(params.domain)
  if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${params.domain}`)

  if (params.authorTimeMs !== undefined) {
    session.assertAfterGenesis(params.authorTimeMs)
    // A time the caller chose (not this device's clock): one before a topic's binding fails now
    if (params.datedByClock !== true) session.assertBoundAt(params.domain, [params.topic, ...(params.more ?? []).map(m => m.topic)], params.authorTimeMs)
  }
  const nowMs = params.authorTimeMs ?? session.authorNow(params.domain)
  const currentEpoch =
    domainLabel(spec) === 'public'
      ? undefined
      : (params.authoredEpoch ?? session.getGroupKey(domainLabel(spec))?.epoch ?? 1)

  // A device that holds no write here writes as a guest where the page opens writes (`opensWrites`):
  // to this log only, with its sign-in credential when it has one (`writeAsGuest`)
  const asGuest = domainLabel(spec) === 'public' && session.authorityView !== null && !session.authorityAllowsMe('write') &&
    opensWrites(session.authorityView.latest().registers)
  const credential = session.guestCredentialParts(spec)
  const previewParts = (params.previews ?? []).map(p => {
    // Preview content is public: a private domain's would show what its readers alone may see
    if (domainLabel(spec) !== 'public') throw new Error(`PREVIEW_PRIVATE_DOMAIN:${params.domain}`)
    if (p.topic !== params.topic && !(params.more ?? []).some(m => m.topic === p.topic)) throw new Error(`PREVIEW_TOPIC_NOT_WRITTEN:${p.topic}`)
    return previewPart(p)
  })
  const target: FactTarget = asGuest ? { kind: 'log', logId: session.logId } : (params.target ?? { kind: 'log', logId: session.logId })
  // A fact for the fork family carries no assertion: its previews go in a companion (`commitAuthored`)
  const companionPreviews = target.kind === 'log' || previewParts.length === 0 ? undefined : params.previews
  const unsigned: UnsignedFact = {
      v: 1,
      author: session.identity.publicKey,
      authorTime: nowMs,
      target,
      label: domainLabel(spec),
      ...(currentEpoch !== undefined ? { epoch: currentEpoch } : {}),
      parts: [
        {
          kind: 'command',
          topic: params.topic,
          command: params.command,
          // A file saved on Windows begins with a byte order mark, which no signed text can
          input: mapText(params.input, withoutByteOrderMark),
          ...(params.gasLimit !== undefined ? { gasLimit: params.gasLimit } : {}),
        },
        // Further commands in the same domain commit with the first, or not at all
        ...(params.more ?? []).map(m => ({ kind: 'command' as const, topic: m.topic, command: m.command, input: mapText(m.input, withoutByteOrderMark) })),
        ...(companionPreviews === undefined ? previewParts : []),
        ...credential,
      ],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
      ...(params.commandId !== undefined ? { commandId: params.commandId } : {}),
      ...(params.assumes !== undefined && params.assumes.length > 0 ? { assumes: params.assumes } : {}),
  }
  return commitAuthored(session, params.domain, unsigned, {
    nowMs,
    ...(params.authorTimeMs !== undefined && params.datedByClock !== true ? { backdated: true } : {}),
    attest: params.attest ?? false,
    ...(currentEpoch !== undefined ? { currentEpoch } : {}),
    ...(params.authoredView !== undefined ? { authoredView: params.authoredView } : {}),
    ...(params.overrideNoticeTags !== undefined ? { overrideNoticeTags: params.overrideNoticeTags } : {}),
    ...(params.content !== undefined ? { content: params.content } : {}),
    ...(params.signal !== undefined ? { signal: params.signal } : {}),
    ...(companionPreviews !== undefined ? { previews: companionPreviews } : {}),
    ...(params.onFactId !== undefined ? { onFactId: params.onFactId } : {}),
  })
}

interface PendingSignature {
  readonly fact: UnsignedFact
  readonly resolve: (fact: SignedFact) => void
  readonly reject: (error: unknown) => void
}
/** Per session, the facts waiting for the end of this microtask turn's writes, by label. */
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

const pendingSignatures = new WeakMap<LogSessionAuthoringAccess, Map<string, PendingSignature[]>>()

/**
 * Sign an authored fact together with the session's other writes of this turn (docs/
 * PQC_AT_SCALE.md, item 6). Nothing waits for more writes: the facts already queued when the
 * current microtasks have run are signed then, with one signature over their Merkle root
 * (`signFactBatch`); a lone write gets a plain signature. A batch holds one label's facts, so no
 * reader of one label sees the shape of another's writes.
 */
function signAuthored(session: LogSessionAuthoringAccess, fact: UnsignedFact): Promise<SignedFact> {
  return new Promise((resolve, reject) => {
    let labels = pendingSignatures.get(session)
    if (labels === undefined) {
      pendingSignatures.set(session, labels = new Map<string, PendingSignature[]>())
      queueMicrotask(() => {
        pendingSignatures.delete(session)
        for (const group of labels!.values()) {
          for (let i = 0; i < group.length; i += MAX_FACT_BATCH) {
            const part = group.slice(i, i + MAX_FACT_BATCH)
            let signed: SignedFact[]
            try { signed = signFactBatch(part.map(p => p.fact), session.identity.signingSeed) } catch (error) {
              for (const p of part) p.reject(error)
              continue
            }
            part.forEach((p, n) => p.resolve(signed[n]!))
          }
        }
      })
    }
    const group = labels.get(fact.label)
    if (group === undefined) labels.set(fact.label, [{ fact, resolve, reject }])
    else group.push({ fact, resolve, reject })
  })
}

/** Sign, fold, store and queue one authored fact (`authorCommand`, `publishAttestations`). */
export async function commitAuthored(session: LogSessionAuthoringAccess, domain: string, unsigned: UnsignedFact, options: {
  readonly nowMs: number
  readonly attest: boolean | 'deferred'
  readonly currentEpoch?: number
  readonly authoredView?: NotificationViewSpec
  readonly overrideNoticeTags?: readonly string[]
  /** Content ids declared beyond what the parts carry (`#declarations`). */
  readonly content?: readonly string[]
  /** Abort before the fact is stored (`authorCommand`'s `signal`). */
  readonly signal?: AbortSignal
  /**
   * Previews of a write for the fork family, which carries no assertion: they go in a log-targeted
   * companion fact naming the write's intent id, signed in the same batch as the write and stored
   * and queued right after it (`previewOfPart`).
   */
  readonly previews?: readonly PreviewAttachment[]
  /** The fact `unsigned` declares, already signed (a companion signed in its write's batch). */
  readonly signed?: SignedFact
  /**
   * Called with the write's final fact id (after any claims are signed into it), in the domain's
   * lock, before it is folded or any change names it: whatever shows the write can find it by then.
   */
  readonly onFactId?: (factId: string, fact: SignedFact) => void
  /** Dated at a time the caller asked for (`authorTimeMs`), not the clock's. */
  readonly backdated?: boolean
}): Promise<{
  readonly fact: SignedFact
  readonly factId: string
  readonly provisionalOutcome: CommandOutcomeRecord | undefined
  readonly provisionalOutcomes: readonly CommandOutcomeRecord[]
}> {
  options.signal?.throwIfAborted()
  // Dated already: its window must stay open for it while it is written (a loaded device can take
  // longer than the window to sign it and get the domain's lock)
  const written = session.writing(domain, unsigned.authorTime ?? options.nowMs)
  const group: PendingOutboxItem[] = []
  try {
    // A concurrent sync or link must never see a family command while its signed
    // execution evidence is still being prepared. Keep the whole group private
    // until the device has persisted every fact and outbox row.
    let result: Awaited<ReturnType<typeof stageAuthored>>
    let seqs: number[] | undefined
    try {
      const origin = options.backdated ? null : unsigned.authorTime ?? options.nowMs
      result = await stageAuthored(session, domain, unsigned, { ...options, origin }, group)
      // Decided before it is stored: a mark missing there can never be given it later
      seqs = session.store?.putAuthored(group.map(item => session.writesUnsent(domain, item.factId, item.fact) ? { ...item, unsent: true } : item), origin)
      await session.store?.flush()
    } catch (error) {
      if (group.length > 0) {
        for (const item of group) { session.knownFacts.get(domain)!.delete(item.factId); session.storing.delete(item.factId) }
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
    written()
  }
}

async function stageAuthored(session: LogSessionAuthoringAccess, domain: string, unsigned: UnsignedFact, options: Parameters<typeof commitAuthored>[3] & { origin: number | null }, group: PendingOutboxItem[]): ReturnType<typeof commitAuthored> {
  const additionalContent = options.content === undefined ? undefined : [...options.content]
  const declare = (u: UnsignedFact): UnsignedFact => {
    const content = declarations(session, u, additionalContent)
    return content.length > 0 ? { ...u, content } : u
  }
  // A run the abort stopped fails the fold that asked for it: the write rejects with the reason.
  const attest = (f: SignedFact) => session.attestDerivations(domain, f, options.nowMs, options.signal).catch((error: unknown) => {
    options.signal?.throwIfAborted()
    throw error
  })
  const deferExecution = options.attest === 'deferred' && session.service !== null && session.online
  // The preflight and final fold see the same canonical key order. Otherwise a reducer
  // deriving from JSON.stringify(input) could attest a different run than readers request.
  const authored = declare(unsigned)
  let candidate = authored
  if (authored.commandId !== undefined) {
    const { nonce: _nonce, ...core } = authored
    const key = computeIntentId(core)
    const simulated = session.simulatedNonces.get(key)
    if (simulated !== undefined) {
      session.simulatedNonces.delete(key)
      candidate = { ...authored, nonce: simulated }
    }
  }
  // The companion is made from the write as signed (its nonce and declared content are in the
  // intent id) and queued for signing in the same turn, so one batch signature covers both
  const writeIntent = options.signed !== undefined || options.previews === undefined || options.previews.length === 0 ? null : computeIntentId(candidate)
  const companion = writeIntent === null ? null : declare(companionOf(session, candidate, writeIntent, options.previews!))
  const [signedWrite, signedCompanion] = await Promise.all([
    options.signed ?? signAuthored(session, candidate),
    companion === null ? null : signAuthored(session, companion),
  ])
  let fact = decodeSignedFact(encodeSignedFact(signedWrite))
  // Never send a replayable unclaimed signature. Cancellable writes promise
  // no disclosure before commit and private operations travel as envelopes.
  if (options.attest === true && !options.signal && fact.label === 'public' &&
      (fact.target.kind === 'log' || fact.target.kind === 'family')) {
    session.hintOperation(domain, fact)
  }
  // A command folds on the state every replica reaches: the steps this replica left pending that it
  // rests on run now (the user acts on its topics). Claims and other assertions act on nothing.
  const topics = commandTopics(fact)
  if (topics.length > 0 && session.pendingSteps.has(domain)) {
    await session.withDomainLock(domain, () => session.actOnPending(domain, { topics, done: () => session.engines.get(domain)?.waits(fact) !== true }))
  }
  // Its programs run on a copy, while the domain folds on: other writes wait for none of it
  let prepared: PreparedFold | undefined
  let separateClaims: FactPart[] | null = null
  // Claims are signed into a log-targeted fact (inline, or the companion of a family-targeted
  // command): whether this device may decide is asked of that target, never the command's own
  const claimSource = fact.target.kind === 'log' ? fact : { author: fact.author, parts: fact.parts, target: { kind: 'log' as const, logId: session.logId } }
  // On public domains, claims reference public CAS roots. On private domains, only self-contained
  // runs whose output & reads JSON were sealed as private `authored-content-v1` ContentReferences
  // carry inline claims (inside the domain's encrypted fact envelope — never unsealed to the host).
  const attesting = options.attest === true && session.canIAttest(claimSource, options.nowMs)
  // One after another on a topic: each claims what it computes on the state the one before it left
  const release = attesting ? await turnOn(session, domain, topics) : undefined
  let movedAt = session.foldMoves(domain)
  let placed: { readonly folded: Awaited<ReturnType<LogSessionAuthoringAccess['appendLive']>> | null; readonly factId: string }
  try {
    if (attesting) {
      const publishable = (answers: AttestedFold['answers']) => new Map([...answers].filter(([, a]) => fact.label === 'public' || (a.outputContentRef !== undefined && a.readsContentRef !== undefined)))
      const claimsOf = (from: SignedFact, answers: AttestedFold['answers']): FactPart[] => [...answers.values()].map(a => buildClaimPart({
        kind: 'execution', derivationHash: a.keys.drvHash, outputRoot: a.outputRoot,
        runtime: a.profile, intentId: computeIntentId(from), context: claimContext(a),
      }))
      const bare = fact
      const initial = await attest(bare)
      let executions = publishable(initial.answers)
      prepared = initial.prepared
      const inline = bare.target.kind === 'log' && bare.label === 'public'
      if (!inline) separateClaims = executions.size > 0 ? claimsOf(bare, executions) : null
      // tx.factId changes when evidence is signed. Recheck the exact fact before admitting it to the
      // index, live fold or outbox. Stable requests reuse their executed answers.
      for (let tries = 0; inline && executions.size > 0; tries++) {
        const signed = decodeSignedFact(encodeSignedFact(signFact(declare({ ...bare, parts: [...bare.parts, ...claimsOf(bare, executions)] }), session.identity.signingSeed)))
        const final = await attest(signed)
        const confirmed = publishable(final.answers)
        if (executions.size === confirmed.size && [...executions].every(([key, a]) => {
          const b = confirmed.get(key)
          return b?.outputRoot === a.outputRoot && b.readsRoot === a.readsRoot
        })) {
          fact = signed
          prepared = final.prepared
          break
        }
        // Other writes folded meanwhile, and it asks something else on what they left: it claims that
        const now = session.foldMoves(domain)
        if (now === movedAt) throw new Error('ATTESTATION_REQUEST_CHANGED')
        movedAt = now
        executions = confirmed
        prepared = undefined
        if (tries === ATTEST_TRIES) {
          // They keep coming: its claims follow it, as true wherever it folds
          separateClaims = claimsOf(bare, executions)
          break
        }
      }
    }
    placed = await session.inDomain(domain, async () => {
      // Aborted while it was prepared here (its derivations ran): nothing is stored, sent or claimed.
      options.signal?.throwIfAborted()
      // Fold the fact as every other replica will: decoded from its canonical bytes (an input's keys
      // in canonical order), never the caller's objects
      fact = decodeSignedFact(encodeSignedFact(fact))
      const factId = computeFactId(fact)
      // A fact rides in one request body: refuse it here, before it is stored or acknowledged, rather
      // than leave a write in the outbox that every sync fails to deliver
      const wireBytes = encodeLogWire(fact).length
      if (wireBytes > LOG_BATCH_BYTES) {
        throw new Error(`FACT_TOO_LARGE:${wireBytes}>${LOG_BATCH_BYTES} (put large data in content and reference it)`)
      }

      // Before anything can refuse it: a write dated where the caller asked is never written again
      // at another time (a late one stays refused); a write dated by the clock is (`#requeueNow`)
      // A write of commands: a fact of claims or previews alone answers to the write it serves
      options.onFactId?.(factId, fact)
      if (fact.parts.some(p => p.kind === 'command')) session.ownWrite(domain, factId, options.origin)
      session.storing.add(factId)
      session.knownFacts.get(domain)!.set(factId, fact)
      session.ingestClaims(fact)
      // Others moved the fold since it ran: where that is what its programs read, it claims what they
      // compute there too, once it is folded
      if (attesting && session.foldMoves(domain) !== movedAt) session.deferredAttestFacts.add(factId)
      if (deferExecution) {
        // Shared-machine fast path: enqueue the signed intent immediately without blocking on local
        // VM/Wasm execution or holding the domain lock. Once sequenced, the settled fold executes it
        // once against true settled state (or adopts a faster peer's claim) and publishes the claim.
        session.deferredAttestFacts.add(factId)
        return { folded: null, factId }
      }
      // At its authored place, as every replica folds it: joined to the fold going on, or onto it
      return { folded: await session.appendLive(domain, fact, factId, prepared), factId }
    })
  } finally { release?.() }
  const { folded, factId } = placed
  // No outcome until the fold gets to it, when it stopped before an earlier fact it rests on
  let outcomes = (await folded?.outcomes) ?? []
  if (folded !== null && topics.length > 0 && outcomes.length === 0 && session.pendingSteps.has(domain)) {
    // Its programs read a topic it does not write, where a step waits. It is written by now: where
    // the step cannot run here, the write stays pending with it (`interruptedFolds`)
    const held = () => fact.parts.flatMap((_, i) => session.engines.get(domain)?.ahead.getOutcome(factId, i) ?? [])
    await session.withDomainLock(domain, () => session.actOnPending(domain, { topics, done: () => held().length > 0 })).catch(() => false)
    outcomes = held()
  }

  const viewToUse = options.authoredView ?? session.activeNotificationView ?? undefined
  group.push({
    domain: domain,
    fact,
    factId,
    ...(options.currentEpoch !== undefined ? { authoredEpoch: options.currentEpoch } : {}),
    ...(viewToUse !== undefined ? { authoredView: viewToUse } : {}),
    ...(options.overrideNoticeTags !== undefined ? { overrideNoticeTags: options.overrideNoticeTags } : {}),
  })

  if (companion !== null && signedCompanion !== null) {
    await stageAuthored(session, domain, companion, {
      origin: options.origin,
      nowMs: options.nowMs,
      attest: false,
      ...(options.currentEpoch !== undefined ? { currentEpoch: options.currentEpoch } : {}),
      signed: signedCompanion,
    }, group)
  }

  if (separateClaims !== null && separateClaims.length > 0) {
    const spec = session.domainSpecs.get(domain)
    if (spec !== undefined) {
      const claimTarget = { kind: 'log' as const, logId: session.logId }
      const credential = session.guestCredentialParts(spec)
      const allParts = credential.length > 0 ? [...separateClaims, ...credential] : separateClaims
      if (session.canIAttest({ author: session.identity.publicKey, parts: allParts, target: claimTarget }, options.nowMs)) {
        await stageAuthored(session, domain, {
          v: 1,
          author: session.identity.publicKey,
          authorTime: options.nowMs,
          target: claimTarget,
          label: domainLabel(spec),
          ...(options.currentEpoch !== undefined ? { epoch: options.currentEpoch } : {}),
          parts: allParts,
          nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
        }, {
          origin: options.origin,
          nowMs: options.nowMs,
          attest: false,
          ...(options.currentEpoch !== undefined ? { currentEpoch: options.currentEpoch } : {}),
        }, group)
      }
    }
  }

  return { fact, factId, provisionalOutcome: outcomes[0], provisionalOutcomes: outcomes }
}

/** The log-targeted fact that carries the previews of a write for the fork family. */
function companionOf(session: LogSessionAuthoringAccess, write: UnsignedFact, intentId: string, previews: readonly PreviewAttachment[]): UnsignedFact {
  return {
    v: 1,
    author: write.author,
    authorTime: write.authorTime,
    target: { kind: 'log', logId: session.logId },
    label: write.label,
    ...(write.epoch !== undefined ? { epoch: write.epoch } : {}),
    parts: previews.map(p => previewOfPart(intentId, p)),
    nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
  }
}

/** Sign a write of this device again (`LogSession.#writeAgain`): its new outbox items, the write first, then its previews' companion. `before`: its item so far. */
export function signAgain(session: LogSessionAuthoringAccess, domain: string, write: UnsignedFact, previews: readonly PreviewAttachment[], before?: PendingOutboxItem): PendingOutboxItem[] {
  const view = before?.authoredView ?? session.activeNotificationView ?? undefined
  const sign = (unsigned: UnsignedFact, extra: readonly string[]): PendingOutboxItem => {
    const content = declarations(session, unsigned, extra)
    // As every replica reads it: decoded from its canonical bytes
    const fact = decodeSignedFact(encodeSignedFact(signFact(content.length > 0 ? { ...unsigned, content } : unsigned, session.identity.signingSeed)))
    return { domain, fact, factId: computeFactId(fact), ...(write.epoch !== undefined ? { authoredEpoch: write.epoch } : {}), ...(view !== undefined ? { authoredView: view } : {}) }
  }
  const { content, ...bare } = write
  const signed = sign(bare, content ?? [])
  return previews.length === 0 ? [signed] : [signed, sign(companionOf(session, write, computeIntentId(signed.fact), previews), [])]
}

export async function wrapFactForEpoch(session: LogSessionAuthoringAccess,
  item: PendingOutboxItem,
  group: string,
  epoch: number,
  epochKey: Uint8Array,
): Promise<EncryptedFactEnvelope> {
  const sealMetadata = metadataHiddenAt(session, item.domain, item.fact.authorTime ?? 0)
  const header =
    !sealMetadata && item.authoredView !== undefined
      ? buildSignedOuterNoticeHeader({
          fact: item.fact,
          group,
          epoch,
          epochKey,
          view: item.authoredView,
          signer: session.identity,
          ...(item.overrideNoticeTags !== undefined ? { overrideTags: item.overrideNoticeTags } : {}),
        })
      : undefined
  return encryptFactForGroup({
    fact: item.fact,
    authorSigningSeed: session.identity.signingSeed,
    groupKey: epochKey,
    epoch,
    sealMetadata,
    ...(sealMetadata ? { pseudonymSeed: session.pseudonymFor(group, epoch) } : {}),
    ...(header !== undefined ? { outerNoticeHeader: header } : {}),
  })
}

/** Public content roots declared by `facts` (including previews) that are held locally and not yet known held by the host. */
export async function unpublishedDeclaredRoots(session: LogSessionAuthoringAccess, facts: readonly SignedFact[]): Promise<string[]> {
  const cas = session.modulePrograms?.options.cas
  if (cas === undefined) return []
  const roots = new Set<string>()
  for (const fact of facts) {
    for (const root of declaredContent(fact)) {
      if (!session.hostHolds.has(root)) roots.add(root)
    }
    for (const p of [...previewsOf(fact), ...previewsOfWrites(fact)]) {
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
 * Put the content facts declare (`declaredContent`) on the log before they go out, when
 * this device holds it: the service refuses a fact whose declared content it lacks
 * (`CONTENT_UNAVAILABLE`). Content this device lacks, or may not put, is left for the service to judge.
 */
export async function publishDeclaredContent(session: LogSessionAuthoringAccess, facts: readonly SignedFact[]): Promise<void> {
  const available = await unpublishedDeclaredRoots(session, facts)
  if (available.length === 0) return
  try {
    // One graph walk, host probe and bounded upload stream for the whole submission.
    await session.publishContent(available)
  } catch {
    // An incomplete tree or a refused root must not prevent its siblings reaching the
    // service. The service still decides whether each fact has all its content.
    if (available.length === 1) return
    for (const root of available) {
      if (!session.hostHolds.has(root)) await session.publishContent([root]).catch(() => undefined)
    }
  }
}

/**
 * What a write declares (`UnsignedFact.content`) beyond its parts: `extra`, and for a sealed
 * write the private content references its parts carry (`sealedPartContent`: encrypted manifest
 * roots, which the service stores and cannot read from the sealed parts). A sealed write never
 * declares a `cas:` reference by itself, since it may name plaintext: name one in `extra`.
 */
export function declarations(_session: LogSessionAuthoringAccess, fact: Pick<UnsignedFact, 'label' | 'parts'>, extra: readonly string[] = []): readonly string[] {
  const ids = new Set(extra)
  if (fact.label !== 'public') for (const id of sealedPartContent(fact.parts)) ids.add(id)
  if (ids.size > MAX_FACT_CONTENT) throw new Error(`FACT_CONTENT_TOO_LARGE:${ids.size}>${MAX_FACT_CONTENT} (declare at most MAX_FACT_CONTENT content ids)`)
  return [...ids].sort()
}
