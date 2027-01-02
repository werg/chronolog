import { bytesToHex, hexToBytes, perfTimeAsync, ROOT_TOPIC, templateOf } from '@chronolog/canonical'
import { DomainFoldEngine, type DomainProgram, FoldInterruptedError, type FoldRow, type LogEntry, type LogRules, markName, onceMark, outboxPurposeContext, type OutboxRow, type OwnTopic, readShownRequest, saltOnceMark, type SharedMap, type TopicIntroducer } from '@chronolog/kernel'
import { seedStandardModules, STANDARD_PROGRAMS } from '@chronolog/materializer/std-modules'
import { isWord, LOG_WORDS } from '@chronolog/protocol'
import { casRef, contentResourceHashes, parseCasRef, plainCasTransferBodies, putBlobDag, readBlobDag } from '@chronolog/records'
import { deriveMapPlaceKey, extractPrivatePathSalt, isStateTreeLoaded, type PlaceKey, Tree } from '@chronolog/state-tree'
import { placeOfDomain } from './authority-acts.js'
import { exactNames, needsBindingSync, NOT_SAID, syncBinding, takesOver } from './binding-sync.js'
import { type AuthorityRegisters, type BindRegister, domainFactKey, domainUsesAt, factsNamedIn } from './authority-registers.js'
import { deviceSubjectOf } from './authority-values.js'
import { groupAdmits } from './authority-asked.js'
import { registryAt } from './authority-names.js'
import { domainLabel, foldEngineOptionsOf, fuelOf, GENESIS_POSITION } from './domain-records.js'
import type { StateRef } from './domain-tree.js'
import { openSealing, requestOf } from './entry-log.js'
import type { KeptProgram } from './introduced-topics.js'
import { laterCode } from './later-code.js'
import type { RulesPlace } from './log-authority-view.js'
import { meteredSandbox } from './log-costs.js'
import { compareAuthored } from './log-entries.js'
import { BatchSource, type LogProgram, ModulePrograms } from './log-programs.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import { bindContent, type BindTopicParams } from './log-session-binds.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionDomains } from './log-session-domains.js'
import type { ResolveRegistry } from './log-session-finality.js'
import type { FoldItem } from './log-session-fold-snapshot.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import { authorityGenesisOf, familyRootOf } from './log-session-genesis.js'
import type { SessionGuests } from './log-session-guests.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionKeyring } from './log-session-keyring.js'
import { authoring } from './log-session-later.js'
import type { SessionLaws } from './log-session-laws.js'
import type { SessionLife } from './log-session-life.js'
import { rowOf, type SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionBase, SessionModules } from './log-session-parts.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import type { SessionTables } from './log-session-tables.js'
import { HAS_DIGITS, type TransferredCasNode } from './log-session-types.js'
import type { OwnContent } from './own-content.js'
import { PROGRAM_MAX_BYTES, programRef } from './program-bodies.js'
import { BATCH_INTERPRETER_REF, DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF, type RegistryKind, SEQUENCE_REGISTRY, SQLITE_BUILTIN_REF, STANDARD_REGISTRY, ZK_SHOWN_PROFILE, ZK_SHOWN_VERIFIER_REF } from './program-registry.js'

/** An entry's basis is the first of these its steps have (`factAttestation`). */
const NO_BINDINGS: ReadonlyMap<string, BindRegister> = new Map()

/** This build's standard programs, by content hash. */
const STANDARD_BY_HASH: ReadonlyMap<string, string> = new Map(Object.entries(STANDARD_PROGRAMS).map(([name, { ref }]) => [parseCasRef(ref), name]))

/** The bindings behind `topics`: that of a topic's own name, or of its template's. */
function bindingsOf(topics: Iterable<string>, domain: string, bindings: ReadonlyMap<string, BindRegister>): BindRegister[] {
  const names = new Set([...topics].flatMap(topic => [topic, templateOf(topic, domain) ?? topic]))
  return names.size === 0 ? [] : [...bindings.values()].filter(b => b.topics.some(t => names.has(t)))
}

/** What an engine's bindings were last brought to (`DomainFoldEngine.broughtTo`). */
interface BroughtTo {
  readonly bindings: ReadonlyMap<string, BindRegister>
  readonly since: ReadonlyMap<string, number>
  readonly programs: ModulePrograms
  /** What each topic ran then. */
  readonly ran: SharedMap<string>
}

/** What stands beside a topic that somebody introduced, as a binding of the log's authority says it: programs are made of those. */
export function bindingOfOwn({ programHash, program, revision, owner = NOT_SAID.owner }: Pick<OwnTopic, 'programHash' | 'program' | 'revision'> & Partial<Pick<OwnTopic, 'owner'>>, domain: string): BindRegister {
  const { interpreterHash, ...named } = program as KeptProgram
  return { topics: [], domain, ...named, interpreterRef: `cas:sha256-${interpreterHash}`, initialState: null, programHash, revision, boundMs: [], sinceMs: 0, made: NOT_SAID.made, owner }
}

/** Who may give a topic a reducer: loaded with the first `setReducer`. A device that can't load it stops there and goes on later: that says nothing of the entry. */
const introduced = laterCode(() => import('./introduced-topics.js'))

const decidesReducer: TopicIntroducer['decide'] = async asked => {
  const { decide } = introduced.now ?? await introduced().catch(() => { throw new FoldInterruptedError({ reason: 'host-fault', detail: 'INTRODUCED_TOPICS_NOT_LOADED' }) })
  return decide(asked)
}

/** What `SessionPrograms` uses of the session. */
export interface SessionProgramsParts extends Pick<SessionBase, 'claimed' | 'entries' | 'genesis' | 'identity' | 'keyOf' | 'logId' | 'meter' | 'modulePrograms' | 'now' | 'options' | 'states'> {
  readonly host: Pick<SessionHost, 'nowMs'>
  readonly guests: Pick<SessionGuests, 'noteSignedInGuest_'>
  readonly tables: Pick<SessionTables, 'deriveHost_'>
  readonly content: Pick<SessionContent, 'fetchContent' | 'fetchContentInto_' | 'fetchOpen_'>
  readonly laws: Pick<SessionLaws, 'sources_' | 'zkRuntime_'>
  readonly keyring: Pick<SessionKeyring, 'getGroupKey' | 'groupKeys_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly work: Pick<SessionFoldWork, 'setInterruption_'>
  readonly folding: Pick<SessionFolding, 'settledHistory_'>
  readonly live: Pick<SessionLiveFolds, 'runs_'>
  readonly peers: Pick<SessionPeerAccess, 'bodyPeers_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_' | 'readRules' | 'specOf_' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'notifyChange_'>
}

/** The programs that topics run: what is bound, fetching them, and the engines they are registered in. */
export class SessionPrograms {
  readonly #parts: SessionProgramsParts

  constructor(parts: SessionProgramsParts) {
    this.#parts = parts
    const { options } = parts
    this.onBindings_ = options.onBindings
    this.#residentTopics = options.residentTopics && new Set(options.residentTopics)
    for (const program of options.programs ?? []) this.programs_.set(program.hash, program)
  }

  readonly initialBindings_: Array<{ domain: string; topic: string; programHash: string; initialState: unknown }> = []
  readonly programs_ = new Map<string, DomainProgram>()

  readonly #residentTopics: ReadonlySet<string> | undefined

  readonly onBindings_: (() => void) | undefined

  /** State promised to synchronous raw readers and worker mirrors. */
  mirrorsTopic(name: string): boolean { return this.#residentTopics?.has(name) ?? true }

  /** Domains whose bindings wait for the boot answer's checkpoint (`bootFromHost`): `applyNewBindings` skips them. */
  readonly bindingsAfterCheckpoint_ = new Set<string>()

  /**
   * Whether `domain`'s bindings wait for the checkpoint this boot is installing, whose bundle
   * carries their programs: fetch nothing of them meanwhile (`onBindings` runs again once they bind).
   */
  bindingsAwaitCheckpoint(domain: string): boolean {
    return this.bindingsAfterCheckpoint_.has(domain)
  }

  /** Bind topics the authority bound since: their programs and initial states are readable at once. */
  async applyNewBindings_(): Promise<void> {
    if (this.#parts.authority.view_ === null || this.#parts.modulePrograms === null) return
    const changed: string[] = []
    for (const [domain, engine] of this.#parts.domains.engines_) {
      // A fold going on takes the latest bindings at its end
      if (this.#parts.live.runs_.has(domain)) continue
      if (this.bindingsAfterCheckpoint_.has(domain)) continue
      const before = engine.topicPrograms()
      try { await this.syncBindings_(engine, domain, Number.MAX_SAFE_INTEGER) }
      catch (err) {
        if (!(err instanceof FoldInterruptedError)) throw err
        this.#parts.work.setInterruption_(domain, err)
        continue
      }
      if (engine.topicPrograms().changedSince(before).next().done !== true) changed.push(domain)
    }
    if (changed.length > 0) this.#parts.life.notifyChange_(changed)
  }

  /**
   * Bring an engine's bindings to the log's on-log bindings at authority height `height`: each
   * topic bound in this domain runs its pinned module (fetched from the host when absent).
   */
  async syncBindings_(engine: DomainFoldEngine, domain: string, cutTimeMs: number, programs = this.#parts.modulePrograms, restoring = false): Promise<void> {
    if (this.#parts.authority.view_ === null) return
    const since = this.#parts.authority.view_.boundSince(domain)
    const last = engine.broughtTo as BroughtTo | undefined
    // When each topic is first bound, bound by `cutTimeMs` or later: a command dated before it is
    // refused alike in a live fold (bound now) and a settled one (not bound yet at that entry). A device without programs has to know that it can't tell
    if (last?.since !== since) for (const [topic, ms] of since) {
      if (engine.boundSince(topic) !== ms) engine.setBoundSince(topic, ms)
    }
    if (programs === null) return
    const bindingsAtCut = this.bindingsAt_(cutTimeMs)
    // Brought there before: only a topic that runs another program since can need anything
    const asBefore = last !== undefined && last.bindings === bindingsAtCut && last.programs === programs
    const pending = [...asBefore ? bindingsOf(engine.topicPrograms().changedSince(last.ran), domain, bindingsAtCut) : bindingsAtCut.values()].filter(b =>
      b.domain === domain && needsBindingSync(engine, b))
    const exact = pending.length === 0 ? new Set<string>() : exactNames(bindingsAtCut.values())
    // Coalesce cold module reads. Registration and migrations still run in binding order.
    // On partial availability let programFor attribute the interruption to the right topic.
    const begins = (binding: BindRegister): boolean => !restoring && binding.interpreterRef === BATCH_INTERPRETER_REF && binding.topics.every(topic => engine.getBinding(topic) === undefined)
    if (pending.length > 1 || pending.some(begins)) {
      const missing = new Set<string>()
      for (const binding of pending) for (const hash of await programs.missing(binding, begins(binding))) missing.add(hash)
      if (missing.size > 0) await this.#fetchBound([...missing]).catch(() => undefined)
    }
    for (const b of pending) {
      const program = await this.programFor_(b, programs)
      if (!engine.hasProgram(program.hash)) engine.registerProgram(program)
      // What each topic and each name with a star runs comes with the state
      if (restoring) continue
      try { await syncBinding(engine, b, programs, exact, binding => this.programFor_(binding, programs)) }
      catch (cause) {
        if (b.takes === undefined || cause instanceof FoldInterruptedError) throw cause
        throw new FoldInterruptedError({ reason: 'host-fault', detail: 'BIND_MIGRATION_FAILED:' + b.topics[0]!, cause })
      }
    }
    if (!restoring) engine.broughtTo = { bindings: bindingsAtCut, since, programs, ran: engine.topicPrograms() } satisfies BroughtTo
  }

  /** Whether something was bound in `domain` by `atMs` that `engine` doesn't run yet: a fold does that at the next fact only. */
  lagsBehind_(engine: DomainFoldEngine, domain: string, atMs: number): boolean {
    return [...this.bindingsAt_(atMs).values()].some(b => b.domain === domain && needsBindingSync(engine, b))
  }

  /**
   * `engine`, or a copy that runs what was bound by `atMs`. A state that is written down or read for `atMs` is the one there, whoever folded it and
   * whenever: each device comes to the same root, and who starts from there takes every change until then for tried (`startFrom`).
   */
  async caughtUp_(engine: DomainFoldEngine, domain: string, throughMs: number, atMs: number): Promise<DomainFoldEngine> {
    const last = this.#parts.folding.settledHistory_.get(domain)?.findLast(r => r.entry.head.at! <= throughMs)
    const marks = (await this.marksAfter_(domain, last && rowOf(last.entry))).filter(row => row.entry.head.at! <= throughMs)
    if (marks.length === 0 && !this.lagsBehind_(engine, domain, atMs)) return engine
    const copy = engine.clone()
    if (marks.length > 0) await copy.fold(marks)
    await this.syncBindings_(copy, domain, atMs)
    return copy
  }

  /** What the withdrawals of a domain show, as entries. None goes, so their count says whether there are more now; so do the keys that this device has. */
  readonly #withdrawnRequests = new Map<string, { readonly count: number; readonly keys: number; readonly rows: readonly LogEntry[] }>()

  /**
   * The entries that counted once and were withdrawn with their request shown: they leave their mark at their own place, whoever has them or not
   * (docs/ENTRY_FORMAT.md §3). In a private domain the request is sealed: what is wrong inside counts for nobody. The fold waits for a key that
   * this device is still to get.
   */
  async #requestsKept(domain: string): Promise<readonly LogEntry[]> {
    const from = this.#parts.authority.view_?.latest().registers.withdrawnRequests
    if (from === undefined || from.size === 0) return []
    const label = domainLabel(this.#parts.domains.specs_.get(domain)), keys = label === undefined || label === 'public' ? 0 : this.#parts.keyring.groupKeys_.get(label)?.size ?? 0
    const known = this.#withdrawnRequests.get(domain)
    if (known?.count === from.size && known.keys === keys) return known.rows
    const rows: LogEntry[] = []
    for (const id of factsNamedIn(from, domain)) {
      const shown = from.get(domainFactKey(domain, id))!
      let open = shown instanceof Uint8Array ? shown : null
      if (!(shown instanceof Uint8Array)) {
        const epoch = bytesToHex(shown.epoch), key = label === undefined ? null : this.#parts.keyring.getGroupKey(label, epoch)
        if (key === null) {
          // Somebody who may not read the domain any more keeps what they have
          const at = this.#parts.authority.view_!.latest()
          if (label === undefined || !groupAdmits(authorityGenesisOf(this.#parts.genesis), at.registers, label, this.#parts.identity.id, Math.max(this.#parts.host.nowMs(), at.timeMs + 1))) continue
          throw new FoldInterruptedError({ reason: 'key-missing', key: { group: label, epoch }, detail: `a withdrawn request of ${domain}` })
        }
        open = await openSealing({ sealing: shown }, requestOf(hexToBytes(id)), key.key)
      }
      const entry = open === null ? null : readShownRequest(hexToBytes(id), open)
      if (entry !== null && bytesToHex(entry.head.log) === this.#parts.logId && entry.head.domain === domain) rows.push(entry)
    }
    rows.sort((a, b) => compareAuthored(rowOf(a), rowOf(b)))
    this.#withdrawnRequests.set(domain, { count: from.size, keys, rows })
    return rows
  }

  /** Those of them that stand after `after`, the last entry that a fold has, or after what the domain starts from where it has none. */
  async marksAfter_(domain: string, after: FoldItem | undefined): Promise<FoldRow[]> {
    const kept = await this.#requestsKept(domain)
    if (kept.length === 0) return []
    const from = this.#parts.bases.checkpointBases_.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY
    return kept.filter(entry => after === undefined ? entry.head.at! > from : compareAuthored(rowOf(entry), after) > 0)
      .map((entry): FoldRow => ({ ...this.trialOf_(domain, entry, { position: entry.head.at! }), withdrawn: true }))
  }

  /** Whether one of them stands after `after` and no later than `through`, or that isn't known yet. */
  marksBetween_(domain: string, after: FoldItem | undefined, through: { readonly t: number; readonly id: string }): boolean {
    const count = this.#parts.authority.view_?.latest().registers.withdrawnRequests.size ?? 0, known = this.#withdrawnRequests.get(domain)
    if (count === 0) return false
    return known?.count !== count || known.rows.some(entry => (after === undefined || compareAuthored(rowOf(entry), after) > 0) && compareAuthored(rowOf(entry), through) <= 0)
  }

  async programFor_(b: BindRegister, programs = this.#parts.modulePrograms!): Promise<LogProgram> {
    const missing = await programs.missing(b)
    if (missing.length > 0) {
      try { await this.#fetchBound(missing) }
      catch (cause) {
        if (b.takes === undefined) throw cause
        throw new FoldInterruptedError({ reason: 'missing-content', missing, detail: 'BIND_CONTENT_MISSING:' + b.topics[0]!, cause })
      }
      const absent = await programs.missing(b)
      if (absent.length) throw new FoldInterruptedError({ reason: 'missing-content', missing: absent, detail: 'BIND_CONTENT_MISSING:' + b.topics[0]! })
    }
    // Without the group's key it can't be known what it runs, and nothing runs it: with one its first call asks again
    if (this.#runOf(b) === undefined) await this.#opens(b).catch((error: unknown) => { if (!(error instanceof FoldInterruptedError) || error.reason !== 'key-missing') throw error })
    try { return await programs.prepare(b) } catch (cause) {
      throw cause instanceof FoldInterruptedError ? cause : new FoldInterruptedError({ reason: 'missing-content', missing: contentResourceHashes([b.module]), detail: 'BATCH_PROGRAM_MISSING:' + b.topics[0]!, cause })
    }
  }

  /** What a fold runs for what is dated `atMs`; for `MAX_SAFE_INTEGER`, what is bound and holds now. */
  bindingsAt_(atMs: number): ReadonlyMap<string, BindRegister> { return this.#parts.authority.view_?.bindings(atMs, atMs === Number.MAX_SAFE_INTEGER ? this.#parts.now() : atMs) ?? NO_BINDINGS }

  /**
   * The log's on-log bindings as this session's authority view holds them now (empty before it has one). In a private domain content that
   * the binding names by its sealed copy stands here by its own hash, once this device opened it.
   */
  bindings(): readonly BindRegister[] {
    this.#parts.life.assertOpen_()
    return this.#parts.authority.view_ === null ? [] : [...this.#parts.authority.view_.bindings(Number.MAX_SAFE_INTEGER).values()].map(b => this.#runOf(b) ?? b)
  }

  /** The program a topic runs now, when it is bound on-log to a module. */
  programOf(topic: string): LogProgram | undefined {
    const domain = this.#parts.domains.domainOf(topic), hash = this.#parts.domains.engines_.get(domain)?.programAt(topic)
    return hash === undefined ? undefined : this.#parts.modulePrograms?.get(hash, domain)
  }

  /** Content that somebody names in a private domain, loaded with the first such name. */
  ownContent_(): Promise<OwnContent> {
    this.#ownContentLoaded ??= import('./own-content.js').then(({ OwnContent }) => new OwnContent({
      states: this.#parts.states,
      cas: () => this.#parts.modulePrograms!.options.cas,
      fetchContent: hashes => this.#parts.content.fetchContent(hashes),
      fetchOpen: (...asked) => this.#parts.content.fetchOpen_(...asked),
      refusePrivate: async hashes => (await authoring()).refusePrivate(this.#parts.claimed, hashes),
      declaredAfter: (domain, atMs) => [...this.#parts.entries.known.get(domain)?.values() ?? []].flatMap(entry => entry.head.at! > atMs ? entry.content : []).slice(0, 256),
    }))
    this.#ownContentLoaded.catch(() => { this.#ownContentLoaded = null })
    return this.#ownContentLoaded
  }
  #ownContentLoaded: Promise<OwnContent> | null = null

  /** What bindings of private domains run, by domain and program, as far as they were opened here. */
  readonly #opened = new Map<string, Pick<BindRegister, 'module' | 'imports' | 'config'>>()
  #runOf(b: BindRegister): BindRegister | undefined {
    const own = this.#opened.get(`${b.domain} ${b.programHash}`)
    return own !== undefined ? { ...b, ...own } : (domainLabel(this.#parts.domains.specs_.get(b.domain)) ?? 'public') === 'public' ? b : undefined
  }

  /** What such a binding runs, and names by a sealed copy only. */
  readonly #behindCopies = new Set<string>()
  async #opens(b: BindRegister): Promise<BindRegister> {
    if (this.#runOf(b) === undefined) {
      const own = await (await this.ownContent_()).runs(b), names = (of: Pick<BindRegister, 'module' | 'imports' | 'config'>) => contentResourceHashes([of.module, of.imports, of.config ?? null]), said = new Set(names(b))
      for (const hash of names(own)) if (!said.has(hash)) this.#behindCopies.add(hash)
      this.#opened.set(`${b.domain} ${b.programHash}`, own)
    }
    return this.#runOf(b)!
  }

  /** Fetches what bindings run. What they name themselves anybody may hear, and the rest is asked for by its copy. An interpreter or builtin comes as every program that the registry names. */
  async #fetchBound(hashes: readonly string[]): Promise<void> {
    const programs = hashes.filter(hash => this.#registryNames(casRef(hash), 'interpreter') || this.#registryNames(casRef(hash), 'builtin')), rest = hashes.filter(hash => !programs.includes(hash))
    const open = rest.filter(hash => !this.#behindCopies.has(hash)), others = rest.filter(hash => this.#behindCopies.has(hash))
    await Promise.all([...programs.map(hash => this.#interpreterHere(casRef(hash))), open.length > 0 && this.#parts.content.fetchContent(open, undefined, { isPublic: true }), others.length > 0 && this.#parts.content.fetchContent(others)])
  }

  /** `program` as `bindTopic` names it in the log: whoever names it so beforehand names the same program. */
  asBound<T extends Omit<BindTopicParams, 'domain' | 'topic'>>(domain: string, program: T): Promise<T> {
    this.#parts.life.assertOpen_()
    return this.nameable_(domain, program)
  }

  /** `program` as a binding of `domain` may name it to anybody (`OwnContent.bound`). It throws where it names private content that would have to go out openly. */
  async nameable_<T extends Omit<BindTopicParams, 'domain' | 'topic'>>(domain: string, program: T): Promise<T> {
    const sealed = this.#parts.modulePrograms !== null && this.#parts.states.epochs(domain) !== null
    await (await authoring()).refusePrivate(this.#parts.claimed, sealed ? contentResourceHashes([program.initialState ?? null]) : bindContent(program))
    return sealed ? (await this.ownContent_()).bound(domain, program) : program
  }

  /**
   * One entry to fold on its own, by the newest rules or as of `position`. By the newest what ends by the clock is judged at the entry's own date, as in the fold that it goes into: the newest
   * change may be a day old, and what somebody had until an hour ago is over. `unlimited`: a guest may write as much as they like.
   */
  trialOf_(domain: string, entry: LogEntry, { position = Number.MAX_SAFE_INTEGER, unlimited }: { readonly position?: number; readonly unlimited?: boolean } = {}): FoldRow {
    const dateMs = entry.head.at!, place = position === Number.MAX_SAFE_INTEGER ? { position: dateMs, placeMs: position } : { position }
    return { entry, rules: this.rulesAt_(domain, { ...place, dateMs }, unlimited) }
  }

  /**
   * What the log's rules say in `domain` at a place (`LogAuthorityView.rulesAt`). A session that hasn't read them yet (simulation, peers that reconcile directly) decides nothing:
   * what it folds then is provisional, and is folded again under them once it syncs.
   */
  rulesAt_(domain: string, place: RulesPlace, unlimited = false): LogRules {
    const view = this.#parts.authority.view_, unread = this.#parts.domains.readRules ? {} : { unread: true as const }
    const fuel = this.#factFuel(domain, view?.atTime(place.position, place.placeMs).registers)
    if (view === null) return {
      ...unread, fuel: () => fuel, admit: () => ({}), standsAs: () => ({}), can: (_who, word) => (isWord(word) ? true : null), words: () => [...LOG_WORDS].sort(), holders: () => [], via: () => null, only: () => [[]], inCircle: () => false, domainOf: name => this.#parts.domains.domainOf(name),
      introduces: (author, account) => ({ holds: true, free: true, binds: false, owner: account === null ? deviceSubjectOf(author) : `acct:${account}`, trusted: true, key: deviceSubjectOf(author) }),
      interpreter: name => (name === DEFAULT_INTERPRETER ? this.#parts.genesis.interpreter : null),
    }
    const rules = view.rulesAt(domain, place, {
      fuel: () => fuel, signedIn: entry => { this.#parts.guests.noteSignedInGuest_(entry) },
      proven: (verifier, statement, stark) => {
        const regs = view.atTime(place.position, place.placeMs).registers
        if (domainUsesAt(regs, domain, place.position)?.includes(verifier) !== true) return 'unlisted'
        const seg = registryAt(regs, verifier, place.position, placeOfDomain(domain))
        if (seg === undefined || seg.registry !== 'proof' || seg.ref !== ZK_SHOWN_VERIFIER_REF || seg.profile !== ZK_SHOWN_PROFILE) return 'unlisted'
        return this.#parts.laws.zkRuntime_ === null ? 'not-loaded' : this.#parts.laws.zkRuntime_.checkRaw(statement, stark)
      },
    })
    return { ...rules, ...unread, ...(!unlimited ? {} : {
      admit: (entry: LogEntry, topic: string) => {
        const standing = rules.admit(entry, topic)
        if (standing?.guest === undefined) return standing
        const { limits: _, ...guest } = standing.guest
        return { ...standing, guest }
      },
    }) }
  }

  /** This build's standard programs, interpreter, and heavy builtins: it needs none of them from anybody. That list tells only which build asks. */
  standardHere_(): string[] {
    if (this.#parts.modulePrograms?.options.cas === undefined) return []
    const own = [...STANDARD_BY_HASH.keys(), parseCasRef(QUICKJS_INTERPRETER_REF), parseCasRef(SQLITE_BUILTIN_REF)]
    return [...new Set(own.map(hash => hash.slice(0, HAS_DIGITS)))]
  }

  /** Put those of `hashes` that are standard programs of this build into the store; skip this build's own interpreter and heavy builtins; gives back the others. */
  async takeStandardPrograms(hashes: readonly string[]): Promise<readonly string[]> {
    const cas = this.#parts.modulePrograms?.options.cas
    const ownBinaries = new Set([parseCasRef(QUICKJS_INTERPRETER_REF), parseCasRef(SQLITE_BUILTIN_REF)])
    const names = cas === undefined ? [] : hashes.flatMap(hash => STANDARD_BY_HASH.get(hash) ?? [])
    if (names.length > 0) {
      const here = await cas!.getRawMany(names.map(name => ({ hash: parseCasRef(STANDARD_PROGRAMS[name]!.ref), partition: 'public' })))
      const lacked = names.filter((_, i) => here[i] === null)
      if (lacked.length > 0) await seedStandardModules(cas!, lacked)
    }
    return hashes.filter(hash => !STANDARD_BY_HASH.has(hash) && !ownBinaries.has(hash))
  }

  /** Content that came along with checkpoints, from the service or a peer: each node is stored only if it hashes to its name. */
  async takeCheckpointContent(nodes: readonly TransferredCasNode[]): Promise<void> {
    this.#parts.life.assertOpen_()
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas === undefined || nodes.length === 0) return
    const plain = await plainCasTransferBodies(nodes.map(n => ({ hash: n.hash, body: n.encoded })), cas.maxChunkBytes + 65_536)
    await cas.putManyVerified(nodes.map((n, i) => ({ hash: n.hash, bytes: plain[i]!, partition: 'public' as const })))
  }

  /** This device's copy of a program body: inline in its registry entry, in its own CAS, or the interpreter/builtin it was built with (never fetched from the log). */
  async #heldProgramBody(ref: string): Promise<Uint8Array | null> {
    const held = this.#parts.authority.view_?.programs.held(ref)
    if (held !== undefined) return held
    const cas = this.#parts.modulePrograms?.options.cas, here = cas === undefined ? null : await readBlobDag(cas, parseCasRef(ref), 'public', { maxBytes: PROGRAM_MAX_BYTES })
    if (here !== null) return here
    if (ref === QUICKJS_INTERPRETER_REF) return (await import('./interpreter-in-log.js')).ownBody()
    if (ref === SQLITE_BUILTIN_REF) return (await import('./builtin-in-log.js')).ownSqliteBody()
    return null
  }

  /**
   * A program body for a peer that asked for it: only one this log's registry names (any entry, at
   * any position) and this device holds itself, so a peer link is never a relay for other content.
   */
  async peerProgramBody(ref: string): Promise<Uint8Array | null> {
    return this.#registryNames(ref) ? this.#heldProgramBody(ref) : null
  }

  /** Whether an entry of the log's registry, at any position, names `ref` (as a program of `kind`). */
  #registryNames(ref: string, kind?: RegistryKind): boolean {
    const registry = this.#parts.authority.view_?.latest().registers.registry, standard = [...STANDARD_REGISTRY.values(), ...SEQUENCE_REGISTRY.values()]
    return [...(registry?.values() ?? []), standard].some(segments => segments.some(s => s.ref === ref && (kind === undefined || s.registry === kind)))
  }

  /** Put the interpreter `ref` where reducers read it, which is this device's CAS. One that can't be had stays missing, and what needs it waits. */
  async #interpreterHere(ref: string): Promise<void> {
    const inline = this.#parts.authority.view_?.programs.held(ref) !== undefined, cas = this.#parts.modulePrograms?.options.cas
    const body = await this.loadProgramBody_(ref).catch(() => null)
    if (inline && body !== null && cas !== undefined) await putBlobDag(cas, body, 'public')
  }

  /** Program bodies being fetched, so concurrent loads of one ref share a fetch. */
  readonly #bodyFetches = new Map<string, Promise<Uint8Array>>()

  /**
   * A program body a registry entry names (§4): inline in its entry or in this device's CAS, else
   * from every linked peer and, as a fallback source, the host, all asked at once: the first body
   * that hashes to the ref wins and the other asks are cancelled. A won body is kept in this
   * device's CAS (content-addressed, so later segments read it there and this device serves it on
   * from its own copy). When every source answered none or timed out (one timeout, however many
   * peers): `FINALITY_PROGRAM_UNAVAILABLE`, never a wait for a peer to appear. The runtime checks
   * the bytes against the ref again before it runs them.
   */
  loadProgramBody_(ref: string): Promise<Uint8Array> {
    let pending = this.#bodyFetches.get(ref)
    if (pending === undefined) {
      pending = this.#fetchProgramBody(ref).finally(() => this.#bodyFetches.delete(ref))
      this.#bodyFetches.set(ref, pending)
    }
    return pending
  }

  async #fetchProgramBody(ref: string): Promise<Uint8Array> {
    const held = await this.#heldProgramBody(ref)
    if (held !== null) return held
    const cas = this.#parts.modulePrograms?.options.cas
    const hash = parseCasRef(ref)
    const cancel = new AbortController()
    const sources: Promise<Uint8Array | null>[] = [...this.#parts.peers.bodyPeers_].map(peer => peer.fetchBody(ref, { signal: cancel.signal }))
    if (cas !== undefined) {
      sources.push(this.#parts.content.fetchContentInto_(cas, [hash], { isPublic: true }).then(() => readBlobDag(cas, hash, 'public', { maxBytes: PROGRAM_MAX_BYTES })).catch(() => null))
    }
    const bytes = await new Promise<Uint8Array | null>(resolve => {
      let open = sources.length
      if (open === 0) resolve(null)
      for (const source of sources) {
        void source.then(b => {
          if (b !== null && programRef(b) === ref) resolve(b)
          else if (--open === 0) resolve(null)
        }, () => { if (--open === 0) resolve(null) })
      }
    })
    cancel.abort()
    if (bytes === null) throw new Error(`FINALITY_PROGRAM_UNAVAILABLE: ${ref}`)
    if (cas !== undefined) await putBlobDag(cas, bytes, 'public')
    return bytes
  }

  /** The registry entry that a name has for `domain` at a position, as this replica's authority view folds it. */
  registryOf_(domain: string): ResolveRegistry { return (name, position) => {
    const view = this.#parts.authority.view_
    // A genesis segment starts before any position: the genesis seeds the registry at its own
    return view === null ? undefined : registryAt(view.latest().registers, name, Math.max(position, GENESIS_POSITION), placeOfDomain(domain))
  } }

  /** Most fuel one fact may spend folding in the domain of `name` now (`TopicSettings.limits`). */
  factFuel(name: string = ROOT_TOPIC): number { return this.#factFuel(this.#parts.domains.domainOf(name), this.#parts.authority.view_?.latest().registers) }
  #factFuel(domain: string, rules: Pick<AuthorityRegisters, 'domains'> | undefined): number { return fuelOf(rules?.domains.get(domain)?.limits ?? this.#parts.domains.specOf_(domain)?.limits) }

  /** Put the state that `ref` names into `engine`. What a topic holds is loaded when somebody asks for it, but for the topics this device always has; if it names none, those that are here already. */
  async startFrom_(engine: DomainFoldEngine, domain: string, ref: StateRef, atMs: number): Promise<void> {
    await perfTimeAsync('checkpoint.import', async () => { engine.start((await this.#parts.states.open(domain, ref)).rows) })
    // Each change until then was tried: what the state still runs is what goes on
    engine.followed = new Map([...this.bindingsAt_(atMs).values()].filter(b => b.domain === domain && takesOver(b)).flatMap(b =>
      {
      const runs = engine.programAt(b.topics[0]!), step = [b, ...[...b.earlier ?? []].reverse()].find(e => e.programHash === runs)
      return b.topics.map(t => [t, { revision: b.revision, refused: step === b ? null : 'unknown', form: step?.follows?.stateSchemaVersion }] as const)
    }))
    if (this.#residentTopics === undefined) await this.#parts.states.loadHere(domain, ref, engine.rows())
    else await engine.hydrateTopics([...this.#residentTopics].filter(topic => engine.hasTopic(topic)))
  }

  /**
   * The engine a domain's settled fold starts from: its checkpoint's state when it booted from
   * one (with the programs its bindings name), else the genesis bindings.
   */
  async baseEngine_(domain: string): Promise<DomainFoldEngine> {
    const engine = this.freshEngine_(domain)
    const cp = this.#parts.bases.checkpointBases_.get(domain)
    if (cp === undefined) return engine
    if (this.#parts.authority.view_ !== null && this.#parts.modulePrograms !== null) {
      for (const b of this.#parts.authority.view_.bindings(cp.positionMs).values()) {
        if (b.domain !== domain) continue
        const program = await this.programFor_(b)
        if (!engine.hasProgram(program.hash)) engine.registerProgram(program)
      }
    }
    await this.startFrom_(engine, domain, cp.state!, cp.positionMs)
    await this.registerStatePrograms_(engine, domain)
    return engine
  }

  /**
   * Register the programs an imported state (a checkpoint's, a kept fold's) names that the
   * bindings at its cut no longer do: a template's instance (`proc-tree/<pid>`) keeps the
   * program it was created with after the template is bound again, and a device that kept running
   * still holds that program. Each comes from the binding that named it
   * (`LogAuthorityView.bindingOfProgram`); its module loads on first use, as any program's, so a
   * restore fetches nothing more. A program no binding the authority view holds names stays
   * missing (`TOPIC_PROGRAM_MISSING` when a command reaches its topic).
   */
  async registerStatePrograms_(engine: DomainFoldEngine, domain: string, programs = this.#parts.modulePrograms): Promise<void> {
    const view = this.#parts.authority.view_
    if (view === null || programs === null) return
    for (const own of engine.ownTopics().values()) {
      if (engine.hasProgram(own.programHash)) continue
      const binding = bindingOfOwn(own, domain)
      engine.registerProgram(await programs.prepare(binding))
    }
    const hashes = new Set<string>()
    for (const hash of engine.topicPrograms().values()) if (!engine.hasProgram(hash)) hashes.add(hash)
    for (const hash of hashes) {
      const binding = view.bindingOfProgram(domain, hash)
      if (binding === undefined) continue
      if (this.#runOf(binding) === undefined) await this.#opens(binding).catch(() => undefined)
      engine.registerProgram(await programs.prepare(binding))
    }
  }

  /** Memoized dual-blind salt-derived `once` marks keyed by `(domain, receiver, id, head, targetTopic, epochs)`. */
  readonly #privateOutboxMarkCache = new Map<string, readonly Uint8Array[]>()

  /**
   * Compute candidate dual-blind salt-derived `once` marks (`BLAKE3_KEYED(K_TAG, rowSalt || context)`)
   * for a private domain's outbox row `out/<receiver>/<id>` (empty for public domains).
   */
  privateOutboxMarks(
    domain: string,
    receiver: string,
    id: string,
    row: OutboxRow,
    targetTopic: string,
    ownLog: Uint8Array,
  ): readonly Uint8Array[] {
    const epochs = this.#parts.states.epochs(domain)
    if (epochs === null) return []
    const cacheKey = `${domain}\0${receiver}\0${id}\0${bytesToHex(row.head)}\0${targetTopic}\0${epochs.join(',')}`
    const cached = this.#privateOutboxMarkCache.get(cacheKey)
    if (cached !== undefined) return cached
    if (!isStateTreeLoaded()) return []
    const context = outboxPurposeContext(['topic', targetTopic], { log: ownLog, domain, map: ['out', receiver] })
    const out: Uint8Array[] = []
    for (const epoch of epochs) {
      let stateKey: PlaceKey
      try { stateKey = this.#parts.states.key(domain, epoch) } catch { continue }
      const rowKey = deriveMapPlaceKey(stateKey, ['out', receiver, id])
      const t0 = Tree.of({ entry: row.entry, source: row.source, author: row.author, payload: row.payload, ends: row.ends }, [rowKey])
      try {
        const t1 = t0.with([{ path: ['head'], record: row.head }])
        if (t1 instanceof Tree) {
          try {
            const w = t1.prove(['head'])
            const rowSalt = extractPrivatePathSalt(w, [])
            if (rowSalt !== null) out.push(saltOnceMark(rowSalt, context))
          } finally {
            t1.release()
          }
        }
      } finally {
        t0.release()
      }
    }
    if (this.#privateOutboxMarkCache.size >= 1024) {
      this.#privateOutboxMarkCache.delete(this.#privateOutboxMarkCache.keys().next().value!)
    }
    this.#privateOutboxMarkCache.set(cacheKey, out)
    return out
  }

  /**
   * All candidate `OnceMarks` names for an outbox row: 1 standard mark for public domains, or
   * salt-derived `ever/...` dual-blind marks (one per epoch key) for private domains.
   */
  outboxOnceMarkNames(sourceDomain: string, receiverKey: string, row: OutboxRow, targetTopic: string): readonly string[] {
    const logBytes = hexToBytes(this.#parts.logId)
    const place = `${this.#parts.logId}/${sourceDomain}`
    const priv = this.privateOutboxMarks(sourceDomain, receiverKey, row.id, row, targetTopic, logBytes)
    if (priv.length > 0) return priv.map(mark => markName({ place, mark, ends: null }))
    return [markName({
      place,
      mark: onceMark(['topic', targetTopic], { log: logBytes, domain: sourceDomain, map: ['out', receiverKey], key: row.id }),
      ends: row.ends,
    })]
  }

  /** The log a fold engine belongs to: this log, and its family root once the genesis is held. */
  #introducerMade: TopicIntroducer | null = null
  /** The program of an introduced topic. Its content, and what runs processes, are asked for by its first run. */
  async ownProgram_(binding: BindRegister): Promise<LogProgram> {
    return this.#parts.modulePrograms!.prepare(binding)
  }

  /** Decides about `setReducer`, and makes the programs it names. */
  get #introducer(): TopicIntroducer | null {
    if (this.#introducerMade === null && this.#parts.modulePrograms !== null) this.#introducerMade = { decide: decidesReducer, program: async (own, domain) => await this.ownProgram_(bindingOfOwn(own, domain)) as DomainProgram }
    return this.#introducerMade
  }

  #foldLog(): Parameters<typeof foldEngineOptionsOf>[1] {
    return {
      logId: this.#parts.logId,
      shown: this.#parts.laws.sources_,
      ...(this.#introducer === null ? {} : { introducer: this.#introducer }),
      familyRootLogId: familyRootOf(this.#parts.genesis),
      privateOutboxMarks: (domain, receiver, id, row, targetTopic, ownLog) => this.privateOutboxMarks(domain, receiver, id, row, targetTopic, ownLog),
    }
  }

  /** An engine with the domain's programs and initial bindings, nothing applied. */
  freshEngine_(domain: string): DomainFoldEngine {
    const spec = this.#parts.domains.specs_.get(domain)!
    const engine = new DomainFoldEngine(foldEngineOptionsOf(spec, this.#foldLog()))
    for (const prog of this.programs_.values()) engine.registerProgram(prog)
    for (const b of this.initialBindings_) {
      if (b.domain === domain) {
        engine.bindInitial(b.topic, b.programHash, b.initialState)
      }
    }
    return engine
  }

  /** The programs of the log, over the content this device has (`LogSessionOptions.modules`). */
  makePrograms_(modules: SessionModules): ModulePrograms {
    return new ModulePrograms({
      logId: this.#parts.logId,
      cas: modules.cas,
      sandbox: meteredSandbox(modules.sandbox, () => this.#parts.meter.add('reducerCalls')),
      // This device's writes fold as `own` work on a pooled host
      localAuthor: this.#parts.identity.id,
      batch: new BatchSource(modules.cas, {
        creator: async () => hexToBytes(this.#parts.genesis.creator),
        key: this.#parts.keyOf,
        label: domain => domainLabel(this.#parts.domains.specs_.get(domain)) ?? 'public',
        topics: domain => this.#parts.states.topics(domain),
        topicsReady: () => this.#parts.states.topicsReady(),
        parts: (domain, hashes) => this.#parts.states.nodes(domain, hashes),
        bad: (domain, hash) => { this.#parts.states.parts(domain).bad(hash) },
        epoch: (domain, atMs) => this.#parts.states.epochOf(domain, atMs),
        keys: (domain, epoch) => this.#parts.states.topicKeys(domain, epoch),
        declared: async (domain, ids, atMs) => (await this.ownContent_()).declared(modules.cas, domain, ids, atMs, true),
        content: async (domain, hash) => {
          if (await modules.cas.get(hash, 'public') !== null) return
          const isPublic = domainLabel(this.#parts.domains.specOf_(domain)) === 'public'
          if (isPublic) await this.#parts.states.refuseForeign([hash])
          await this.#parts.content.fetchContent([hash], undefined, { isPublic })
        },
      }),
      ...(modules.maxMemoryBytes !== undefined ? { maxMemoryBytes: modules.maxMemoryBytes } : {}),
      runs: binding => this.#runOf(binding),
      opens: binding => this.#opens(binding),
      declared: async (...asked) => (await this.ownContent_()).read(...asked),
      deriveHost: binding => this.#parts.tables.deriveHost_(binding, modules),
    })
  }
}

/** What `LogSession` hands on to `SessionPrograms`. */
export type SessionProgramsCalls = Pick<SessionPrograms, 'mirrorsTopic' | 'bindingsAwaitCheckpoint' | 'bindings' | 'programOf' | 'asBound' | 'takeCheckpointContent' | 'peerProgramBody' | 'factFuel' | 'outboxOnceMarkNames' | 'takeStandardPrograms' | 'privateOutboxMarks'>
