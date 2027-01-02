import { perfCount } from '@chronolog/canonical'
import type { LogEntry } from '@chronolog/kernel'
import { type ContentAddressedStore, encodeCasNode, parseCasRef } from '@chronolog/records'
import { type ContentPlace, DeclaredContent } from './declared-content.js'
import { domainLabel } from './domain-records.js'
import type { SealedCopy } from './entry-log.js'
import type { ContentToSend } from './log-content-probe.js'
import { contentOf, declaredContent } from './log-programs.js'
import { claimedContent } from './log-result-nodes.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionGuests } from './log-session-guests.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import { authoring, contentProbe } from './log-session-later.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { PutContentBody, PutContentRequest, TransferredCasNode } from './log-session-types.js'
import { errorMessage, LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_SERVICE_HOLDS_CONTENT_HASHES } from './log-session-wire-limits.js'
import type { SessionWriting } from './log-session-writing.js'
import type { NamedContent } from './named-content.js'
import { BATCH_INTERPRETER_REF, DEFAULT_SQLITE_BUILTIN, QUICKJS_INTERPRETER_REF, SQLITE_BUILTIN_REF } from './program-registry.js'
import { publicNames } from './public-name.js'

/** What `SessionPublishing` uses of the session. */
export interface SessionPublishingParts extends Pick<SessionBase, 'genesis' | 'logId' | 'modulePrograms' | 'now' | 'states' | 'store'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'online' | 'request_' | 'withHostClock_'>
  readonly guests: Pick<SessionGuests, 'guestCredential_' | 'mayWriteIn_'>
  readonly idle: Pick<SessionIdle, 'foregroundBusy' | 'prefetch' | 'prefetcher_' | 'requested_' | 'savesData_'>
  readonly content: Pick<SessionContent, 'fetchContent' | 'fetchNodesInto_'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly lanes: Pick<SessionBatchLanes, 'liesReckoned_' | 'sequenceMoved_' | 'signersNow_'>
  readonly own: Pick<SessionOwnWrites, 'rowOf_'>
  readonly work: Pick<SessionFoldWork, 'retries_'>
  readonly writing: Pick<SessionWriting, 'authoringAccess_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'specOf_' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'closing_' | 'whileOpen_'>
}

/** Giving content to the host: what entries declare, states, results, and the programs every device needs. */
export class SessionPublishing {
  readonly #parts: SessionPublishingParts

  constructor(parts: SessionPublishingParts) {
    this.#parts = parts
  }

  readonly #publishingRoots = new Map<string, Promise<number>>()

  /** Record public CAS hashes already confirmed held whole by the host (e.g. from `holdsContent`). */
  noteHostHolds(hashes: Iterable<string>): void {
    for (const h of hashes) this.#parts.host.at_.holds.add(h)
  }

  /** Put public content (each root and everything it links) on the host for the log. */
  async publishContent(roots: readonly string[]): Promise<number> {
    this.#parts.life.assertOpen_()
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas === undefined) throw new Error('SESSION_NO_MODULE_STORE')
    if (!this.#parts.host.host) throw new Error('SESSION_NO_HOST')
    for (const hash of roots) if (await cas.getRaw(hash, 'public') === null && await cas.getRaw(hash, 'private') !== null) throw new Error(`CONTENT_NOT_PUBLIC:${hash}`)
    // Coalesce concurrent uploads of the exact same root (e.g. background content.put + entry push)
    // so neither waits for a duplicate putContent round trip. Preempt idle prefetch so uploads
    // never fight background downloads for WAN bandwidth.
    if (roots.length === 1) {
      const only = roots[0]!
      const existing = this.#publishingRoots.get(only)
      if (existing !== undefined) return existing
      const run = this.#parts.idle.requested_(() => this.#publishContentChecked(cas, this.#parts.host.host!, roots))
      this.#publishingRoots.set(only, run)
      try { return await run } finally {
        if (this.#publishingRoots.get(only) === run) this.#publishingRoots.delete(only)
      }
    }
    const inFlight = roots.map(r => this.#publishingRoots.get(r)).filter((p): p is Promise<number> => p !== undefined)
    if (inFlight.length > 0) await Promise.allSettled(inFlight)
    return this.#parts.idle.requested_(() => this.#publishContentChecked(cas, this.#parts.host.host!, roots))
  }

  /** Bring the state of `domain` whose top part this is to the service: the parts it lacks, and of the content they name what it lacks. */
  async publishState(name: string, top: string): Promise<number> {
    const domain = this.#parts.domains.domainOf(name)
    this.#parts.life.assertOpen_()
    const host = this.#parts.host.host, cas = this.#parts.modulePrograms?.options.cas
    if (host === null) throw new Error('SESSION_NO_HOST')
    if (cas === undefined) throw new Error('SESSION_NO_MODULE_STORE')
    // Content that this device never read and the service lacks: whoever has it gives it (`NamedContent`)
    return this.#parts.idle.requested_(() => this.#publishContentChecked(this.#withParts(domain, cas), host, [top]))
  }

  /** What this device can send of a private domain: the nodes that lie sealed with the parts of its state, and content in the clear. */
  #withParts(domain: string, cas: ContentAddressedStore): ContentToSend {
    const parts = this.#parts.states.parts(domain)
    return {
      getMany: async (asked, _partition, options) => {
        const nodes = await parts.read(asked), others = asked.filter((_, i) => nodes[i] === null), open = others.length === 0 ? [] : await cas.getMany(others, 'public', options)
        return nodes.map(node => node ?? open.shift()!)
      },
      leafSize: (hash, partition) => cas.leafSize(hash, partition),
      getTransferBodies: async (asked, encoding, options) => {
        const nodes = await parts.read(asked), others = asked.filter((_, i) => nodes[i] === null), bodies = others.length === 0 ? [] : [...await cas.getTransferBodies(others, encoding, options)]
        return nodes.map(node => {
          if (node === null) return bodies.shift()!
          const body = encodeCasNode(node.bytes, node.links)
          return { ok: true, value: { body, plainByteLength: body.byteLength } } as const
        })
      },
    }
  }

  /** Sends what the claims of entries name that the service has by now. The writes are done, so nobody waits for it, and what fails is let go: whoever looks for it runs the step. */
  publishResults_(domain: string, entries: readonly LogEntry[]): void {
    const cas = this.#parts.modulePrograms?.options.cas, label = domainLabel(this.#parts.domains.specs_.get(domain))!, source = cas === undefined ? null : label === 'public' ? cas : this.#withParts(domain, cas)
    const results = entries.map(entry => [domain, entry.copy, claimedContent(entry, label)] as const).filter(([, , roots]) => roots.length > 0)
    if (source === null || results.length === 0) return
    void this.#parts.life.whileOpen_(() => this.#parts.idle.requested_(async () => {
      for (const result of results) if (this.#parts.host.host !== null) await this.#publishContentChecked(source, this.#parts.host.host, result[2], [result])
    })).catch(() => { perfCount('session.results.not-sent') })
  }

  /** Only what the host does not hold yet goes out, and what it then names as missing (`NamedContent`). */
  async #publishContentChecked(cas: ContentToSend, host: LogServiceApi, roots: readonly string[], results?: PutContentBody['results']): Promise<number> {
    // A machine's next state shares all but a few pages with the one the host already took, so the walk stops at every
    // subtree it took before. A large new graph first asks the host what it holds whole (an image shared by its pages): none of that is sent
    const { contentToPublish, namedMissing } = await contentProbe()
    const { here, elsewhere, named: byPrograms } = await contentToPublish(cas, roots, this.#parts.host.at_.holds, this.#contentProbe(host))
    this.#programsName(byPrograms)
    let sent = 0
    for (let named: NamedContent | null = null, next = here; ;) {
      try {
        // What came with roots that were refused stays there, so it isn't sent again
        sent += next.length
        await this.#putNodes(cas, host, next, results === undefined ? roots : [], results)
        // Closed under links: the host found all that lies under the roots
        for (const hash of [...here, ...elsewhere]) this.#parts.host.at_.holds.add(hash)
        return sent
      } catch (err) {
        const missing = namedMissing(err)
        if (missing === null) throw err
        named ??= await this.named_(cas, roots)
        const more = await named.take(missing, this.#contentProbe(host))
        if ('why' in more) throw new Error(`${errorMessage(err)}; ${more.why}`, { cause: err })
        this.#parts.host.at_.holds.clear()
        next = more
      }
    }
  }

  /** What programs that this device put on the log only name, as an image (`contentNamedIn`), until the service has it. True: it said that it hasn't. */
  readonly #namedByPrograms = new Map<string, boolean>()
  #askedNamedMs = 0
  /**
   * Content (hashes) without which no other device can run a program that this device put on the log, and which the service lacks. The
   * program is accepted all the same: the content may come later, from whoever has it (`publishContent`).
   */
  get hostLacks(): readonly string[] { return [...this.#namedByPrograms].flatMap(([hash, lacks]) => (lacks ? [hash] : [])) }

  #programsName(hashes: readonly string[]): void {
    const news = hashes.filter(hash => !this.#namedByPrograms.has(hash))
    if (news.length === 0) return
    for (const hash of news) this.#namedByPrograms.set(hash, false)
    this.#askedNamedMs = 0
    void this.#parts.life.whileOpen_(() => this.askNamed()).catch(() => { perfCount('session.named.not-asked') })
  }

  /** Ask the service whether what those programs name is there by now: at once what it wasn't asked yet, and once a minute what it lacked. */
  async askNamed(): Promise<void> {
    const host = this.#parts.host.host, now = this.#parts.now()
    if (host === null || this.#namedByPrograms.size === 0 || now - this.#askedNamedMs < 60_000) return
    this.#askedNamedMs = now
    const asked = [...this.#namedByPrograms.keys()].slice(0, LOG_SERVICE_HOLDS_CONTENT_HASHES)
    let held: ReadonlySet<string>
    try { held = new Set(await this.#parts.idle.requested_(() => this.#contentProbe(host)(asked))) } catch (err) { this.#askedNamedMs = 0; throw err }
    for (const hash of asked) if (held.has(hash)) this.#namedByPrograms.delete(hash); else this.#namedByPrograms.set(hash, true)
  }

  /** For what is being published, so that the service hears of it now in any case. */
  readonly #contentProbe = (host: LogServiceApi) => async (asked: readonly string[]): Promise<readonly string[]> => (await host.holdsContent(this.#parts.logId, publicNames(asked))).held

  /** What a host names of what lies under `roots`. A node that isn't here is fetched by itself from whoever within reach has it. */
  async named_(cas: ContentToSend, roots: readonly string[]): Promise<NamedContent> {
    return new (await import('./named-content.js')).NamedContent(cas, roots, async hashes => {
      const own = this.#parts.modulePrograms?.options.cas
      if (own !== undefined) await this.#parts.content.fetchNodesInto_(own, this.#parts.host.host, publicNames(hashes), null, { links: false, bestEffort: true })
    })
  }

  /** Give the host `hashes`, which it named as missing from what an entry declares. Why not, when this device can do nothing more about them. */
  async giveNamed_(named: NamedContent, hashes: readonly string[]): Promise<{ readonly why: string; readonly nowhere?: true } | null> {
    const host = this.#parts.host.host
    if (host === null) return { why: 'there is no service' }
    const more = await named.take(hashes, this.#contentProbe(host))
    if ('why' in more) return more
    this.#parts.host.at_.holds.clear()
    try {
      await this.#parts.idle.requested_(() => this.#putNodes(named.cas, host, more, []))
      return null
    } catch (err) {
      // It takes no content from this device: then the entry stays refused
      if (errorMessage(err).startsWith('CONTENT_')) return { why: `it does not take them from this device: ${errorMessage(err)}` }
      throw err
    }
  }

  /** Put these nodes on the host. `roots`: what they make whole, or none; `results`: the same for what claims name. */
  async #putNodes(cas: ContentToSend, host: LogServiceApi, hashes: readonly string[], roots: readonly string[], results?: PutContentBody['results']): Promise<void> {
    let batch: TransferredCasNode[] = []
    let bytes = 0, plainBytes = 0
    const guestCred = !this.#parts.guests.mayWriteIn_() && this.#parts.guests.guestCredential_ !== null
      ? { accountId: this.#parts.guests.guestCredential_.accountId, ...this.#parts.guests.guestCredential_.attestation }
      : undefined
    // Independent immutable uploads overlap. Only the last request names roots,
    // after all prior batches have succeeded. Drain started work even on a CAS fault.
    const pending: Promise<unknown>[] = []
    const drain = async () => {
      const results = await Promise.allSettled(pending.splice(0))
      for (const r of results) if (r.status === 'rejected') throw r.reason
    }
    const flush = async (last: boolean) => {
      if (last || pending.length === 3) await drain()
      const nodes = batch
      batch = []
      bytes = 0; plainBytes = 0
      const sentBatch = this.#parts.host.withHostClock_(() => host.putContent(this.#parts.host.request_('put_content', this.#parts.logId, {
        nodes, roots: last ? [...roots] : [], ...(last && results !== undefined ? { results } : {}),
        ...(guestCred !== undefined ? { credential: guestCred } : {}),
      })))
      if (last) await sentBatch
      else {
        void sentBatch.catch(() => {}) // observed by drain, even if a read is slow
        pending.push(sentBatch)
      }
    }
    try {
      const { PUBLICATION_READS } = await contentProbe()
      // Bounded store reads, children before parents so a root never lands on the host ahead of its subtree.
      const order = [...hashes].reverse()
      for (let at = 0; at < order.length; at += PUBLICATION_READS) {
        const slice = order.slice(at, at + PUBLICATION_READS)
        const bodies = await cas.getTransferBodies(slice, 'deflate-raw', { unread: true })
        for (const [index, hash] of slice.entries()) {
          const outcome = bodies[index]!
          if (!outcome.ok) throw outcome.error
          const got = outcome.value
          if (got === null) throw new Error(`CONTENT_NOT_PUBLIC:${hash}`)
          if (batch.length > 0 && (bytes + got.body.byteLength > LOG_SERVICE_CONTENT_BATCH_BYTES ||
            plainBytes + got.plainByteLength > LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES || batch.length >= 4096)) await flush(false)
          batch.push({ hash, encoded: got.body, partition: 'public' })
          bytes += got.body.byteLength
          plainBytes += got.plainByteLength
        }
      }
      await flush(true)
    } finally { await Promise.allSettled(pending) }
  }

  /**
   * Prepare a small fresh public CAS diff (`<= 64` nodes, `<= 256 KiB` compressed) to ride inline
   * on `submitEntries` in 1 RTT (skipping both `holdsContent` and a separate `putContent` call).
   * Returns `{ kind: 'none' }` when all roots are already held, `{ kind: 'inline', ... }` when
   * small enough to piggyback, or `{ kind: 'separate' }` when large (fall back to `putContent`).
   */
  async prepareInlineDeclaredContent_(
    domain: string,
    entries: readonly LogEntry[],
  ): Promise<{ readonly kind: 'none' } | { readonly kind: 'separate' } | { readonly kind: 'inline'; readonly request: PutContentRequest; readonly hashes: readonly string[]; readonly results: boolean }> {
    const own = this.#parts.modulePrograms?.options.cas
    if (own === undefined || !this.#parts.host.host) return { kind: 'none' }
    const roots = await (await authoring()).unpublishedDeclaredRoots(this.#parts.writing.authoringAccess_, domain, entries), label = domainLabel(this.#parts.domains.specs_.get(domain))!
    const claimed = entries.map(entry => [domain, entry.copy, claimedContent(entry, label)] as const).filter(([, , named]) => named.length > 0)
    // What the claims name goes with the writes if all of it is small, otherwise after them: nobody waits for it
    if (claimed.length > 0) {
      const all = await this.inlineContent(label === 'public' ? own : this.#withParts(domain, own), roots, claimed)
      if (all.kind === 'inline') return all
    }
    return roots.length === 0 ? { kind: 'none' } : this.inlineContent(own, roots, [])
  }

  async inlineContent(cas: ContentToSend, roots: readonly string[], results: NonNullable<PutContentBody['results']>, most = results.length > 0 ? 64 * 1024 : 512 * 1024):
    Promise<{ readonly kind: 'separate' } | { readonly kind: 'inline'; readonly request: PutContentRequest; readonly hashes: readonly string[]; readonly results: boolean }> {
    const walked = await (await contentProbe()).contentToInline(cas, [...roots, ...results.flatMap(([, , named]) => named)], this.#parts.host.at_.holds, most)
    if (walked === null) return { kind: 'separate' }
    const { nodes } = walked
    this.#programsName(walked.named)
    const guestCred = !this.#parts.guests.mayWriteIn_() && this.#parts.guests.guestCredential_ !== null
      ? { accountId: this.#parts.guests.guestCredential_.accountId, ...this.#parts.guests.guestCredential_.attestation }
      : undefined
    const request = this.#parts.host.request_('put_content', this.#parts.logId, {
      nodes,
      roots,
      ...(results.length > 0 ? { results } : {}),
      ...(guestCred !== undefined ? { credential: guestCred } : {}),
    })
    return { kind: 'inline', request, hashes: walked.hashes, results: true }
  }

  /**
   * Put the content entries declare (`declaredContent`) on the log before they go out, when
   * this device holds it: the service refuses an entry whose declared content it lacks
   * (`CONTENT_UNAVAILABLE`). Content this device lacks, or may not put, is left for the service to judge.
   */
  publishDeclaredContent_(domain: string, entries: readonly LogEntry[]): Promise<void> {
    return authoring.now !== null
      ? authoring.now.publishDeclaredContent(this.#parts.writing.authoringAccess_, domain, entries)
      : authoring().then(m => m.publishDeclaredContent(this.#parts.writing.authoringAccess_, domain, entries))
  }

  /** The service holds the interpreter that the genesis names. Kept over a restart, so a device asks once. */
  #interpreterThere = false

  /** What the store says the host has of this build's code. */
  codeThere_({ interpreter = this.#interpreterThere, builtins = this.#builtinsThere }: { readonly interpreter?: boolean; readonly builtins?: boolean }): void {
    this.#interpreterThere = interpreter
    this.#builtinsThere = builtins
  }

  /** The host lacks entries, so it may lack this build's code too: it is asked again. */
  mayLackCode_(): void {
    if (this.#interpreterThere) { this.#interpreterThere = false; this.#parts.store?.putInterpreterThere(false) }
    if (this.#builtinsThere) { this.#builtinsThere = false; this.#parts.store?.putBuiltinsThere(false) }
  }
  #carried = false
  /** The service holds this build's heavy builtins (`chronolog:sqlite`). Kept over a restart, so a device asks once. */
  #builtinsThere = false
  #carriedBuiltins = false
  #carryingBuiltins = false

  /** Whether this device should see to it that the log has the interpreter its genesis names (`carryInterpreter`). */
  get owesInterpreter(): boolean {
    return !this.#interpreterThere && !this.#carried && this.#parts.genesis.interpreter === QUICKJS_INTERPRETER_REF && this.#parts.host.host !== null && this.#parts.guests.mayWriteIn_()
  }

  /** Whether this device may need to carry this build's `chronolog:sqlite` builtin into the log (`carryBuiltins`). */
  get owesBuiltins(): boolean {
    return !this.#builtinsThere && !this.#carriedBuiltins && this.#parts.genesis.builtins[DEFAULT_SQLITE_BUILTIN] === SQLITE_BUILTIN_REF && this.#parts.host.host !== null && this.#parts.guests.mayWriteIn_()
  }

  /**
   * Put the interpreter that the genesis names into the log, where it is the one this device was built with and the service lacks it: so that a
   * device built with another one can run the log. Whoever made the log does it, or the next who may write if that device was closed too early.
   * Nothing waits for it. It is asked once and noted; one that fails is tried again when the log is next opened.
   */
  async carryInterpreter(): Promise<void> {
    if (!this.owesInterpreter || this.#parts.idle.savesData_() || this.#parts.idle.foregroundBusy || this.#parts.outbox.pendingOutbox_.length > 0) return
    this.#carried = true
    await this.#parts.life.whileOpen_(async () => {
      const host = this.#parts.host.host!, [{ carryBody }, { ownBody }] = await Promise.all([import('./body-in-log.js'), import('./interpreter-in-log.js')])
      if (!await carryBody(this.#parts.genesis.interpreter, ownBody, this.#contentProbe(host), (cas, hashes, root) => this.#parts.idle.requested_(() => this.#putNodes(cas, host, hashes, [root])))) return
      this.#parts.host.at_.holds.add(parseCasRef(this.#parts.genesis.interpreter))
      this.#interpreterThere = true
      this.#parts.store?.putInterpreterThere(true)
    })
  }

  /**
   * Carry this build's `chronolog:sqlite` builtin into the log lazily once a bound program uses
   * `chronolog:sqlite` (or when `force` is true), so non-SQL pages never download or upload SQLite,
   * while SQL pages carry their exact SQLite wasm + shim for future/divergent builds.
   */
  async carryBuiltins(options?: { readonly getWasmBytes?: () => Promise<Uint8Array | null>; readonly force?: boolean }): Promise<void> {
    if (!this.owesBuiltins || this.#carryingBuiltins || this.#parts.idle.savesData_() || this.#parts.idle.foregroundBusy || this.#parts.outbox.pendingOutbox_.length > 0) return
    if (options?.force !== true) {
      const cas = this.#parts.modulePrograms?.options.cas
      const bindings = this.#parts.authority.view_?.latest().registers.bindings
      if (cas === undefined || bindings === undefined || bindings.size === 0) return
      const { moduleBuiltins } = await import('@chronolog/materializer/builtin-need')
      let usesSqlite = false
      for (const b of bindings.values()) {
        if (b.interpreterRef === BATCH_INTERPRETER_REF) continue
        const sqliteRef = b.builtins['chronolog:sqlite']
        if (sqliteRef !== undefined && sqliteRef !== SQLITE_BUILTIN_REF) continue
        const need = await moduleBuiltins(cas, b.module, b.imports, ['chronolog:sqlite'])
        if (need.builtins.has('chronolog:sqlite')) { usesSqlite = true; break }
      }
      if (!usesSqlite) return
    }
    this.#carryingBuiltins = true
    try {
      await this.#parts.life.whileOpen_(async () => {
        const host = this.#parts.host.host!, [{ carryBody }, { ownSqliteBody }] = await Promise.all([import('./body-in-log.js'), import('./builtin-in-log.js')])
        const getBody = async (): Promise<Uint8Array | null> => {
          const raw = options?.getWasmBytes !== undefined ? await options.getWasmBytes() : undefined
          return ownSqliteBody(raw)
        }
        if (!await carryBody(SQLITE_BUILTIN_REF, getBody, this.#contentProbe(host), (cas, hashes, root) => this.#parts.idle.requested_(() => this.#putNodes(cas, host, hashes, [root])))) return
        this.#carriedBuiltins = true
        this.#parts.host.at_.holds.add(parseCasRef(SQLITE_BUILTIN_REF))
        this.#builtinsThere = true
        this.#parts.store?.putBuiltinsThere(true)
      })
    } finally {
      this.#carryingBuiltins = false
    }
  }

  /** The log's service as a place for its content. */
  readonly servicePlace_: ContentPlace = {
    held: async hashes => {
      const host = this.#parts.host.host
      if (host === null || !this.#parts.host.online) return null
      const parts = Array.from({ length: Math.ceil(hashes.length / LOG_SERVICE_HOLDS_CONTENT_HASHES) }, (_, i) => hashes.slice(i * LOG_SERVICE_HOLDS_CONTENT_HASHES, (i + 1) * LOG_SERVICE_HOLDS_CONTENT_HASHES))
      return new Set((await Promise.all(parts.map(part => host.holdsContent(this.#parts.logId, publicNames(part))))).flatMap(answer => answer.held))
    },
    put: roots => this.publishContent(roots),
  }

  /** Where this log's content lies: whatever answers `held` can stand here. */
  readonly #contentPlaces: readonly ContentPlace[] = [this.servicePlace_]

  /** The declared content this device holds, and looks for, of the entries it may have to order or vote for. */
  readonly declaredContent_ = new DeclaredContent({
    cas: () => this.#parts.modulePrograms?.options.cas,
    fetch: async (roots, signal) => {
      // On a page once it is open, and then behind everything else it loads
      if (this.#parts.host.host !== null && this.#parts.idle.prefetcher_ !== null) await new Promise<void>(resolve => { const idle = this.#parts.idle.prefetch(roots, { priority: 'idle' }); if (idle.onRelease === undefined) resolve(); else idle.onRelease(resolve) })
      await this.#parts.content.fetchContent(roots, undefined, { signal, isPublic: true })
    },
    places: () => this.#contentPlaces,
    turn: (domain, id) => {
      const [me, signers] = this.#parts.lanes.signersNow_(domain), at = signers.indexOf(me)
      return at < 0 ? signers.length : (at + signers.length - Number.parseInt(id.slice(0, 8), 16) % signers.length) % signers.length
    },
    came: domain => {
      if (this.#parts.life.closing_ !== null) return
      this.#parts.work.retries_.lift(domain)
      this.#parts.lanes.sequenceMoved_(domain, 'content')
    },
  })

  /**
   * Whether the content that an entry of `domain` declares is here whole, or, where nobody is reckoned to lie, in one
   * of the log's places. No other is ordered, nor voted for: also no `bind` whose program is missing.
   */
  contentHere_(domain: string, entry: LogEntry | SealedCopy): boolean {
    const sealed = 'row' in entry ? entry.row : null
    return this.declaredContent_.holds(domain, sealed?.id ?? (entry as LogEntry).id, !this.#parts.lanes.liesReckoned_(domain), () => {
      const label = domainLabel(this.#parts.domains.specOf_(domain))!
      if (label === 'public') return declaredContent(entry as LogEntry, label)
      const row = sealed ?? this.#parts.own.rowOf_(domain, (entry as LogEntry).id)
      return row?.entry === undefined ? [] : contentOf({ label, entry: row.entry })
    })
  }
}

/** What `LogSession` hands on to `SessionPublishing`. */
export type SessionPublishingCalls = Pick<SessionPublishing, 'noteHostHolds' | 'publishContent' | 'publishState' | 'hostLacks' | 'askNamed' | 'owesInterpreter' | 'owesBuiltins' | 'carryInterpreter' | 'carryBuiltins'>
