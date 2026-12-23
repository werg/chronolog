/**
 * Observations and the outbox of a page log (`LogApplicationSession.observations` / `.outbox`,
 * docs/PAGE_OBSERVATIONS.md). Exports name what a page shares; `share` prepares a packet a receiver
 * verifies for itself; `receive` verifies and keeps evidence per source; `follow` reads another
 * page's outbox from that page's log and verifies each delivery. No host computes or vouches for a
 * result: services only store and relay content.
 */
import { domainLabel } from './domain-records.js'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, hostFaultIn, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, type BytesStore } from '@chronolog/records'
import type { ReducerSandbox } from '@chronolog/materializer'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { LogSession } from './log-session.js'
import type { DomainLogGenesis } from './log-session-types.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session-identity.js'
import type { LogServiceApi } from './log-service.js'
import type { PageConsent, PageObservationPacket, PageObservationProjection, PageObservationVerdict } from './page-observation.js'
import { pageConsentProjection, PAGE_OUTBOX_PROGRAM, PAGE_OUTBOX_TOPIC } from './page-outbox-program.js'

export { PAGE_OUTBOX_PROGRAM, PAGE_OUTBOX_TOPIC, pageConsentProjection }

/** Replay and QuickJS load when a page first uses observations, not with the session. */
const observationLib = () => import('./page-observation.js')

/** A named projection this page shares (local to the sharing device; see docs/PAGE_OBSERVATIONS.md, Exports). */
export interface PageExport {
  readonly name: string
  readonly domain: string
  readonly projection: PageObservationProjection
}

/** What a receiving page expects of a source: a received certificate counts for it only when all of it matches. */
export interface PageConnection {
  readonly name: string
  readonly source: string
  readonly domain: string | null
  readonly projection: unknown
}

/** A connection's state on this device, from the evidence it verified itself. */
export interface PageObservationState {
  readonly name: string
  readonly source: string
  /**
   * `verified`: a verified certificate covers every fact this device knows of the source;
   * `behind` / `incomparable`: the best one covers less, or different facts, than this device knows;
   * `pending`: none received; `conflict`: two sufficient certificates disagree (equivalence failure).
   */
  readonly status: 'verified' | 'behind' | 'incomparable' | 'pending' | 'conflict'
  readonly result: { readonly present: boolean; readonly value: JsonValue } | null
  readonly certificate: string | null
  readonly coverage: { readonly count: number; readonly known: number } | null
  /** The source's consent the certificate carries (always one naming this page, or `'*'`). */
  readonly consent: PageConsent | null
}

/** One verified certificate this device keeps. */
interface Evidence {
  readonly id: string
  readonly key: string
  readonly verdict: PageObservationVerdict
}

export interface PageObservationsHost {
  readonly logId: string
  readonly genesis: DomainLogGenesis
  readonly session: LogSession
  readonly cas: ContentAddressedStore
  readonly store: BytesStore
  readonly sandbox: ReducerSandbox
  readonly identity: LogPrincipalIdentity
  flush(): Promise<void>
  submit(submission: { readonly updates: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]; readonly content?: readonly string[] }): Promise<{ materialized(): Promise<{ readonly outcome: string; readonly rejectionCode: string | null }> }>
  query<T>(topic: string, input: unknown): Promise<T>
  isAdministrator(): boolean
}

const NAME = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const keyOf = (logId: string, part: string) => `v1/${logId}/page-observations/${part}`

/** Verified observations of this page and of others. */
export class PageObservations {
  readonly #host: PageObservationsHost
  /** Verdicts this process computed from the stored packets (never trusted across a restart). */
  readonly #verified = new Map<string, Evidence>()
  #loaded: Promise<void> | null = null
  readonly #listeners = new Set<() => void>()
  readonly #followers = new Set<PageFollower>()

  constructor(host: PageObservationsHost) { this.#host = host }

  // ── Persistence ──

  async #readJson<T>(part: string, fallback: T): Promise<T> {
    const raw = await this.#host.store.get(keyOf(this.#host.logId, part))
    return raw === null ? fallback : JSON.parse(new TextDecoder().decode(raw)) as T
  }
  async #writeJson(part: string, value: unknown): Promise<void> {
    await this.#host.store.put(keyOf(this.#host.logId, part), utf8(canonicalJson(value as JsonValue)))
  }

  /** Re-verify every stored packet once per process: stored evidence is input, never a verdict. */
  #load(): Promise<void> {
    this.#loaded ??= (async () => {
      const lib = await observationLib()
      const ids = await this.#readJson<string[]>('evidence', [])
      for (const id of ids) {
        const raw = await this.#host.store.get(keyOf(this.#host.logId, `packet/${parseCasRef(id)}`))
        if (raw === null) continue
        try {
          const packet = lib.decodePageObservationPacket(new TextDecoder().decode(raw))
          const verdict = await this.#verifyPacket(packet, { recipient: this.#host.logId })
          this.#verified.set(verdict.id, { id: verdict.id, key: lib.pageKnowledgeKey(packet.certificate), verdict })
        } catch {
          // A packet that no longer verifies (a corrupt store) contributes nothing
        }
      }
    })()
    return this.#loaded
  }

  onChange(listener: () => void): () => void {
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }
  #changed(): void { for (const l of [...this.#listeners]) try { l() } catch { /* a listener's failure is its own */ } }

  // ── Exports and consent (sharing side) ──

  async exports(): Promise<readonly PageExport[]> { return this.#readJson<PageExport[]>('exports', []) }

  /**
   * Name a projection (`json-path`, `query`) of one of this page's domains to share. Exports are local to this device; consent to
   * share one is on the log (`consent`).
   */
  async defineExport(input: PageExport): Promise<PageExport> {
    const lib = await observationLib()
    if (!NAME.test(input.name)) throw new Error('PAGE_OBSERVATION_NAME_INVALID')
    if (input.domain === AUTHORITY_DOMAIN || !this.#host.genesis.domains.some(d => d.domain === input.domain)) throw new Error(`PAGE_OBSERVATION_UNKNOWN_DOMAIN:${input.domain}`)
    const entry: PageExport = { name: input.name, domain: input.domain, projection: lib.normalizePageProjection(input.projection) }
    const all = (await this.exports()).filter(e => e.name !== entry.name)
    await this.#writeJson('exports', [...all, entry].sort((a, b) => a.name < b.name ? -1 : 1))
    return entry
  }

  async withdrawExport(name: string): Promise<void> {
    await this.#writeJson('exports', (await this.exports()).filter(e => e.name !== name))
  }

  async #export(name: string): Promise<PageExport> {
    const found = (await this.exports()).find(e => e.name === name)
    if (found === undefined) throw new Error(`PAGE_OBSERVATION_EXPORT_UNKNOWN:${name}`)
    return found
  }

  #outboxDomain(): string {
    const domain = this.#host.session.domainOfTopic(PAGE_OUTBOX_TOPIC)
    if (domain === undefined) throw new Error('PAGE_OUTBOX_NOT_INSTALLED')
    return domain
  }

  /**
   * Declare on this page's log, signed, that export `name` (its current domain and projection) may
   * go to these page logs (`'*'`: anyone). Administrators only; it goes in the outbox topic
   * (`outbox.install` first). Every certificate this page shares for the export then carries a
   * replay of this declaration, which receivers check (`PAGE_OBSERVATION_NOT_CONSENTED`).
   */
  async consent(name: string, to: readonly string[] | '*'): Promise<PageConsent> {
    const lib = await observationLib()
    const entry = await this.#export(name)
    this.#outboxDomain()
    if (to !== '*' && (!Array.isArray(to) || to.length === 0 || to.length > 64 || to.some(t => typeof t !== 'string' || !/^[0-9a-f]{64}$/u.test(t)))) throw new Error('PAGE_OBSERVATION_CONSENT_INVALID')
    const recipients = to === '*' ? '*' : [...new Set(to)].sort()
    await this.#write('consent', { name, export: lib.pageExportDigest(entry.domain, entry.projection), to: recipients })
    const declared = await this.consentOf(name)
    if (declared === null) throw new Error('PAGE_OBSERVATION_CONSENT_REFUSED')
    return declared
  }

  /** Withdraw export `name`'s consent: certificates shared from now on carry none, and the outbox refuses its deliveries. */
  async withdrawConsent(name: string): Promise<void> {
    this.#outboxDomain()
    await this.#write('withdraw', { name })
  }

  /** The consent this page's log declares for export `name`, or `null`. */
  async consentOf(name: string): Promise<PageConsent | null> {
    if (this.#host.session.domainOfTopic(PAGE_OUTBOX_TOPIC) === undefined) return null
    const c = await this.#host.query<{ name: string; export: string; to: readonly string[] | '*'; at: number } | null>(PAGE_OUTBOX_TOPIC, { consent: name })
    return c === null || c === undefined ? null : { name: c.name, export: c.export, to: c.to, at: c.at }
  }

  async #write(command: string, input: unknown): Promise<void> {
    const op = await this.#host.submit({ updates: [{ topic: PAGE_OUTBOX_TOPIC, command, input }] })
    const outcome = await op.materialized()
    if (outcome.outcome !== 'accepted') throw new Error(`PAGE_OUTBOX_REJECTED:${outcome.rejectionCode ?? 'unknown'}`)
    await this.#host.flush()
  }

  /** The replay of export `name`'s consent on this log (`undefined` when none is declared). */
  async #consentPacket(name: string): Promise<PageObservationPacket | undefined> {
    if ((await this.consentOf(name)) === null) return undefined
    return this.prepare({ domain: this.#outboxDomain(), projection: pageConsentProjection(name) })
  }

  /**
   * A replay packet for `projection` over `domain`, covering every fact this device holds of the
   * domain and of the authority domain. Throws `PAGE_OBSERVATION_HISTORY_UNAVAILABLE` when the device
   * started the domain from a checkpoint (it lacks the earlier facts). Over a private domain it
   * discloses the domain's inner facts to whoever gets the packet: an owner's explicit disclosure,
   * to hand to its recipient only.
   */
  async prepare(input: { readonly domain: string; readonly projection: PageObservationProjection; readonly consent?: PageObservationPacket }): Promise<PageObservationPacket> {
    const lib = await observationLib()
    await this.#host.flush()
    await this.#host.session.holdEarlier(input.domain)
    const facts = this.#host.session.heldEntries(input.domain), authority = this.#host.session.heldEntries(AUTHORITY_DOMAIN)
    if (facts === null || authority === null) throw new Error('PAGE_OBSERVATION_HISTORY_UNAVAILABLE')
    return lib.createPageObservation({ genesis: this.#host.genesis, domain: input.domain, projection: input.projection, authority, facts,
      programCas: this.#host.cas, sandbox: this.#host.sandbox, ...(input.consent === undefined ? {} : { consent: input.consent }) })
  }

  /**
   * A packet for export `name`, carrying the log's consent for it when declared: a fresh replay. Over a private domain it discloses
   * the domain's inner facts to whoever gets the packet, so it is made only when asked for (`evidence: 'replay'`; otherwise
   * `PAGE_OBSERVATION_REPLAY_UNASKED`): hand it to the recipient only.
   */
  async share(name: string, options: { readonly evidence?: 'replay' } = {}): Promise<PageObservationPacket> {
    const { domain, projection } = await this.#export(name)
    if (options.evidence !== 'replay' && domainLabel(this.#host.genesis.domains.find(d => d.domain === domain)) !== 'public') throw new Error('PAGE_OBSERVATION_REPLAY_UNASKED')
    const consent = await this.#consentPacket(name)
    return this.prepare({ domain, projection, ...(consent === undefined ? {} : { consent }) })
  }

  // ── Receiving side ──

  async #verifyPacket(packet: PageObservationPacket, options: { readonly recipient?: string } = {}): Promise<PageObservationVerdict> {
    return (await observationLib()).verifyPageObservation(packet, { sandbox: this.#host.sandbox, ...options })
  }

  /** Verify a packet without keeping anything (consent is reported, not required). */
  verify(packet: PageObservationPacket): Promise<PageObservationVerdict> { return this.#verifyPacket(packet) }

  /**
   * Verify a packet and keep it as evidence of its source: its coverage joins what this device knows
   * of that source, so an older certificate can never stand in for a newer one. The source must have
   * consented, on its log, to share the export with this page (`PAGE_OBSERVATION_NOT_CONSENTED`).
   * Invalid packets throw and change nothing.
   */
  async receive(packet: PageObservationPacket): Promise<PageObservationVerdict> {
    const lib = await observationLib()
    await this.#load()
    const verdict = await this.#verifyPacket(packet, { recipient: this.#host.logId })
    if (!this.#verified.has(verdict.id)) {
      await this.#host.store.put(keyOf(this.#host.logId, `packet/${parseCasRef(verdict.id)}`), utf8(lib.encodePageObservationPacket(packet)))
      const ids = await this.#readJson<string[]>('evidence', [])
      if (!ids.includes(verdict.id)) await this.#writeJson('evidence', [...ids, verdict.id].sort())
      this.#verified.set(verdict.id, { id: verdict.id, key: lib.pageKnowledgeKey(packet.certificate), verdict })
      this.#changed()
    }
    return verdict
  }

  async connections(): Promise<readonly PageConnection[]> { return this.#readJson<PageConnection[]>('connections', []) }

  /** Say what this page expects of a source under a local name. */
  async connect(input: { readonly name: string; readonly source: string; readonly domain?: string | null; readonly projection: unknown }): Promise<PageConnection> {
    if (!NAME.test(input.name) || !/^[0-9a-f]{64}$/u.test(input.source)) throw new Error('PAGE_OBSERVATION_CONNECTION_INVALID')
    const connection: PageConnection = { name: input.name, source: input.source, domain: input.domain ?? null, projection: input.projection }
    await this.#writeJson('connections', [...(await this.connections()).filter(c => c.name !== input.name), connection].sort((a, b) => a.name < b.name ? -1 : 1))
    this.#changed()
    return connection
  }

  async disconnect(name: string): Promise<void> {
    await this.#writeJson('connections', (await this.connections()).filter(c => c.name !== name))
    this.#changed()
  }

  /** Everything this device verified and kept, newest knowledge first per source. */
  async evidence(): Promise<readonly PageObservationVerdict[]> {
    await this.#load()
    return [...this.#verified.values()].map(e => e.verdict)
  }

  /** A connection's state, from this device's own verified evidence. */
  async get(name: string): Promise<PageObservationState> {
    const lib = await observationLib()
    await this.#load()
    const connection = (await this.connections()).find(c => c.name === name)
    if (connection === undefined) throw new Error(`PAGE_OBSERVATION_CONNECTION_UNKNOWN:${name}`)
    const projection = canonicalJson(connection.projection as JsonValue)
    const matching = [...this.#verified.values()].filter(e => e.verdict.source === connection.source &&
      (connection.domain === null || e.verdict.domain === connection.domain) && canonicalJson(e.verdict.projection as unknown as JsonValue) === projection)
    const empty = { name, source: connection.source, result: null, certificate: null, coverage: null, consent: null }
    if (matching.length === 0) return { ...empty, status: 'pending' }
    const known = (key: string) => [...new Set([...this.#verified.values()].filter(e => e.key === key).flatMap(e => e.verdict.coverage.ids))]
    const ranked = matching.map(e => {
      const k = known(e.key)
      return { e, k, status: lib.pageCoverageStatus(e.verdict.coverage.ids, k) }
    })
    const sufficient = ranked.filter(r => r.status === 'sufficient').sort((a, b) => a.e.id < b.e.id ? -1 : 1)
    if (sufficient.length > 1 && sufficient.some(r => canonicalJson(r.e.verdict.result) !== canonicalJson(sufficient[0]!.e.verdict.result)))
      return { ...empty, status: 'conflict' }
    const best = sufficient[0] ?? ranked.sort((a, b) => b.e.verdict.coverage.count - a.e.verdict.coverage.count)[0]!
    return {
      name, source: connection.source,
      status: best.status === 'sufficient' ? 'verified' : best.status,
      result: best.e.verdict.result, certificate: best.e.id,
      coverage: { count: best.e.verdict.coverage.count, known: best.k.length },
      consent: best.e.verdict.consent,
    }
  }

  // ── Following another page's outbox ──

  /**
   * Follow another page: read its log as any reader can (its public domains, from `host`, its
   * untrusted store), take the outbox deliveries addressed to this page, fetch each certificate's
   * content from that log, verify it here and keep it. `poll()` runs once; with `intervalMs`, it
   * polls until `stop()`.
   */
  async follow(input: {
    readonly genesis: DomainLogGenesis
    readonly host: LogServiceApi
    readonly identity?: LogPrincipalIdentity
    readonly intervalMs?: number
    /** Optional durable shared store & CAS so restarts boot from checkpoints instead of cold-syncing. */
    readonly store?: BytesStore
    readonly cas?: ContentAddressedStore
    /** Optional broadcast channel targets to subscribe to alongside `'*'` and this page's logId. */
    readonly channels?: readonly string[]
  }): Promise<PageFollower> {
    const follower = new PageFollower(this, this.#host, input)
    this.#followers.add(follower)
    follower.onStop(() => this.#followers.delete(follower))
    await follower.poll()
    follower.start()
    return follower
  }

  async close(): Promise<void> {
    await Promise.all([...this.#followers].map(f => f.stop()))
  }
}

/** One followed source page. */
export class PageFollower {
  readonly #observations: PageObservations
  readonly #host: PageObservationsHost
  readonly #genesis: DomainLogGenesis
  readonly #sourceHost: LogServiceApi
  readonly #identity: LogPrincipalIdentity | undefined
  readonly #intervalMs: number
  readonly #store: BytesStore | undefined
  readonly #cas: ContentAddressedStore | undefined
  readonly #channels: readonly string[]
  #reader: Promise<{ readonly session: LogSession; readonly cas: ContentAddressedStore }> | null = null
  #timer: ReturnType<typeof setTimeout> | null = null
  #stopped = false
  readonly #seen = new Set<string>()
  readonly #stopListeners = new Set<() => void>()
  /** Deliveries that failed to verify, by certificate (they change nothing). */
  readonly rejected = new Map<string, string>()

  constructor(
    observations: PageObservations,
    host: PageObservationsHost,
    input: {
      readonly genesis: DomainLogGenesis
      readonly host: LogServiceApi
      readonly identity?: LogPrincipalIdentity
      readonly intervalMs?: number
      readonly store?: BytesStore
      readonly cas?: ContentAddressedStore
      readonly channels?: readonly string[]
    },
  ) {
    this.#observations = observations
    this.#host = host
    this.#genesis = input.genesis
    this.#sourceHost = input.host
    this.#identity = input.identity
    this.#intervalMs = input.intervalMs ?? 0
    this.#store = input.store
    this.#cas = input.cas
    this.#channels = input.channels ? [...input.channels] : []
  }

  get source(): string { return this.#genesis.logId }

  onStop(listener: () => void): void { this.#stopListeners.add(listener) }

  #open(): Promise<{ readonly session: LogSession; readonly cas: ContentAddressedStore }> {
    this.#reader ??= (async () => {
      const store = this.#store ?? new MemoryBytesStore()
      const cas = this.#cas ?? new ContentAddressedStore({ store })
      // A follower reads what any visitor reads: the source's public domains (its outbox among them).
      // A key-group domain is a members' read; asking for it would only be refused.
      const domains = this.#genesis.domains.filter(d => domainLabel(d) === 'public')
      const session = new LogSession({
        logId: this.#genesis.logId,
        identity: this.#identity ?? createLogIdentity(),
        host: this.#sourceHost,
        store,
        domains,
        modules: { cas, sandbox: this.#host.sandbox },
      })
      await session.bootFromHost()
      return { session, cas }
    })()
    return this.#reader
  }

  /** Read the source's outbox once and receive every new targeted or broadcast delivery. Returns how many were taken. */
  async poll(): Promise<number> {
    const lib = await observationLib()
    if (this.#stopped) return 0
    const { session: reader, cas } = await this.#open()
    await reader.syncWithHost()
    const domain = reader.domainOfTopic(PAGE_OUTBOX_TOPIC)
    if (domain === undefined) return 0
    const deliveries = await reader.query(domain, PAGE_OUTBOX_TOPIC, {
      to: this.#host.logId,
      includeBroadcast: true,
      ...(this.#channels.length > 0 ? { channels: this.#channels } : {}),
    }) as { readonly certificate: string }[] | null
    let taken = 0
    for (const d of deliveries ?? []) {
      if (this.#seen.has(d.certificate)) continue
      this.#seen.add(d.certificate)
      try {
        const root = parseCasRef(d.certificate)
        // A delivery whose content cannot be read now (the source's host is down, or has not
        // got it yet) is not seen: the next poll tries it again. A packet that fails to verify
        // stays seen, and rejected
        let node: Awaited<ReturnType<typeof cas.get>> = null
        try {
          await reader.fetchContent([root])
          node = await cas.get(root, 'public')
        } finally {
          if (node === null) this.#seen.delete(d.certificate)
        }
        if (node === null) throw new Error('PAGE_OBSERVATION_DELIVERY_UNAVAILABLE')
        const certificate = lib.normalizePageCertificate(JSON.parse(new TextDecoder().decode(node.bytes)))
        if (lib.pageObservationId(certificate) !== d.certificate) throw new Error('PAGE_OBSERVATION_ENCODING_INVALID')
        const nodes = await cas.collectSubgraph([root], { allowedPartition: 'public', maxNodes: 32_768, maxBytes: 64 * 1024 * 1024 })
        const verdict = await this.#observations.receive({ certificate, nodes: nodes.map(n => ({ hash: n.hash, bytes: n.bytes })) })
        if (verdict.source !== this.source) throw new Error('PAGE_OBSERVATION_SOURCE_MISMATCH')
        this.rejected.delete(d.certificate)
        taken++
      } catch (error) {
        // This device could not check it: the next poll tries it again
        if (hostFaultIn(error) !== null) this.#seen.delete(d.certificate)
        this.rejected.set(d.certificate, error instanceof Error ? error.message : String(error))
      }
    }
    return taken
  }

  start(): void {
    if (this.#intervalMs <= 0 || this.#stopped) return
    const tick = () => {
      this.#timer = setTimeout(() => { void this.poll().catch(() => 0).finally(() => { if (!this.#stopped) tick() }) }, this.#intervalMs)
    }
    tick()
  }

  async stop(): Promise<void> {
    if (this.#stopped) return
    this.#stopped = true
    if (this.#timer !== null) clearTimeout(this.#timer)
    for (const l of this.#stopListeners) l()
    const reader = await this.#reader?.catch(() => null)
    await reader?.session.flush()
  }
}

/** This page's outbox: deliveries of its exports to other pages, as facts on its own log. */
export class PageOutbox {
  readonly #host: PageObservationsHost
  readonly #observations: PageObservations
  constructor(host: PageObservationsHost, observations: PageObservations) { this.#host = host; this.#observations = observations }

  /** Bind the outbox topic in public domain `domain` (an administrator, once). */
  async install(domain: string): Promise<void> {
    const spec = this.#host.genesis.domains.find(d => d.domain === domain)
    if (spec === undefined || domainLabel(spec) !== 'public') throw new Error('PAGE_OUTBOX_DOMAIN_NOT_PUBLIC')
    const bound = this.#host.session.domainOfTopic(PAGE_OUTBOX_TOPIC)
    if (bound !== undefined && this.#host.session.programOf(bound, PAGE_OUTBOX_TOPIC) !== undefined) return
    const module = casRef(await this.#host.cas.put(utf8(PAGE_OUTBOX_PROGRAM), [], 'public'))
    const result = await this.#host.session.bindTopic({ domain, topic: PAGE_OUTBOX_TOPIC, module, initialState: { deliveries: {}, consents: {} } })
    if (!result.ok) throw new Error(`PAGE_OUTBOX_BIND_REFUSED:${(result as { code?: string }).code ?? 'unknown'}`)
    await this.#host.flush()
  }

  /**
   * Deliver export `name` to the page log `target`: prepare its certificate (with the log's consent
   * for it), publish the packet as public content of this log, and write a delivery fact declaring
   * that content (a service settles it only once it holds the packet). The export must be consented
   * to `target` (`observations.consent`). A private domain's export is refused: it would
   * publish the domain's inner facts. Share those packets directly.
   */
  async send(name: string, target: string): Promise<{ readonly certificate: string }> {
    const lib = await observationLib()
    const isBroadcast = target === '*' || /^channel:[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}$/u.test(target)
    if (!isBroadcast && !/^[0-9a-f]{64}$/u.test(target)) throw new Error('PAGE_OUTBOX_TARGET_INVALID')
    const entry = (await this.#observations.exports()).find(e => e.name === name)
    if (entry === undefined) throw new Error(`PAGE_OBSERVATION_EXPORT_UNKNOWN:${name}`)
    const label = domainLabel(this.#host.genesis.domains.find(d => d.domain === entry.domain))
    if (label !== 'public') throw new Error('PAGE_OUTBOX_PRIVATE_REPLAY')
    if (this.#host.session.domainOfTopic(PAGE_OUTBOX_TOPIC) === undefined) throw new Error('PAGE_OUTBOX_NOT_INSTALLED')
    const consent = await this.#observations.consentOf(name)
    if (consent === null || (isBroadcast ? consent.to !== '*' : (consent.to !== '*' && !consent.to.includes(target)))) {
      throw new Error('PAGE_OUTBOX_NOT_CONSENTED')
    }
    const packet = await this.#observations.share(name)
    await this.#host.cas.putManyVerified(packet.nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
    const certificate = lib.pageObservationId(packet.certificate)
    const root = parseCasRef(certificate)
    await this.#host.session.publishContent([root])
    const op = await this.#host.submit({ updates: [{ topic: PAGE_OUTBOX_TOPIC, command: 'deliver', input: { to: target, name, certificate } }], content: [root] })
    const outcome = await op.materialized()
    if (outcome.outcome !== 'accepted') throw new Error(`PAGE_OUTBOX_SEND_REJECTED:${outcome.rejectionCode ?? 'unknown'}`)
    await this.#host.flush()
    return { certificate }
  }

  /** The deliveries on this log (optionally to one target). */
  async deliveries(target?: string): Promise<readonly { readonly to: string; readonly name: string; readonly certificate: string; readonly author: string; readonly at: number }[]> {
    return (await this.#host.query(PAGE_OUTBOX_TOPIC, target === undefined ? null : { to: target })) ?? []
  }
}
