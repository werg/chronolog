/**
 * Observations and the outbox of a page log (`LogApplicationSession.observations` / `.outbox`,
 * docs/PAGE_OBSERVATIONS.md). Exports name what a page shares; `share` prepares a packet a receiver
 * verifies for itself; `receive` verifies and keeps evidence per source; `follow` reads another
 * page's outbox from that page's log and verifies each delivery. No host computes or vouches for a
 * result: services only store and relay content.
 */
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash, ContentAddressedStore, MemoryBytesStore, parseCasRef, type BytesStore } from '@chronolog/records'
import type { ProofObservationCertificate, ReducerSandbox, SequenceProofBundle } from '@chronolog/materializer'
import { SEQUENCE_VERIFIER_CAS_REF } from '../../materializer/src/sequence-proof-artifact.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import type { LogSession } from './log-session.js'
import type { DomainLogGenesis } from './log-session-types.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { LogServiceApi } from './log-service.js'
import type { PageObservationPacket, PageObservationProjection, PageObservationVerdict } from './page-observation.js'

/** Replay, the verifiers and QuickJS load when a page first uses observations, not with the session. */
const observationLib = () => import('./page-observation.js')

/** The outbox topic a page binds (`outbox.install`) in one of its public domains. */
export const PAGE_OUTBOX_TOPIC = 'chronolog.outbox'

/**
 * The outbox program: the latest delivery per (recipient log, export name). A delivery names a
 * certificate; it vouches for nothing (receivers verify the certificate itself).
 */
export const PAGE_OUTBOX_PROGRAM = `const HEX = /^[0-9a-f]{64}$/
const REF = /^cas:sha256-[0-9a-f]{64}$/
export default {
  reduce(state, tx) {
    const p = tx.payload
    if (p === null || typeof p !== 'object' || typeof p.to !== 'string' || !HEX.test(p.to) || typeof p.name !== 'string' ||
        p.name.length === 0 || p.name.length > 128 || typeof p.certificate !== 'string' || !REF.test(p.certificate)) return { ok: false, code: 'outbox:invalid' }
    const deliveries = { ...((state && state.deliveries) || {}) }
    deliveries[p.to + '/' + p.name] = { to: p.to, name: p.name, certificate: p.certificate, author: tx.author, at: tx.authorTimestampMs }
    return { ok: true, state: { deliveries } }
  },
  query(state, input) {
    const all = Object.keys((state && state.deliveries) || {}).sort().map(k => state.deliveries[k])
    return input && typeof input.to === 'string' ? all.filter(d => d.to === input.to) : all
  },
}
`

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
  readonly evidence: 'replay' | 'sequence-proof' | null
  readonly coverage: { readonly count: number; readonly known: number } | null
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
          const verdict = await this.#verifyPacket(lib.decodePageObservationPacket(new TextDecoder().decode(raw)))
          this.#verified.set(verdict.id, { id: verdict.id, key: lib.pageKnowledgeKey(lib.decodePageObservationPacket(new TextDecoder().decode(raw)).certificate), verdict })
        } catch {
          // A packet that no longer verifies (a changed verifier, a corrupt store) contributes nothing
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

  // ── Exports (sharing side) ──

  async exports(): Promise<readonly PageExport[]> { return this.#readJson<PageExport[]>('exports', []) }

  /** Name a projection of one of this page's domains to share. */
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
    const key = keyOf(this.#host.logId, `proof/${name}`)
    if (this.#host.store.delete !== undefined) await this.#host.store.delete(key)
    else await this.#host.store.put(key, new Uint8Array(0))
  }

  async #export(name: string): Promise<PageExport> {
    const found = (await this.exports()).find(e => e.name === name)
    if (found === undefined) throw new Error(`PAGE_OBSERVATION_EXPORT_UNKNOWN:${name}`)
    return found
  }

  /**
   * A replay packet for `projection` over `domain`, covering every fact this device holds of the
   * domain and of the authority domain. Throws `PAGE_OBSERVATION_HISTORY_UNAVAILABLE` when the device
   * started the domain from a checkpoint (it lacks the earlier facts).
   */
  async prepare(input: { readonly domain: string; readonly projection: PageObservationProjection }): Promise<PageObservationPacket> {
    const lib = await observationLib()
    await this.#host.flush()
    const facts = this.#host.session.heldFacts(input.domain), authority = this.#host.session.heldFacts(AUTHORITY_DOMAIN)
    if (facts === null || authority === null) throw new Error('PAGE_OBSERVATION_HISTORY_UNAVAILABLE')
    return lib.createPageObservation({ genesis: this.#host.genesis, domain: input.domain, projection: input.projection, authority, facts,
      programCas: this.#host.cas, sandbox: this.#host.sandbox })
  }

  /**
   * A packet for export `name`: its attached proof when `evidence: 'proof'` (see `attachProof`), else
   * a fresh replay certificate. A replay over a private domain discloses its inner facts to whoever
   * gets the packet: hand it to the recipient only.
   */
  async share(name: string, options: { readonly evidence?: 'replay' | 'proof' } = {}): Promise<PageObservationPacket> {
    const lib = await observationLib()
    const entry = await this.#export(name)
    if (options.evidence === 'proof') {
      const raw = await this.#host.store.get(keyOf(this.#host.logId, `proof/${name}`))
      if (raw === null || raw.byteLength === 0) throw new Error('PAGE_OBSERVATION_PROOF_UNAVAILABLE')
      return lib.decodePageObservationPacket(new TextDecoder().decode(raw))
    }
    return this.prepare(entry)
  }

  /**
   * Attach the receipts of an owner-run proving job (`tools/prove-sequence.mjs`) to export `name`.
   * The session never proves by itself. The receipts are verified here, with the pinned verifier,
   * before they can be shared; the certificate's source must be this log.
   */
  async attachProof(name: string, input: { readonly certificate: Omit<ProofObservationCertificate, 'proof'> & { readonly proof?: unknown }; readonly bundle: SequenceProofBundle; readonly verifierWasm?: Uint8Array }): Promise<PageObservationVerdict> {
    const lib = await observationLib()
    await this.#export(name)
    const scratch = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const refs = await (await import('@chronolog/materializer')).putSequenceProof(scratch, input.bundle)
    const certificate = lib.normalizePageCertificate({ ...input.certificate, proof: { profile: 'risc0-sequence/v1', verifierRef: SEQUENCE_VERIFIER_CAS_REF, ...refs } })
    if (certificate.source !== this.#host.logId) throw new Error('PAGE_OBSERVATION_SOURCE_MISMATCH')
    const packet = await lib.proofPacket(certificate as ProofObservationCertificate, scratch)
    const verdict = await this.#verifyPacket(packet, input.verifierWasm)
    await this.#host.store.put(keyOf(this.#host.logId, `proof/${name}`), utf8(lib.encodePageObservationPacket(packet)))
    return verdict
  }

  // ── Receiving side ──

  async #verifyPacket(packet: PageObservationPacket, verifierWasm?: Uint8Array): Promise<PageObservationVerdict> {
    const lib = await observationLib()
    const wasm = verifierWasm ?? (await this.#host.cas.get(parseCasRef(SEQUENCE_VERIFIER_CAS_REF), 'public'))?.bytes
    return lib.verifyPageObservation(packet, { sandbox: this.#host.sandbox, ...(wasm === undefined ? {} : { verifierWasm: wasm }) })
  }

  /**
   * Keep the pinned sequence verifier (the bytes of `SEQUENCE_VERIFIER_CAS_REF`, ~1.5 MB) in this
   * page's content, so proof certificates verify here. Other bytes are refused.
   */
  async useVerifier(wasm: Uint8Array): Promise<void> {
    if (casRef(computeCasHash(wasm, [])) !== SEQUENCE_VERIFIER_CAS_REF) throw new Error('PAGE_OBSERVATION_VERIFIER_MISMATCH')
    await this.#host.cas.put(wasm, [], 'public')
  }

  /** Verify a packet without keeping anything. */
  verify(packet: PageObservationPacket): Promise<PageObservationVerdict> { return this.#verifyPacket(packet) }

  /**
   * Verify a packet and keep it as evidence of its source: its coverage joins what this device knows
   * of that source, so an older certificate can never stand in for a newer one. Invalid packets throw
   * and change nothing.
   */
  async receive(packet: PageObservationPacket): Promise<PageObservationVerdict> {
    const lib = await observationLib()
    await this.#load()
    const verdict = await this.#verifyPacket(packet)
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
      e.verdict.domain === connection.domain && canonicalJson(e.verdict.projection as unknown as JsonValue) === projection)
    const empty = { name, source: connection.source, result: null, certificate: null, evidence: null, coverage: null }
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
      result: best.e.verdict.result, certificate: best.e.id, evidence: best.e.verdict.evidence,
      coverage: { count: best.e.verdict.coverage.count, known: best.k.length },
    }
  }

  // ── Following another page's outbox ──

  /**
   * Follow another page: read its log as any reader can (its public domains, from `host`, its
   * untrusted store), take the outbox deliveries addressed to this page, fetch each certificate's
   * content from that log, verify it here and keep it. `poll()` runs once; with `intervalMs`, it
   * polls until `stop()`.
   */
  async follow(input: { readonly genesis: DomainLogGenesis; readonly host: LogServiceApi; readonly identity?: LogPrincipalIdentity; readonly intervalMs?: number }): Promise<PageFollower> {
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
  #reader: Promise<{ readonly session: LogSession; readonly cas: ContentAddressedStore }> | null = null
  #timer: ReturnType<typeof setTimeout> | null = null
  #stopped = false
  readonly #seen = new Set<string>()
  readonly #stopListeners = new Set<() => void>()
  /** Deliveries that failed to verify, by certificate (they change nothing). */
  readonly rejected = new Map<string, string>()

  constructor(observations: PageObservations, host: PageObservationsHost, input: { readonly genesis: DomainLogGenesis; readonly host: LogServiceApi; readonly identity?: LogPrincipalIdentity; readonly intervalMs?: number }) {
    this.#observations = observations
    this.#host = host
    this.#genesis = input.genesis
    this.#sourceHost = input.host
    this.#identity = input.identity
    this.#intervalMs = input.intervalMs ?? 0
  }

  get source(): string { return this.#genesis.logId }

  onStop(listener: () => void): void { this.#stopListeners.add(listener) }

  #open(): Promise<{ readonly session: LogSession; readonly cas: ContentAddressedStore }> {
    this.#reader ??= (async () => {
      const [{ LogSession }, { createLogIdentity }] = await Promise.all([import('./log-session.js'), import('./log-session-identity.js')])
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const session = new LogSession({ logId: this.#genesis.logId, identity: this.#identity ?? createLogIdentity(), host: this.#sourceHost, domains: this.#genesis.domains,
        modules: { cas, sandbox: this.#host.sandbox } })
      await session.bootFromHost()
      return { session, cas }
    })()
    return this.#reader
  }

  /** Read the source's outbox once and receive every new delivery to this page. Returns how many were taken. */
  async poll(): Promise<number> {
    const lib = await observationLib()
    if (this.#stopped) return 0
    const { session: reader, cas } = await this.#open()
    await reader.syncWithHost()
    const domain = reader.domainOfTopic(PAGE_OUTBOX_TOPIC)
    if (domain === undefined) return 0
    const deliveries = await reader.query(domain, PAGE_OUTBOX_TOPIC, { to: this.#host.logId }) as { readonly certificate: string }[] | null
    let taken = 0
    for (const d of deliveries ?? []) {
      if (this.#seen.has(d.certificate)) continue
      this.#seen.add(d.certificate)
      try {
        const root = parseCasRef(d.certificate)
        await reader.fetchContent([root])
        const node = await cas.get(root, 'public')
        if (node === null) throw new Error('PAGE_OBSERVATION_DELIVERY_UNAVAILABLE')
        const certificate = lib.normalizePageCertificate(JSON.parse(new TextDecoder().decode(node.bytes)))
        if (lib.pageObservationId(certificate) !== d.certificate) throw new Error('PAGE_OBSERVATION_ENCODING_INVALID')
        const nodes = await cas.collectSubgraph([root], { allowedPartition: 'public', maxNodes: 32_768, maxBytes: 64 * 1024 * 1024 })
        const verdict = await this.#observations.receive({ certificate, nodes: nodes.map(n => ({ hash: n.hash, bytes: n.bytes })) })
        if (verdict.source !== this.source) throw new Error('PAGE_OBSERVATION_SOURCE_MISMATCH')
        taken++
      } catch (error) {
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
    if (spec === undefined || spec.label !== 'public') throw new Error('PAGE_OUTBOX_DOMAIN_NOT_PUBLIC')
    const bound = this.#host.session.domainOfTopic(PAGE_OUTBOX_TOPIC)
    if (bound !== undefined && this.#host.session.programOf(bound, PAGE_OUTBOX_TOPIC) !== undefined) return
    const module = casRef(await this.#host.cas.put(utf8(PAGE_OUTBOX_PROGRAM), [], 'public'))
    const result = await this.#host.session.bindTopic({ domain, topic: PAGE_OUTBOX_TOPIC, module, initialState: { deliveries: {} } })
    if (!result.ok) throw new Error(`PAGE_OUTBOX_BIND_REFUSED:${(result as { code?: string }).code ?? 'unknown'}`)
    await this.#host.flush()
  }

  /**
   * Deliver export `name` to the page log `target`: prepare its certificate, publish the packet as
   * public content of this log, and write a delivery fact declaring that content (a service settles
   * it only once it holds the packet). Replay evidence over a private domain is refused: it would
   * publish the domain's inner facts. Share those packets directly, or attach a proof.
   */
  async send(name: string, target: string, options: { readonly evidence?: 'replay' | 'proof' } = {}): Promise<{ readonly certificate: string }> {
    const lib = await observationLib()
    if (!/^[0-9a-f]{64}$/u.test(target)) throw new Error('PAGE_OUTBOX_TARGET_INVALID')
    const entry = (await this.#observations.exports()).find(e => e.name === name)
    if (entry === undefined) throw new Error(`PAGE_OBSERVATION_EXPORT_UNKNOWN:${name}`)
    const label = this.#host.genesis.domains.find(d => d.domain === entry.domain)?.label
    if (options.evidence !== 'proof' && label !== 'public') throw new Error('PAGE_OUTBOX_PRIVATE_REPLAY')
    if (this.#host.session.domainOfTopic(PAGE_OUTBOX_TOPIC) === undefined) throw new Error('PAGE_OUTBOX_NOT_INSTALLED')
    const packet = await this.#observations.share(name, options)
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
