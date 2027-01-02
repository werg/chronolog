import { placeOfDomain } from './authority-acts.js'
import { registryAt } from './authority-names.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { GENESIS_POSITION } from './domain-records.js'
import type { LaneSegment } from './lane-records.js'
import { logTimeKey } from './log-entries.js'
import type { ServiceAuthorityChanges } from './log-service-authority-changes.js'
import type { ServiceAuthority } from './log-service-authority.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceForgetting } from './log-service-forgetting.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceNotices } from './log-service-notices.js'
import type { ServiceOffers } from './log-service-offers.js'
import type { LogReader, ServiceStore } from './log-service-options.js'
import { type HostLogState, laneSegmentsOf } from './log-service-state.js'
import { isOpen } from './log-session-genesis.js'
import { SessionLanes } from './log-session-lane.js'
import { decodeRecord } from './log-session-storage.js'
import type { CertificatePage } from './log-session-types.js'
import { LOG_BATCH_BYTES, MAX_WANTED, PULL_PAGE_ENTRIES, PUT_CERTIFICATES_BATCH } from './log-session-wire-limits.js'
import { packCertificate, type PackedCertificate, sequenceBatchDigest, type SequenceCertificate, unpackCertificate } from './settled-sequence.js'
import { sameStep, type StepName } from '@chronolog/canonical'
import { parseCasRef, readBlobDag } from '@chronolog/records'

/** The end of the longest chain held, by its last batch: under the log's last step once a batch of it came. */
export interface CertificateTip { readonly height: number; readonly head: string; readonly step: StepName }

/** Most contradicting certificates one page carries. */
const MAX_EVIDENCE_CERTIFICATES = 8

/** Most bytes of a finality verifier's program. */
const MAX_VERIFIER_BODY_BYTES = 16 << 20

/** What `ServiceCertificates` works with. */
export interface ServiceCertificatesParts {
  readonly store: ServiceStore
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly authority: Pick<ServiceAuthority, 'rulesOf_'>
  readonly callers: Pick<ServiceCallers, 'checkDomainRead_'>
  readonly changes: Pick<ServiceAuthorityChanges, 'addAuthority_'>
  readonly forgetting: Pick<ServiceForgetting, 'forgetHidden_'>
  readonly logs: Pick<ServiceLogs, 'getLog_'>
  readonly notices: Pick<ServiceNotices, 'announce_' | 'newIn_'>
  readonly offers: Pick<ServiceOffers, 'noteNamed_' | 'wanted_'>
}

/** The certificates of the domains whose entries settle in batches. */
export class ServiceCertificates {
  readonly #parts: ServiceCertificatesParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceCertificatesParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * Keep and relay certificates of `domain`'s batches, given by anyone: each must be valid by the
   * domain's own verifier under a binding the authority states, and not be dated past that binding's
   * future skew. Two different batches at one height under one step are both kept (evidence); a third is refused.
   * `accepted` counts those kept or held already. `lacks` is the lowest height whose batch the ones
   * given here go on from and this service does not hold; null if there is none.
   */
  putCertificates(logId: string, domain: string, certificates: readonly PackedCertificate[]): Promise<{ readonly accepted: number; readonly lacks: number | null; readonly wants: readonly string[]; readonly rejected: readonly { readonly index: number; readonly reason: string }[] }> {
    return this.#calls.run_(async () => {
      if (!Array.isArray(certificates) || certificates.length > PUT_CERTIFICATES_BATCH) throw new Error(`CERTIFICATES_BATCH_INVALID: at most ${PUT_CERTIFICATES_BATCH} certificates`)
      const log = await this.#parts.logs.getLog_(logId)
      const segments = laneSegmentsOf(log, domain)
      const telling = isOpen(log.genesis)
      if (segments === null && telling) throw new Error(`DOMAIN_LANE_AUTHORED: ${domain} settles no batches`)
      const accepted: PackedCertificate[] = []
      const rejected: { index: number; reason: string }[] = [], wants: string[] = []
      for (const [index, packed] of (certificates as readonly PackedCertificate[]).entries()) {
        const reason = segments === null ? 'CERTIFICATE_UNVERIFIED' : await this.#putCertificate(log, domain, segments, packed, wants)
        if (reason === null) accepted.push(packed)
        // Anybody may bring one, so of a private log the answer tells nothing but that
        else rejected.push({ index, reason: telling ? reason : 'CERTIFICATE_UNVERIFIED' })
      }
      let lacks: number | null = null
      for (const { height, prev } of accepted) {
        if (height > 1 && height - 1 < (lacks ?? height) && (await this.#calls.getBytes_(EntryKeys.certificate(logId, domain, height - 1, prev))) === null) lacks = height - 1
      }
      return { accepted: accepted.length, rejected, lacks, wants: wants.slice(0, MAX_WANTED) }
    })
  }

  async #putCertificate(log: HostLogState, domain: string, segments: readonly LaneSegment[], packed: PackedCertificate, wants: string[]): Promise<string | null> {
    const { logId } = log.genesis
    let c: SequenceCertificate
    try { c = unpackCertificate(logId, domain, packed) } catch { return 'CERTIFICATE_INVALID' }
    const { height, prev, step } = c.batch, digest = sequenceBatchDigest(logId, domain, c.batch)
    const key = EntryKeys.certificate(logId, domain, height, digest)
    if ((await this.#calls.getBytes_(key)) !== null) return null
    const lanes = new SessionLanes({ logId, onReady: () => undefined, loadBody: ref => this.verifierBody_(ref) })
    const rules = domain === AUTHORITY_DOMAIN ? await this.#parts.authority.rulesOf_(log) : undefined
    const bindings = rules?.bindings() ?? lanes.bindings(segments, (name, position) => registryAt(log.authority, name, Math.max(position, GENESIS_POSITION), placeOfDomain(domain)))
    const skew = Math.max(0, ...bindings.map(b => b.policy.maxFutureSkewMs))
    if (c.batch.atMs > this.#parts.now() + skew) return 'CERTIFICATE_FROM_FUTURE'
    // The verifier alone says whose certificate it is: the service holds no rule of its own
    if ((await lanes.runtime.take(c, bindings)) !== 'added') return 'CERTIFICATE_UNVERIFIED'
    if (!(await this.#noteCertificate(EntryKeys.certificateSlot(logId, domain, step.hash, height), logId, domain, key))) return 'CERTIFICATE_HEIGHT_FULL'
    this.#calls.put_(key, packCertificate(c))
    await this.#parts.offers.noteNamed_(logId, domain, c.batch.ids, wants)
    // One that goes on from another step's batch is the first of its own, whichever of the two came sooner
    const below = height === 1 ? null : await this.#calls.get_<PackedCertificate>(EntryKeys.certificate(logId, domain, height - 1, prev))
    const firsts = height === 1 || (below !== null && !sameStep(below.step, step)) ? [{ key, step }] : []
    for (const row of await this.#calls.scan_(`${EntryKeys.certificates(logId, domain)}${logTimeKey(height + 1)}-`)) {
      const above = decodeRecord<PackedCertificate>(row.value)
      if (above.prev === digest && !sameStep(above.step, step)) firsts.push({ key: row.key, step: above.step })
    }
    for (const first of firsts) await this.#noteCertificate(EntryKeys.certificateFirsts(logId, domain, first.step.hash), logId, domain, first.key)
    const tipKey = EntryKeys.certificateTip(logId, domain), tip = await this.#calls.get_<CertificateTip>(tipKey), last = bindings.at(-1)!.step
    const later = tip !== null && sameStep(tip.step, step) ? height > tip.height : sameStep(step, last) || tip === null || (!sameStep(tip.step, last) && height > tip.height)
    if (later) this.#calls.put_(tipKey, { height, head: digest, step } satisfies CertificateTip)
    if (rules !== undefined) await this.#parts.changes.addAuthority_(log, [], c)
    this.#parts.notices.newIn_(logId)
    const announced = this.#parts.notices.announce_(logId)
    announced.votes = true
    announced.domains?.add(domain)
    await this.#parts.forgetting.forgetHidden_(log, domain, c.batch.height)
    return null
  }

  /** Note a certificate where at most one may be; false if two are there. The second makes both evidence. */
  async #noteCertificate(at: string, logId: string, domain: string, key: string): Promise<boolean> {
    const keys = (await this.#calls.get_<readonly string[]>(at)) ?? [], own = key.slice(EntryKeys.certificates(logId, domain).length)
    if (keys.includes(own)) return true
    if (keys.length >= 2) return false
    this.#calls.put_(at, [...keys, own])
    if (keys.length === 1) for (const k of [...keys, own]) this.#calls.put_(EntryKeys.contested(logId, domain) + k, 1)
    return true
  }

  async verifierBody_(ref: string): Promise<Uint8Array> {
    const bytes = await readBlobDag(this.#calls.callCas_, parseCasRef(ref), 'public', { maxBytes: MAX_VERIFIER_BODY_BYTES }).catch(() => null)
    if (bytes === null) throw new Error(`FINALITY_PROGRAM_UNAVAILABLE: ${ref}`)
    return bytes
  }

  /**
   * `domain`'s certificates above `height`, by height, with those that contradict one another. A
   * height is all a reader names: it goes on from its own chain, with any service holding the log. If it can't
   * reach `tip` from there, the chain branched off below, and the reader asks again from further down (`SequenceRuntime.lacks`).
   */
  certificatesAfter(
    logId: string,
    domain: string,
    height: number,
    options?: LogReader,
  ): Promise<CertificatePage> {
    return this.#calls.run_(async () => {
      if (!Number.isSafeInteger(height) || height < 0) throw new Error('CERTIFICATE_HEIGHT_INVALID')
      const log = await this.#parts.logs.getLog_(logId)
      await this.#parts.callers.checkDomainRead_(log, domain, options?.reader)
      const prefix = EntryKeys.certificates(logId, domain)
      const certificates: PackedCertificate[] = [], evidence: PackedCertificate[] = []
      let size = 0, more = false
      for await (const row of this.#parts.store.iteratePrefix(prefix, { after: `${prefix}${logTimeKey(height)}-~`, limit: PULL_PAGE_ENTRIES + 1 })) {
        if (certificates.length >= PULL_PAGE_ENTRIES || (certificates.length > 0 && size + row.value.length > LOG_BATCH_BYTES)) { more = true; break }
        certificates.push(decodeRecord<PackedCertificate>(row.value))
        size += row.value.length
      }
      const contested = EntryKeys.contested(logId, domain)
      for await (const row of this.#parts.store.iteratePrefix(contested, { limit: MAX_EVIDENCE_CERTIFICATES })) {
        const held = await this.#calls.get_<PackedCertificate>(prefix + row.key.slice(contested.length))
        if (held) evidence.push(held)
      }
      const { wants, came } = await this.#parts.offers.wanted_(logId, domain)
      for (const id of came) this.#calls.del_(EntryKeys.named(logId, domain, id))
      const tip = await this.#calls.get_<CertificateTip>(EntryKeys.certificateTip(logId, domain))
      return { certificates, evidence, more, wants, tip: tip === null ? null : { height: tip.height, head: tip.head } }
    })
  }
}

/** What of it is called on a `LogService`. */
export type ServiceCertificatesCalls = Pick<ServiceCertificates, 'putCertificates' | 'certificatesAfter'>
