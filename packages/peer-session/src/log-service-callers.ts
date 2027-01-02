import { workerOf } from './authority-members.js'
import { can as canOn } from './authority-rights.js'
import { type LogStanding, standingOf } from './authority-standing.js'
import { capable } from './authority-asked.js'
import { signJoinAttestation } from './authority-credentials.js'
import { type HostRequestAction, type SignedHostRequest, verifyHostRequestSignature } from './authority-fold.js'
import { AuthorityRegisters } from './authority-registers.js'
import { authorityStateOf } from './authority-rights.js'
import type { JoinAttestation, AgentSignIn } from './authority-statements.js'
import { canonicalOrgGroups, deviceSubjectOf, MAX_ATTESTED_GROUPS, validOrgGroups } from './authority-values.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { signersIn } from './entry-log.js'
import { resourceTarget } from './log-authority-view.js'
import { isLogHost } from './log-hosts.js'
import type { WholeKey } from './log-keys.js'
import type { ServiceAuthority } from './log-service-authority.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import { EntryKeys } from './log-service-entry-keys.js'
import { type ReadEntry, suspended } from './log-service-given.js'
import type { ServiceHosts } from './log-service-hosts.js'
import type { ServiceKeys } from './log-service-keys.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { LogServiceOptions, ServiceStore } from './log-service-options.js'
import { type HostLogState, idOf } from './log-service-state.js'
import { authorityGenesisOf, domainRecordOf, isOpen } from './log-session-genesis.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { decodeRecord, LogStoreKeys } from './log-session-storage.js'
import type { DomainRecord, LogServiceInfo, StoredLogEntry } from './log-session-types.js'
import { PULL_PAGE_ENTRIES, REQUEST_FRESHNESS_MS } from './log-session-wire-limits.js'
import { PAGE } from '@chronolog/authority'
import { bytesToHex, type PrincipalId } from '@chronolog/canonical'

/** The requests that change nothing when they come again. */
const READS: Readonly<Record<HostRequestAction, boolean>> = {
  read: true, copy_size: true, standing: true, fetch_lockbox: true, list_lockboxes: true, lockbox_presence: true,
  // It opens a stream, and its relay remembers it (`ServiceSignalRelay.#checkSignalRequest`)
  signal_poll: false,
  take_offers: false,
  // Asking twice is asking once
  ask_closing: true,
  store_lockboxes: false, publish_checkpoint: false, delete_log: false, give_copy: false, put_content: false,
}

const SIGNATURE_WRONG = 'The entry\'s signatures do not hold for the keys given with it'

/** What `ServiceCallers` works with. */
export interface ServiceCallersParts {
  readonly identity: LogPrincipalIdentity
  readonly store: ServiceStore
  readonly now: () => number
  readonly isOrigin: (origin: string) => boolean
  readonly suspendedAccount: LogServiceOptions['suspendedAccount'] | null
  readonly calls: ServiceCallQueue
  readonly authority: Pick<ServiceAuthority, 'authorityFold_'>
  readonly hosts: Pick<ServiceHosts, 'hearHost_'>
  readonly keys: Pick<ServiceKeys, 'keepKey_' | 'keysBesides_'>
  readonly logs: Pick<ServiceLogs, 'getLog_'>
}

/** Who asks: whether a signed request is one, comes the first time, and what its signer may do on the log. */
export class ServiceCallers {
  readonly #parts: ServiceCallersParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceCallersParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * The service clock (a hint: nothing is judged by it), the key it votes with when a log's
   * settlement policy names it (`notaryPolicy(voterId)`), and the key it signs guest join
   * attestations with (a log's default `trustedIssuers`).
   */
  info(): LogServiceInfo & { readonly voterId: string; readonly issuerPublicKeyHex: string } {
    return { nowMs: this.#parts.now(), voterId: this.#parts.identity.id, issuerPublicKeyHex: this.#parts.identity.publicKeyHex }
  }

  /** What requests to this service in process are made out to: its key's short name. Over a network it is its web origin (`LogServiceOptions.origins`). */
  get address(): string { return deviceSubjectOf(this.#parts.identity.id) }

  /** Why `req` is not this `action` on this log, made for this service and signed by who it names; null when it is. Whether it is fresh and its signer may, the log says. */
  requestProblem_(req: SignedHostRequest, action: HostRequestAction, logId: string): 'REQUEST_MISMATCH' | 'REQUEST_ELSEWHERE' | 'REQUEST_SIGNATURE_INVALID' | null {
    if (req.action !== action || req.logId !== logId) return 'REQUEST_MISMATCH'
    if (typeof req.to !== 'string' || (req.to !== this.address && !this.#parts.isOrigin(req.to))) return 'REQUEST_ELSEWHERE'
    return verifyHostRequestSignature(req) ? null : 'REQUEST_SIGNATURE_INVALID'
  }

  /**
   * Check a signed service request: signature, service, log, action, issued within `REQUEST_FRESHNESS_MS` of
   * the service clock, and the signer's capability (`need === null` skips that check). One that changes something counts
   * once: its nonce is kept, also over a restart. One that only reads may come again while it is fresh.
   */
  async checkRequest_(log: HostLogState, req: SignedHostRequest, action: HostRequestAction, need: string | null): Promise<{ readonly ok: true; readonly signerHex: PrincipalId } | { readonly ok: false; readonly reason: string }> {
    const problem = this.requestProblem_(req, action, log.genesis.logId)
    return problem === null ? this.takeRequest_(log, req, need) : { ok: false, reason: problem }
  }

  /** The part of `checkRequest_` that needs the log: who asks, and whether they may. */
  async takeRequest_(log: HostLogState, req: SignedHostRequest, need: string | null): Promise<{ readonly ok: true; readonly signerHex: PrincipalId } | { readonly ok: false; readonly reason: string }> {
    const signerHex = idOf(req.signer), once = READS[req.action] ? null : `request:${log.genesis.logId}:${signerHex}:${req.nonce}`
    if (this.isSuspended_(log, signerHex)) return { ok: false, reason: 'PRINCIPAL_SUSPENDED' }
    const refused = await this.checkFresh_(req.issuedAtMs, once)
    if (refused !== null) return { ok: false, reason: refused }
    if (need !== null && !this.allows_(log, signerHex, need, log.genesis.logId)) {
      return { ok: false, reason: `REQUEST_UNAUTHORIZED:${need}` }
    }
    if (once !== null) this.useNonce_(once, req.issuedAtMs)
    this.#parts.hosts.hearHost_(log, signerHex)
    // Whoever writes only under a pseudonym never hands its key in with an entry, and those who read the entry ask for it here
    if (need !== null) await this.#parts.keys.keepKey_(log.genesis.logId, req.signer, null)
    return { ok: true, signerHex }
  }

  /** Whether the host suspended the account `principalHex` acts for on this log. */
  isSuspended_({ genesis, authority }: Pick<HostLogState, 'genesis' | 'authority'>, principalHex: PrincipalId): boolean {
    if (this.#parts.suspendedAccount === null) return false
    // With somebody goes what works for them: their agents' keys, and the jobs they answer for
    const account = authority.accounts.get(principalHex), person = workerOf(authority, principalHex)?.person
    return [account, person].some(who => typeof who === 'string' && this.#parts.suspendedAccount!(genesis.logId, who))
  }

  /**
   * Why nothing signed like this is taken, or null: a signature is wrong, or somebody who signed acts for an account the host
   * suspended. Every entry comes through here, votes and those of the authority included, as every request comes through `takeRequest_`.
   */
  refusedSigners_(log: HostLogState, { outer, said }: ReadEntry, holds: () => boolean): { readonly ok: false; readonly code: 'INVALID_SIGNATURE' | 'PRINCIPAL_SUSPENDED'; readonly reason: string } | null {
    if (!holds()) return { ok: false, code: 'INVALID_SIGNATURE', reason: SIGNATURE_WRONG }
    const by = (said === null ? [outer.entry.head.by] : signersIn(said)).map(id => bytesToHex(id) as PrincipalId).find(id => this.isSuspended_(log, id))
    return by === undefined ? null : suspended(by)
  }

  /** Why a request issued then is refused: too old or too new by this clock, whose time it is told, or, where it counts `once`, here before. */
  async checkFresh_(issuedAtMs: number, once: string | null): Promise<string | null> {
    const now = this.#parts.now()
    if (!Number.isFinite(issuedAtMs) || Math.abs(now - issuedAtMs) > REQUEST_FRESHNESS_MS) return `REQUEST_STALE:${now}`
    if (once === null) return null
    let removed = 0
    for await (const e of this.#parts.store.iteratePrefix('nonce-expiry/', { before: LogStoreKeys.nonceExpiry(now, ''), limit: 64 })) {
      const staleAt = Number(e.key.slice('nonce-expiry/'.length, 'nonce-expiry/'.length + 15))
      if (staleAt >= now) break
      this.#calls.del_(e.key)
      this.#calls.del_(`nonce/${e.key.slice('nonce-expiry/'.length + 16)}`)
      if (++removed >= 64) break
    }
    const staleAt = await this.#calls.get_<number>(LogStoreKeys.nonce(once))
    if (staleAt === null) return null
    if (staleAt >= now) return 'REQUEST_REPLAYED'
    // If the bounded sweep did not reach this key, retire its old expiry before reusing it.
    this.#calls.del_(LogStoreKeys.nonceExpiry(staleAt, once))
    return null
  }

  useNonce_(nonceKey: string, issuedAtMs: number): void {
    const staleAt = issuedAtMs + REQUEST_FRESHNESS_MS
    this.#calls.put_(LogStoreKeys.nonce(nonceKey), staleAt)
    this.#calls.put_(LogStoreKeys.nonceExpiry(staleAt, nonceKey), 1)
  }

  /**
   * What the log holds of the key that asks (`standingOf`): all that a key which does not read a private log hears of its rights.
   * A key that was removed gets the rights' entries since `sinceMs` up to its removal. It was entitled to those, and with them its
   * device sees for itself that it was removed.
   */
  standing(logId: string, request: SignedHostRequest<{ readonly sinceMs?: number }>): Promise<LogStanding & { readonly nowMs: number; readonly removal: readonly StoredLogEntry[]; readonly keys: readonly WholeKey[] }> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId)
      const checked = await this.checkRequest_(log, request, 'standing', null)
      if (!checked.ok) throw new Error(checked.reason)
      const standing = this.standingOf_(log, checked.signerHex)
      const removal = standing.removed && !standing.reads ? await this.#removalOf(log, checked.signerHex, request.body.sinceMs ?? 0) : []
      return { ...standing, nowMs: this.#parts.now(), removal, keys: await this.#parts.keys.keysBesides_(log, [{ after: undefined, rows: removal }]) }
    })
  }

  standingOf_(log: HostLogState, principalHex: PrincipalId): LogStanding {
    const standing = standingOf(authorityGenesisOf(log.genesis), log.authority, principalHex, this.#parts.now())
    return { ...standing, reads: standing.reads || isOpen(log.genesis), ...(log.restored ? { restored: log.store } : {}) }
  }

  /** The rights' entries dated from `sinceMs` through the fact that removed `principalHex`, the last page of them, where it read them until then. */
  async #removalOf(log: HostLogState, principalHex: PrincipalId, sinceMs: number): Promise<StoredLogEntry[]> {
    const { times, registers } = await this.#parts.authority.authorityFold_(log)
    let at = registers.length
    while (at > 0 && registers[at - 1]!.revoked.has(principalHex)) at -= 1
    if (at === registers.length) return []
    const genesis = authorityGenesisOf(log.genesis), before = at === 0 ? AuthorityRegisters.initial(genesis) : registers[at - 1]!, removedAtMs = times[at]!
    if (!capable(genesis, before, principalHex, 'read', PAGE, removedAtMs)) return []
    return (await this.#calls.scan_(EntryKeys.entries(log.genesis.logId, AUTHORITY_DOMAIN))).map(e => decodeRecord<StoredLogEntry>(e.value))
      .filter(e => e.at >= sinceMs && e.at <= removedAtMs).sort((a, b) => a.at - b.at).slice(0, PULL_PAGE_ENTRIES)
  }

  /**
   * Whether `principalHex` holds `cap` on `resource` (the page, a target, or a topic: `resourceTarget`)
   * under the latest authority, now. The evaluation is the one kept with the registers.
   */
  allows_(log: HostLogState, principalHex: PrincipalId, cap: string, resource: string): boolean {
    // Another host of the log may fetch whatever this one has. It gets no key
    if (cap === 'read' && isLogHost(log.authority.hosts, principalHex)) return true
    return canOn(authorityStateOf(authorityGenesisOf(log.genesis), log.authority), deviceSubjectOf(principalHex), cap, resourceTarget(log.genesis.logId, resource), this.#parts.now())
  }

  /** Whether the log's rights are open to `principalHex` (null: whoever asks unsigned). */
  reads_(log: HostLogState, principalHex: PrincipalId | null): boolean {
    return isOpen(log.genesis) || (principalHex !== null && this.allows_(log, principalHex, 'read', log.genesis.logId))
  }

  /**
   * The host's sign-in attestation service: after OAuth sign-in (or a passkey keyring check) it
   * signs that `deviceHex` acts for `accountId` on `logId`. It is trusted only when the log names
   * this host as one that may `vouch`, and the log's rules still check freshness and removal.
   */
  issueJoinAttestation(
    logId: string,
    params: {
      readonly deviceHex: string
      readonly accountId: string
      readonly issuedAtMs: number
      readonly ttlMs?: number
      /** Organization groups the host verified the account belongs to (a group that one of them fills reads them: `{ signIn: true, org }`). */
      readonly groups?: readonly string[]
      /** The invitation that lets the account in, where nothing else does: the attestation is then good for its redemption only. */
      readonly inviteId?: string
      /** The key is that of an agent that the person makes with this sign-in, and none of their devices (docs/POWERS.md §6.1). */
      readonly agent?: AgentSignIn
    },
  ): JoinAttestation {
    const expiresAtMs = params.issuedAtMs + (params.ttlMs ?? 600_000)
    const groups = canonicalOrgGroups(params.groups ?? [])
    if (!validOrgGroups(groups)) throw new Error(`JOIN_ATTESTATION_GROUPS: at most ${MAX_ATTESTED_GROUPS} groups named <kind>:<name>`)
    const signatureHex = signJoinAttestation(this.#parts.identity.signingSeed, {
      logId,
      deviceHex: params.deviceHex,
      accountId: params.accountId,
      issuedAtMs: params.issuedAtMs,
      expiresAtMs,
      groups,
      ...(params.inviteId !== undefined ? { inviteId: params.inviteId } : {}),
      ...(params.agent !== undefined ? { agent: params.agent } : {}),
    })
    return {
      issuerHex: this.#parts.identity.publicKeyHex, issuedAtMs: params.issuedAtMs, expiresAtMs, signatureHex,
      ...(groups.length > 0 ? { groups } : {}), ...(params.inviteId !== undefined ? { inviteId: params.inviteId } : {}), ...(params.agent !== undefined ? { agent: params.agent } : {}),
    }
  }

  /** Check a read of `domain`: open to anybody (`isOpen`), or a signed `read` request by a reader of the log. */
  async checkDomainRead_(log: HostLogState, domain: string, reader: SignedHostRequest<null> | undefined): Promise<DomainRecord> {
    const spec = domainRecordOf(log.authority.began, domain)
    if (spec === undefined ? !isOpen(log.genesis) : !isOpen(log.authority.began, domain)) {
      if (reader === undefined) throw new Error('PULL_UNAUTHORIZED')
      const checked = await this.checkRequest_(log, reader, 'read', 'read')
      if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
    }
    // Which domains a private log has is its readers' to know
    if (spec === undefined) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
    return spec
  }
}

/** What of it is called on a `LogService`. */
export type ServiceCallersCalls = Pick<ServiceCallers, 'info' | 'address' | 'standing' | 'issueJoinAttestation'>
