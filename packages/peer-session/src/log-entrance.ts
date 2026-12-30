/**
 * The ways into a log for a key that does not read it (docs/AUTHORITY_MODEL.md §11): it signs what lets it in, the service
 * judges that, and only then it reads. Nothing here needs the log's rights, another device, or an open session. A log with
 * nothing public tells such a key about itself and no more (`standing`).
 */
import { bytesToHex, hexToBytes, principalOf } from '@chronolog/canonical'
import { importSigningPrivateKey } from '@chronolog/protocol'
import type { LogStanding, StandingGuard } from './authority-standing.js'
import {
  createAuthorityEntry, inviteIdOf, PROPOSAL_TTL_MS, signHostRequest, signInviteRedeem, validDisplayName,
  type AuthorityAssertion, type HostRequestAction, type JoinAttestation,
} from './datalog-authority.js'
import type { TakenOver } from './device-confirm.js'
import { answerRecoveryNumber, recoveryCode, type RecoveryAnswer, type RecoveryNumber, type RecoveryNumbers } from './log-recovery.js'
import { isGenesisOf } from './genesis-parts.js'
import type { GroupLockbox, LogPrincipalIdentity } from './log-session-identity.js'
import type { NewSeatSecret } from './seat-secrets.js'
import type { SaidWithRows } from './seats-between-logs.js'
import type { BootRequest, BootResponse, DomainLogGenesis, GivenEntry, SelfAdmitted, ShownWithKeys, SubmitRefusal } from './log-session-types.js'
import { HAS_DIGITS } from './log-session-types.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { NumberAttempts } from './short-number.js'

/** Hardly ever needed: no page starts with it. */
/** How a device not yet a member joins a log. */
export type LogJoin = (
  /** The page host's sign-in attestation for the device's account (attested admission). */
  | { readonly accountId: string; readonly attestation: JoinAttestation }
  /**
   * An invitation's token. An invite bound to an account (`createInvite({ accountId })`) also needs
   * the host's sign-in attestation for that account.
   */
  | {
      readonly inviteToken: string
      readonly accountId?: string
      readonly attestation?: JoinAttestation
    }
  /** An open page (one that grants `@anyone`): the device makes its key known and holds what anyone holds. */
  | { readonly open: true }
  /** A right this device's person has in another log: that log's session (`LogSession.seatFor`), what this one calls it, and the audiences it may go by. */
  | { readonly seatOf: { seatFor(source: string, audiences: readonly string[], whole?: boolean): Promise<SaidWithRows | null> }; readonly source: string; readonly audiences: readonly string[] }
) & {
  /**
   * The name the device's person confirmed for others to see (`validDisplayName`). It rides in the
   * join fact: the member's display name once the log admits it, shown with its request while it
   * waits for approval.
   */
  readonly displayName?: string
}

/** What a join brought: `genesis` opens the log. While somebody has to let the device in it is null, and `standing` says how it stands. */
export interface LogEntered {
  readonly genesis: DomainLogGenesis | null
  readonly standing: LogStanding | null
  /** What it signed for that, as the log took it, and its id there. */
  readonly entry: GivenEntry
  readonly id: string
  readonly lockboxes: readonly GroupLockbox[]
  /** Optional first boot answer piggybacked onto `selfAdmit` when the caller passed a `BootRequest`. */
  readonly boot?: BootResponse
}

export interface LogEntranceOptions {
  readonly host: LogServiceApi
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  readonly now?: () => number
}

const refused = (code: string, reason?: string): Error => Object.assign(new Error(reason === undefined || reason === code ? code : `${code}: ${reason}`), { code })
const refusal = (res: SubmitRefusal): Error => refused(res.code, 'reason' in res ? res.reason : undefined)
const OUT_OF_TIME = /\b(?:REQUEST_STALE|FACT_STALE|FACT_FROM_FUTURE)\b/u

export class LogEntrance {
  readonly #o: LogEntranceOptions
  readonly #now: () => number
  /** How far the service's clock is ahead of this device's, once a refusal said that it is. */
  #skewMs = 0

  constructor(options: LogEntranceOptions) {
    this.#o = options
    this.#now = options.now ?? Date.now
  }

  /** What the log holds of this key. */
  async standing(): Promise<LogStanding> {
    const standing = await this.#inTime(() => this.#o.host.standing(this.#o.logId, this.#request('standing', {})))
    this.#afterMs = Math.max(this.#afterMs, standing.recovery?.afterMs ?? 0, ...(standing.guards?.requests ?? []).map(r => r.afterMs))
    return standing
  }

  /** The genesis, which opens the log, for a key that reads it. */
  async genesis(): Promise<DomainLogGenesis> {
    return this.#checked(await this.#inTime(() => this.#o.host.genesisOf(this.#o.logId, { reader: this.#request('read', null) })))
  }

  /**
   * Build a `BootRequest` to piggyback onto `join(how, seat, boot)` so a private-log join returns
   * the first boot answer (`LogEntered.boot`) in 1 RTT and can be handed straight to
   * `LogApplicationSession.open({ preloadedBoot })`. Lists this build's standard programs in `has`
   * so the host omits them from the join answer.
   */
  async prepareBootRequest(options?: {
    readonly authenticated?: boolean
    readonly checkpoints?: boolean
    readonly pictures?: boolean
  }): Promise<BootRequest> {
    const wantAuth = options?.authenticated ?? true
    let has: string[] = []
    if (wantAuth) {
      const [{ STANDARD_PROGRAMS }, { QUICKJS_INTERPRETER_REF }, { SQLITE_BUILTIN_REF }] = await Promise.all([
        import('@chronolog/materializer/std-modules'),
        import('../../materializer/src/quickjs-interpreter-artifact.js'),
        import('../../materializer/src/sqlite-builtin-artifact.js'),
      ])
      const refs = [...Object.values(STANDARD_PROGRAMS).map(({ ref }) => ref), QUICKJS_INTERPRETER_REF, SQLITE_BUILTIN_REF]
      has = [...new Set(refs.map(ref => ref.slice('cas:sha256-'.length, 'cas:sha256-'.length + HAS_DIGITS)))].sort()
    }
    const reader = wantAuth ? this.#request('read', null) : undefined
    return {
      logId: this.#o.logId,
      ...(reader !== undefined ? { reader } : {}),
      ...(options?.checkpoints === false ? { checkpoints: false } : {}),
      ...(options?.pictures === true ? { pictures: true } : {}),
      ...(has.length > 0 ? { has } : {}),
      cursors: {},
    }
  }

  /**
   * Join with the host's sign-in attestation, an invitation's token or an open role. The log decides. `seat` makes the
   * secrets for its person's seat, kept on the device before anybody hears of them: `seatSecretsIn` its store.
   */
  async join(how: LogJoin & { readonly lockboxes?: readonly GroupLockbox[] }, seat: { make(): NewSeatSecret | Promise<NewSeatSecret> }, boot?: BootRequest): Promise<LogEntered> {
    if (how.displayName !== undefined && !validDisplayName(how.displayName)) throw refused('DISPLAY_NAME_INVALID')
    // It mostly knows the other log's last step. Where it doesn't, it is shown the way there from the first
    let { res, signed } = await this.#joinOnce(how, seat, false, boot)
    if ('seatOf' in how && !res.ok && res.code === 'AUTHORITY_SOURCE') ({ res, signed } = await this.#joinOnce(how, seat, true, boot))
    if (!res.ok) throw Object.assign(new Error(`JOIN_REJECTED: ${res.code}`), { code: res.code })
    if (res.genesis !== null) this.#checked(res.genesis)
    return { genesis: res.genesis, standing: res.standing, entry: signed.given, id: signed.id, lockboxes: res.lockboxes, ...(res.boot !== undefined ? { boot: res.boot } : {}) }
  }

  async #joinOnce(how: Parameters<LogEntrance['join']>[0], seat: Parameters<LogEntrance['join']>[1], whole: boolean, boot?: BootRequest) {
    const { host, logId, identity } = this.#o, said = 'seatOf' in how ? await how.seatOf.seatFor(how.source, how.audiences, whole) : undefined
    if (said === null) throw refused('SEAT_NOT_SIGNED', 'no state its signers signed has this device in one of these audiences')
    const assertions = [
      ...said?.says ?? await this.#admission(how),
      // The join carries this device's wrap key: an admitter's next sync (or an approval) seals it
      // the group keys without waiting for this device to come back and publish it
      { relation: 'wrap_key' as const, wrapKeyHex: bytesToHex(identity.wrapPublicKey) },
      // then a secret for its seat, which counts where its person has none yet, so that they can show
      // rights without a name from their first minute, and, last, the name its person confirmed, so the others know it by name from its first fact
      // A key that only works for its person has no seat, and gives them no secret
      ...('attestation' in how && how.attestation?.limit !== undefined ? [] : [{ relation: 'seat_secret' as const, ...await seat.make() }]),
      ...(how.displayName !== undefined ? [{ relation: 'display_name' as const, displayName: how.displayName }] : []),
    ]
    let signed!: { readonly given: GivenEntry; readonly id: string }
    const res = await this.#inTime(() => host.selfAdmit(
      logId,
      { ...(signed = this.#entry(identity, assertions, issuedAt(how), said?.shown)).given, ...(how.lockboxes !== undefined ? { lockboxes: how.lockboxes } : {}) },
      ...(boot !== undefined ? [boot] : []),
    ))
    return { res, signed }
  }

  async #admission(how: LogJoin): Promise<AuthorityAssertion[]> {
    if ('seatOf' in how) return []
    if ('open' in how) return [{ relation: 'open_join' }]
    const { logId, identity } = this.#o
    const join: AuthorityAssertion[] = how.accountId === undefined || how.attestation === undefined ? [] : [{ relation: 'join', accountId: how.accountId, ...how.attestation }]
    if (!('inviteToken' in how)) return join
    const seed = hexToBytes(how.inviteToken), key = await importSigningPrivateKey(seed), inviteId = inviteIdOf(bytesToHex(key.publicKey()))
    key.destroy()
    return [...join, { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(seed, { logId, inviteId, deviceHex: identity.id }) }]
  }

  /**
   * Let this waiting device in with a keyring its person enrolled (a recovery code, `enrollKeyring`), which
   * signs the approval. Under a quorum it signs a proposal, or says yes to the one there is, as its
   * person's vote: not `applied` while other approvers have to confirm (`LogStanding.approval`).
   */
  async approveJoinWith(keyring: LogPrincipalIdentity): Promise<{ readonly applied: boolean; readonly standing: LogStanding }> {
    const approve = { relation: 'approve_join', principalHex: this.#o.identity.id } as const
    const res = await this.#submit(keyring, () => [approve])
    if (!res.ok && res.code !== 'AUTHORITY_QUORUM_REQUIRED') throw refusal(res)
    if (!res.ok) await this.#endorse(keyring, approve)
    const standing = await this.standing()
    return { applied: !standing.waits, standing }
  }

  async #endorse(keyring: LogPrincipalIdentity, approve: AuthorityAssertion): Promise<void> {
    const proposalId = (await this.standing()).approval?.proposalId ?? null
    await this.#settle(keyring, atMs => [proposalId !== null
      ? { relation: 'voice', proposalId, says: 'yes' }
      : { relation: 'propose', nonce: bytesToHex(crypto.getRandomValues(new Uint8Array(16))), expiresAtMs: atMs + PROPOSAL_TTL_MS, assertions: [approve] }])
  }

  /**
   * Ask the log's guardians to recover its recovery role onto this device (which holds no keys yet,
   * and need not be a member). When the guardians recover an account (`guardians.accountId`), pass
   * the page host's sign-in `attestation` of that account for this device (or join as it first).
   * Then show what `recoveryNumbers` gives, for each guardian to compare, or `code` as a picture or a link to
   * one who has this device in front of them; once enough answered, call `completeRecovery`. Retrying keeps
   * the pending request; a full queue refuses (`AUTHORITY_RECOVERY_REQUESTS_FULL`).
   */
  async requestRecovery(options: { readonly label?: string; readonly attestation?: JoinAttestation; readonly numbers: RecoveryNumbers }): Promise<{ readonly code: string; readonly readyAtMs: number; readonly standing: LogStanding }> {
    const { logId, identity } = this.#o, wrapKeyHex = bytesToHex(identity.wrapPublicKey), code = recoveryCode(logId, identity.id, wrapKeyHex)
    // Numbers a guardian has seen serve that request alone: is it still there?
    const opened = await options.numbers.opened(), before = opened ? await this.standing() : null
    if (before?.recovery != null) return { code, readyAtMs: before.recovery.readyAtMs, standing: before }
    const commitments = await options.numbers.commitments(opened)
    const answered = await this.#settle(identity, () => [{
      relation: 'recovery_request', wrapKeyHex, commitments,
      ...(options.label !== undefined ? { label: options.label } : {}),
      ...(options.attestation !== undefined ? { attestation: options.attestation } : {}),
    }], options.attestation?.issuedAtMs)
    const standing = answered ?? await this.standing(), { recovery } = standing
    if (recovery === null) throw refused('AUTHORITY_RECOVERY_REQUEST_UNKNOWN')
    return { code, readyAtMs: recovery.readyAtMs, standing }
  }

  /**
   * On the requesting device: the four digits for each guardian that has begun to answer. To be asked again while the
   * request is shown: the guardian sees the number only once this device has heard of the answer and opened its own side.
   */
  async recoveryNumbers(numbers: RecoveryNumbers): Promise<readonly RecoveryNumber[]> {
    const { identity } = this.#o, { recovery } = await this.standing()
    if (recovery === null) throw refused('AUTHORITY_RECOVERY_REQUEST_UNKNOWN')
    const { shown, say } = await numbers.open(recovery)
    if (say.length > 0) await this.#settle(identity, () => say.map(one => ({ relation: 'recovery_number', deviceHex: identity.id, ...one })))
    return shown
  }

  async #guards(requestDeviceHex: string): Promise<{ readonly guards: StandingGuard; readonly request: StandingGuard['requests'][number]; readonly exchange: RecoveryAnswer }> {
    const { logId, identity } = this.#o, device = principalOf(requestDeviceHex), { guards } = await this.standing()
    if (guards === null) throw refused('AUTHORITY_RECOVERY_NOT_GUARDIAN')
    const request = guards.requests.find(r => r.principalHex === device)
    if (request === undefined) throw refused('AUTHORITY_RECOVERY_REQUEST_UNKNOWN')
    return { guards, request, exchange: answerRecoveryNumber({ logId, guardian: identity, guards, request }) }
  }

  /**
   * As a guardian (this identity; it need not be a member), for the one request its person chose (`LogStanding.guards` lists
   * them): the four digits to compare with those on the asking device, over a call or face to face. Null while that device has
   * yet to open its side: ask again. `attempts` (topic `recoveryTopic`) is kept by the guardian, so that nobody gets a second guess.
   */
  async recoveryNumber(requestDeviceHex: string, attempts: NumberAttempts): Promise<{ readonly number: string; readonly compared: (same: boolean) => void } | null> {
    const { request, exchange } = await this.#guards(requestDeviceHex), attempt = exchange.begin(attempts), valueHex = bytesToHex(attempt.answer.value)
    if (request.number === null) {
      await this.#settle(this.#o.identity, () => [{ relation: 'recovery_number', deviceHex: request.principalHex, guardianHex: this.#o.identity.id, valueHex }])
      return null
    }
    if (request.number.openingHex === undefined) return null
    return { number: exchange.numberOf(request.number.openingHex), compared: same => { attempts.compared(attempt, same) } }
  }

  /**
   * As a guardian: open its share and reseal it to the requesting device. Only for a device whose person it has made sure of: they
   * compared the number (`recoveryNumber`), or the guardian has its `code` from the device itself. Refused before the guardians'
   * delay has passed; the number needn't be compared again then.
   */
  async approveRecovery(requestDeviceHex: string, by: { readonly attempts: NumberAttempts } | { readonly code: string }): Promise<void> {
    const { openRecoveryShare, sealRecoveryShare } = await import('./recovery-shares.js')
    const { logId, identity } = this.#o, { guards, request, exchange } = await this.#guards(requestDeviceHex), device = request.principalHex
    if ('code' in by) {
      if (by.code !== recoveryCode(logId, device, request.wrapKeyHex)) throw refused('RECOVERY_CODE_OTHER', 'the code is of another device')
    } else {
      const openingHex = request.number?.openingHex
      if (openingHex === undefined || !by.attempts.foundSame({ commitment: hexToBytes(request.commitmentHex) })) throw refused('RECOVERY_NOT_COMPARED', 'nobody has compared the number of this request')
      // The keys the share goes to are those the number stood for
      exchange.numberOf(openingHex)
    }
    const { keyringHex, shareIndex } = guards
    const share = await openRecoveryShare({ logId, keyringHex, shareIndex, sealed: guards.sealedShare, recipient: identity })
    try {
      const sealedShare = await sealRecoveryShare({ logId, keyringHex, shareIndex, share, recipientHex: device, recipientWrapPublicKey: hexToBytes(request.wrapKeyHex) })
      await this.#settle(identity, () => [{ relation: 'recovery_share', principalHex: device, sealedShare }])
    } finally {
      share.fill(0)
    }
  }

  /** Cancel a pending recovery request (an admitter, a device of the recovered account, or the requesting device). */
  async cancelRecovery(requestDeviceHex: string = this.#o.identity.id): Promise<void> {
    await this.#settle(this.#o.identity, () => [{ relation: 'cancel_recovery', principalHex: requestDeviceHex }])
  }

  /**
   * On the requesting device, once at least the threshold of guardians answered: rebuild the
   * recovery secret from their shares and sign `recover` as the keyring it derives (this device takes
   * the guarded identity). The answer is the keyring, whose sealed keys open the log (`unlockWith`).
   * No other member needs to be online.
   */
  async completeRecovery(): Promise<LogPrincipalIdentity> {
    const { logId, identity } = this.#o, { recovery } = await this.standing()
    if (recovery === null) throw refused('AUTHORITY_RECOVERY_REQUEST_UNKNOWN')
    const keyring = await (await import('./recovery-shares.js')).rebuildRecoveryKeyring({ logId, recovery, recipient: identity })
    await this.#settle(keyring, () => [{ relation: 'recover', principalHex: identity.id }])
    return keyring
  }

  /** Take the page back from a device that put this one out by a sign-in alone (`LogStanding.takenOver`): the one act a key that is out still has. */
  async takeBack({ changes, step }: NonNullable<TakenOver['back']>): Promise<LogStanding> {
    await this.#settle(this.#o.identity, () => [{ relation: 'signers_ask', changes, step }])
    return this.standing()
  }

  /** How `author` stands after it, where it does not read the log. */
  async #settle(author: LogPrincipalIdentity, assertions: (atMs: number) => readonly AuthorityAssertion[], notBefore?: number): Promise<LogStanding | undefined> {
    const res = await this.#submit(author, assertions, notBefore)
    if (!res.ok) throw refusal(res)
    return res.standing ?? undefined
  }

  #submit(author: LogPrincipalIdentity, assertions: (atMs: number) => readonly AuthorityAssertion[], notBefore?: number): Promise<SelfAdmitted | SubmitRefusal> {
    return this.#inTime(() => this.#o.host.selfAdmit(this.#o.logId, this.#entry(author, assertions(this.#hostNow()), notBefore).given))
  }

  #entry(author: LogPrincipalIdentity, assertions: readonly AuthorityAssertion[], notBefore = 0, shown?: ShownWithKeys): { readonly given: GivenEntry; readonly id: string } {
    // One key's entries never share an author time. What a recovery answers to comes before it on the log too, also where another's clock runs ahead
    const authorTimeMs = this.#lastMs = Math.max(this.#hostNow(), notBefore, this.#lastMs + 1, this.#afterMs + 1)
    const { entry, keys, said } = createAuthorityEntry({ logId: this.#o.logId, author, authorTimeMs, assertions, ...(shown === undefined ? {} : { shown }) })
    return { given: { entry, keys }, id: said.id }
  }

  #request<B>(action: HostRequestAction, body: B): ReturnType<typeof signHostRequest<B>> {
    return signHostRequest({ action, to: this.#o.host.address, logId: this.#o.logId, body, issuedAtMs: this.#hostNow(), signer: this.#o.identity })
  }

  #lastMs = 0
  /** When the last entry was written that the service counted for a recovery this key takes part in. */
  #afterMs = 0

  #hostNow(): number { return this.#now() + this.#skewMs }

  /** Run `call`, and once more by the service's clock where that shows this device's to be off. */
  async #inTime<T>(call: () => Promise<T> | T): Promise<T> {
    const off = (code: unknown): boolean => typeof code === 'string' && OUT_OF_TIME.test(code)
    try {
      const res = await call()
      if (!off((res as { readonly code?: unknown } | null)?.code)) return res
    } catch (err) {
      if (!(err instanceof Error) || !off(err.message)) throw err
    }
    const sentAt = this.#now(), { nowMs } = await this.#o.host.info()
    this.#skewMs = nowMs - Math.round((sentAt + this.#now()) / 2)
    return call()
  }

  #checked(genesis: DomainLogGenesis): DomainLogGenesis {
    if (!isGenesisOf(genesis, this.#o.logId)) throw refused('SESSION_GENESIS_MISMATCH')
    return genesis
  }
}

/** An attestation is the service's word at its own time: what rests on it is not dated before. */
const issuedAt = (how: LogJoin): number | undefined => ('open' in how || 'seatOf' in how ? undefined : how.attestation?.issuedAtMs)
