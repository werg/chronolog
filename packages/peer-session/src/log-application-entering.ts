import { approvalByProposal, type ApprovalByProposal } from './approval-by-proposal.js'
import type { LogStanding } from './authority-standing.js'
import { pageOpensTo } from './authority-credentials.js'
import { validDisplayName } from './authority-values.js'
import type { JoinAttestation } from './authority-statements.js'
import type { LogBoot } from './log-application-boot.js'
import type { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import type { LogHostDesk } from './log-application-hosts.js'
import type { OpenLogApplicationOptions } from './log-application-options.js'
import type { LogRights } from './log-application-rights.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import type { LogJoin } from './log-entrance.js'
import type { LogPrincipalIdentity, LogSession } from './log-session.js'

/** What `LogEntering` works with. */
export interface LogEnteringParts {
  readonly session: LogSession
  readonly identity: LogPrincipalIdentity
  readonly options: Pick<OpenLogApplicationOptions, 'onPictures'>
  readonly boot: Pick<LogBoot, 'keepBoxless_' | 'needed_' | 'once_' | 'take_'>
  readonly hosts: Pick<LogHostDesk, 'atSome_' | 'clearShutOut_'>
  readonly rights: Pick<LogRights, 'authorityGenesis_' | 'can'>
  readonly starts: Pick<LogCheckpointStarts, 'trust_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly sync: Pick<LogSync, 'noteError_' | 'readOn_' | 'sync'>
}

/** How this device comes in: a join, a sign-in as a guest, or a keyring. */
export class LogEntering {
  readonly #parts: LogEnteringParts
  readonly #session: LogSession

  constructor(parts: LogEnteringParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /**
   * Write as a guest of this sign-in (the host's attestation for this device's key and account,
   * as for `join`): later writes carry it while this device holds no write. `null`: write as anyone.
   */
  writeAsGuest(credential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null): void {
    if (credential?.displayName !== undefined && !validDisplayName(credential.displayName)) {
      throw Object.assign(new Error('DISPLAY_NAME_INVALID'), { code: 'DISPLAY_NAME_INVALID' })
    }
    this.#session.setGuestCredential(credential)
    this.#guestCredential = credential
  }

  #guestCredential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null = null

  #openJoin: Promise<void> | undefined

  /**
   * On a page open to this device (a power for `@anyone`, or for a group that the sign-in fills that it
   * writes under, gives it `write` on the page), its first write joins the page: the write is a
   * member's at once (replicas judge it so from the powers), and the join goes out beside it, never
   * ahead of it, so the device is listed with its keys from then on. No approval, no wait.
   */
  joinOpenPage_(): void {
    const at = this.#session.authority?.latest()
    if (this.#openJoin !== undefined || at === undefined) return
    const cred = this.#guestCredential
    if (!pageOpensTo(this.#parts.rights.authorityGenesis_, at.registers, this.#parts.identity.id, cred?.accountId ?? null)) return
    const name = cred?.displayName !== undefined ? { displayName: cred.displayName } : {}
    this.#openJoin = this.join(cred !== null && !pageOpensTo(this.#parts.rights.authorityGenesis_, at.registers, this.#parts.identity.id, null)
      ? { accountId: cred.accountId, attestation: cred.attestation, ...name }
      : { open: true, ...name })
      .catch(() => undefined)
      .finally(() => { this.#openJoin = undefined })
  }

  /** The join a first write on an open page started, if one is under way (tests and shutdown await it). */
  get joining(): Promise<void> | undefined {
    return this.#openJoin
  }

  /**
   * Let this waiting device in with a keyring its person enrolled (a recovery code, `enrollKeyring`), which
   * signs the approval. Where a rule asks others too it signs a proposal, or says yes to the one there is, as its
   * person's vote: not `applied` while they have to confirm (`approvalByProposal`).
   */
  async approveJoinWith(keyring: LogPrincipalIdentity): Promise<{ readonly applied: boolean }> {
    const { applied, standing } = await this.#parts.hosts.atSome_(async () => (await this.#session.entrance()).approveJoinWith(keyring))
    this.#parts.hosts.clearShutOut_()
    await this.hear_(standing)
    return { applied }
  }

  /**
   * Why a waiting device is not in yet, where a rule asks several to let it in: the account it signed
   * in as, and how many have to confirm still. Null where an admitter alone may approve. A device outside a
   * private log knows it from `status.standing`.
   */
  approvalByProposal(principalHex: string = this.#parts.identity.id): ApprovalByProposal | null {
    const at = this.#session.authority?.latest()
    return at === undefined ? null : approvalByProposal(at.state, principalHex, this.#parts.identity.id)
  }

  /**
   * Take the group keys sealed to a keyring this device derived (`LogSession.adoptGroupKeys`), then
   * read on: a member with no other member online opens the page with them. Returns the keys gained.
   */
  async unlockWith(keyring: LogPrincipalIdentity): Promise<number> {
    await this.#parts.boot.once_()
    const gained = await this.#session.adoptGroupKeys(keyring)
    if (gained > 0) {
      this.#parts.boot.keepBoxless_()
      await this.#parts.sync.sync()
    }
    return gained
  }

  /**
   * Join the log as this device: with the host's sign-in attestation, an invitation's token, or as
   * anyone where the page is open. The log decides; on success the device syncs as a member (its wrap key published, so
   * an online admitter seals it the group keys).
   */
  async join(how: LogJoin): Promise<void> {
    let entered: string
    this.#joinsUnderWay++
    try {
      const { id, standing, lockboxes, boot } = await this.#parts.hosts.atSome_(async () => {
        const bootReq = this.#parts.boot.needed_
          ? await this.#session.prepareBootRequest({
              authenticated: true,
              ...(this.#parts.starts.trust_ === 'none'
                ? { checkpoints: false }
                : { pictures: this.#parts.options.onPictures !== undefined }),
            })
          : undefined
        return (await this.#session.entrance()).join(how, this.#session.seatSecrets, bootReq)
      })
      if (boot !== undefined) this.#parts.boot.take_(boot)
      // The sync brings the rights; keys the service sealed in its answer wait for them
      await this.#session.ingestPeerLockboxes(lockboxes)
      this.#session.takeStanding(standing)
      this.#parts.hosts.clearShutOut_()
      entered = id
    } finally { this.#joinsUnderWay-- }
    await this.hear_(undefined, () => this.#session.authority?.has(entered) === true)
  }

  /** After a step on the way in: read on where the log is open to this device now, or show that it waits. `has`: whether what was read has the step. */
  async hear_(standing?: LogStanding, has: () => boolean = () => this.#parts.rights.can('read')): Promise<void> {
    if (standing !== undefined) this.#session.takeStanding(standing)
    if (this.#session.outside === null) await this.#parts.sync.readOn_(has)
    else { this.#parts.sync.noteError_(null); this.#parts.status.emit_() }
  }

  /** Joins in flight (`join`): a sync meanwhile leaves the keys to the join's answer. */
  #joinsUnderWay = 0
  get joinsUnderWay_() { return this.#joinsUnderWay }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogEnteringCalls = Pick<LogEntering, 'writeAsGuest' | 'joining' | 'approveJoinWith' | 'approvalByProposal' | 'unlockWith' | 'join'>
