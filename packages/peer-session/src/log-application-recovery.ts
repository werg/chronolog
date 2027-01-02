import { oldestFirst, recoveryShareCount } from './authority-registers.js'
import { pageRoleOf } from './authority-asked.js'
import type { AuthorityAssertion, JoinAttestation } from './authority-statements.js'
import type { LogAuthorityWriter } from './log-application-authority.js'
import type { LogBoot } from './log-application-boot.js'
import type { LogEntering } from './log-application-entering.js'
import type { LogHostDesk } from './log-application-hosts.js'
import type { LogRights } from './log-application-rights.js'
import type { LogProposalResult, LogRules } from './log-application-rules.js'
import type { LogSync } from './log-application-sync.js'
import type { RecoveryNumber, RecoveryNumbers } from './log-recovery.js'
import type { DomainLogGenesis, LogPrincipalIdentity, LogSession } from './log-session.js'
import type { RecoveryGuardianSpec } from './recovery-shares.js'
import type { BytesStore } from '@chronolog/records'

/** The log's recovery guardians as `LogApplicationSession.guardians` shows them (no sealed shares). */
export interface LogGuardians {
  readonly threshold: number
  /** The recovery keyring (a reader member holding the keys a recovered device adopts). */
  readonly keyringHex: string
  readonly delayMs: number
  /** The account a recovered device joins (the setter's): it holds what the account holds. */
  readonly accountId?: string
  /** The key-only setter whose grants a recovered device takes (no account). */
  readonly principalHex?: string
  readonly setAtMs: number
  readonly guardians: readonly { readonly principalHex: string; readonly shareIndex: number; readonly label?: string }[]
}

/** Who sets guardians, and how (`LogApplicationSession.setGuardians`). */
export interface LogGuardiansSetup {
  /** Each guardian's ML-DSA-65 key and ML-KEM-768 public key; guardians need not be members. */
  readonly guardians: readonly RecoveryGuardianSpec[]
  /** How many guardians must answer (1..guardians). */
  readonly threshold: number
  /** How long guardians wait after a request before answering (default `DEFAULT_RECOVERY_DELAY_MS`). */
  readonly delayMs?: number
  /** Where others have to agree: when the proposal lapses. */
  readonly expiresAtMs?: number
}

/** A pending recovery request, as live devices and guardians see it. */
export interface LogRecoveryRequest {
  readonly principalHex: string
  readonly label?: string
  readonly requestedAtMs: number
  /** Authority time from which guardians may answer it. */
  readonly readyAtMs: number
  /** Listed guardians that answered, of `threshold`. */
  readonly shares: number
  readonly threshold: number
}

/** The default wait between a recovery request and the guardians' answers: a day for the account's devices to cancel it. */
export const DEFAULT_RECOVERY_DELAY_MS = 24 * 60 * 60 * 1000

/** What `LogRecoveryDesk` works with. */
export interface LogRecoveryDeskParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly authority: Pick<LogAuthorityWriter, 'say_'>
  readonly boot: Pick<LogBoot, 'once_'>
  readonly entering: Pick<LogEntering, 'hear_'>
  readonly hosts: Pick<LogHostDesk, 'atSome_'>
  readonly rights: Pick<LogRights, 'authorityGenesis_'>
  readonly rules: Pick<LogRules, 'say_'>
  readonly sync: Pick<LogSync, 'sync'>
}

/** Guardian recovery ("trusted contacts"; see `LogGuardiansConfig`). */
export class LogRecoveryDesk {
  readonly #parts: LogRecoveryDeskParts
  readonly #session: LogSession

  constructor(parts: LogRecoveryDeskParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** The log's recovery guardians (null: none). */
  get guardians(): LogGuardians | null {
    const g = this.#session.authority?.latest().registers.guardians ?? null
    if (g === null) return null
    return {
      threshold: g.threshold, keyringHex: g.keyringHex, delayMs: g.delayMs,
      ...(g.accountId !== undefined ? { accountId: g.accountId } : {}),
      ...(g.principalHex !== undefined ? { principalHex: g.principalHex } : {}), setAtMs: g.setAtMs,
      guardians: g.guardians.map(x => ({ principalHex: x.principalHex, shareIndex: x.shareIndex, ...(x.label !== undefined ? { label: x.label } : {}) })),
    }
  }

  /**
   * Name the guardians who can together recover this device's identity onto a new device (its
   * account, which then holds what the account holds; a key without one hands its grants on),
   * replacing any earlier set (whose keyring is removed and whose key groups rotate), or clear them
   * (`null`). Needs `govern`; where a rule asks others it is proposed (resolves the proposal).
   * A fresh recovery secret derives a keyring member that is sealed every epoch's keys from now on;
   * each guardian gets one Shamir share of the secret, sealed to its wrap key.
   */
  async setGuardians(setup: LogGuardiansSetup | null): Promise<LogProposalResult | null> {
    let assertion: AuthorityAssertion
    if (setup === null) {
      assertion = { relation: 'guardians', guardians: null }
    } else {
      const { createGuardians } = await import('./recovery-shares.js')
      assertion = { relation: 'guardians', guardians: await createGuardians({ logId: this.#parts.genesis.logId, guardians: setup.guardians, threshold: setup.threshold, delayMs: setup.delayMs ?? DEFAULT_RECOVERY_DELAY_MS }) }
    }
    // The replaced keyring held the current keys: `LogRules.say_` rotates them, and the new one gets every epoch's keys
    return this.#parts.rules.say_([assertion], setup?.expiresAtMs !== undefined ? { expiresAtMs: setup.expiresAtMs } : {})
  }

  /** Pending recovery requests, oldest first: a live device of the account sees them and can cancel one. */
  recoveryRequests(): readonly LogRecoveryRequest[] {
    const regs = this.#session.authority?.latest().registers
    const g = regs?.guardians ?? null
    if (regs === undefined || g === null) return []
    return oldestFirst(regs.recoveryRequests, r => r.requestedAtMs).map(([principalHex, r]) => ({
      principalHex, ...(r.label !== undefined ? { label: r.label } : {}), requestedAtMs: r.requestedAtMs,
      readyAtMs: r.requestedAtMs + g.delayMs, shares: recoveryShareCount(g, r), threshold: g.threshold,
    }))
  }

  /** This device's side of the numbers it compares with the guardians (`RecoveryNumbers`). */
  async #ownNumbers(): Promise<RecoveryNumbers> { return new (await import('./log-recovery.js')).RecoveryNumbers({ store: this.#parts.store, logId: this.#parts.genesis.logId, identity: this.#session.identity }) }

  /** Ask the log's guardians to recover its recovery role onto this device (`LogEntrance.requestRecovery`). */
  async requestRecovery(options: { readonly label?: string; readonly attestation?: JoinAttestation } = {}): Promise<{ readonly code: string; readonly readyAtMs: number }> {
    const { standing, ...res } = await this.#parts.hosts.atSome_(async () => (await this.#session.entrance()).requestRecovery({ ...options, numbers: await this.#ownNumbers() }))
    await this.#parts.entering.hear_(standing)
    return res
  }

  /** The four digits each guardian that has begun to answer compares with this device (`LogEntrance.recoveryNumbers`). Ask again while the request is shown. */
  async recoveryNumbers(): Promise<readonly RecoveryNumber[]> { return this.#parts.hosts.atSome_(async () => (await this.#session.entrance()).recoveryNumbers(await this.#ownNumbers())) }

  /** Cancel a pending recovery request (an admitter, a device of the recovered account, or the requesting device). */
  async cancelRecovery(requestDeviceHex: string): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'cancel_recovery', principalHex: requestDeviceHex }])
  }

  /**
   * On the requesting device, once at least the threshold of guardians answered: take the guarded
   * identity (`LogEntrance.completeRecovery`), then every key sealed to the keyring its shares derive. No other
   * member needs to be online. `role`: the page role the device holds now (`pageRoleOf`).
   * Optional `onKeyring` runs in-memory after keys are adopted and synced, before the keyring is wiped.
   */
  async completeRecovery(options?: { readonly onKeyring?: (keyring: LogPrincipalIdentity) => Promise<void> | void }): Promise<{ readonly role: string | null; readonly keys: number }> {
    const keyring = await this.#parts.hosts.atSome_(async () => (await this.#session.entrance()).completeRecovery())
    try {
      await this.#parts.boot.once_()
      const keys = await this.#session.adoptGroupKeys(keyring)
      await this.#parts.sync.sync()
      if (options?.onKeyring) await options.onKeyring(keyring)
      return { role: pageRoleOf(this.#parts.rights.authorityGenesis_, this.#session.authority!.latest().registers, this.#parts.identity.id), keys }
    } finally {
      keyring.signingSeed.fill(0)
      keyring.wrapSecretKey.fill(0)
    }
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogRecoveryDeskCalls = Pick<LogRecoveryDesk, 'guardians' | 'setGuardians' | 'recoveryRequests' | 'requestRecovery' | 'recoveryNumbers' | 'cancelRecovery' | 'completeRecovery'>
