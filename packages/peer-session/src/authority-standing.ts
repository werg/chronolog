/**
 * What a log says to a key about itself (docs/AUTHORITY_MODEL.md). Where nothing of a log is public, its rights
 * are open to whoever reads it, and this is all anybody else hears: whether the key is on the page, waits or was
 * removed, what it may do, and what it needs for a step it has begun. Never another member, nor how many there are.
 */
import { approvalByProposal } from './approval-by-proposal.js'
import { accountSubject, ANYONE, PAGE, setOf, SIGNED_IN, type PowerRow, type Signers, type SignersAsk } from '@chronolog/authority'
import type { PrincipalId } from '@chronolog/canonical'
import { subjectsOf, authorityStateOf } from './authority-rights.js'
import { takenOver, type TakenOver } from './device-confirm.js'
import { workerOf } from './authority-members.js'
import { capable, groupAdmits } from './authority-asked.js'
import { deviceSubjectOf } from './authority-values.js'
import { isBannedSigner } from './authority-credentials.js'
import { recoveryShareCount, type AgentRegister, type AuthorityRegisters, type RecoveryExchange } from './authority-registers.js'
import type { AuthorityGenesis, SealedRecoveryShare } from './authority-statements.js'

export interface LogStanding {
  /** Whether it may read the log. */
  readonly reads: boolean
  /** Whether it asked to join, and somebody has to let it in. */
  readonly waits: boolean
  readonly removed: boolean
  readonly banned: boolean
  /** The account the log has for it. */
  readonly accountId: string | null
  /** Of an agent's key, and of one that a loan made: who answers for it (null: nobody, and it rests) and the page it is for. Null for a device of somebody's. */
  readonly worksFor: Pick<AgentRegister, 'person' | 'page'> | null
  /** What it, its account or a set they are in was given or lent. Who lent isn't said, and a loan stands here also where nobody has it to lend any more. */
  readonly powers: readonly Omit<PowerRow, 'made' | 'lender'>[]
  /** The current epoch of each key group it holds. */
  readonly epochs: Readonly<Record<string, string>>
  /** While it waits and takes the agreement of several to come in: the proposal for it, and how many have to agree still. */
  readonly approval: { readonly proposalId: string | null; readonly endorsements: number; readonly threshold: number | null; readonly missing: number | null } | null
  /** Its own request for recovery, and the shares its guardians sealed to it. */
  readonly recovery: StandingRecovery | null
  /** As a guardian: its share, and the devices that ask. */
  readonly guards: StandingGuard | null
  /** As a key that changes who signs for the log (`signers.ts` of `@chronolog/authority`): who does now, and the changes asked for. */
  readonly signing: { readonly signers: Signers; readonly asks: ReadonlyMap<string, SignersAsk> } | null
  /** Where a device that has nothing but a sign-in put this one out, which it can take back. */
  readonly takenOver: readonly TakenOver[]
  /** As in `PullAfterResponse`: this device may be one that the copy given back doesn't know yet. */
  readonly restored?: string
}

export interface StandingRecovery {
  readonly keyringHex: string
  readonly threshold: number
  readonly readyAtMs: number
  /** The author time of the last entry that this rests on: what is said to it is dated later. */
  readonly afterMs: number
  readonly shares: readonly { readonly shareIndex: number; readonly shareCommitment: string; readonly sealed: SealedRecoveryShare }[]
  /** The guardians that answered with a value for the number both compare, and whether this device has opened its own to them. */
  readonly numbers: readonly { readonly principalHex: PrincipalId; readonly shareIndex: number; readonly label?: string; readonly valueHex: string; readonly opened: boolean; readonly shared: boolean }[]
}

export interface StandingGuard {
  readonly keyringHex: string
  readonly shareIndex: number
  readonly sealedShare: SealedRecoveryShare
  readonly requests: readonly {
    readonly principalHex: PrincipalId
    readonly wrapKeyHex: string
    readonly label?: string
    readonly requestedAtMs: number
    readonly readyAtMs: number
    readonly afterMs: number // as in `StandingRecovery`
    /** Whether this guardian answered it, and how many did, of how many. */
    readonly answered: boolean
    /** The device's commitment for this guardian, what this guardian answered to it, and what the device then opened. */
    readonly commitmentHex: string
    readonly number: RecoveryExchange | null
    readonly shares: number
    readonly threshold: number
  }[]
}

/** The request for recovery `who` made, with the shares guardians sealed to it. */
export function recoveryOf(regs: AuthorityRegisters, who: PrincipalId): StandingRecovery | null {
  const g = regs.guardians, asked = regs.recoveryRequests.get(who)
  return g === null || asked === undefined ? null : {
    keyringHex: g.keyringHex, threshold: g.threshold, readyAtMs: asked.requestedAtMs + g.delayMs, afterMs: regs.timeMs,
    shares: g.guardians.flatMap(({ principalHex, shareIndex, shareCommitment }) => {
      const sealed = Object.hasOwn(asked.shares, principalHex) ? asked.shares[principalHex] : undefined
      return sealed === undefined ? [] : [{ shareIndex, shareCommitment, sealed }]
    }),
    numbers: g.guardians.flatMap(({ principalHex, shareIndex, label }) => {
      const number = Object.hasOwn(asked.numbers, principalHex) ? asked.numbers[principalHex] : undefined
      return number === undefined ? [] : [{
        principalHex: principalHex as PrincipalId, shareIndex, ...(label !== undefined ? { label } : {}), valueHex: number.answerHex, opened: number.openingHex !== undefined, shared: Object.hasOwn(asked.shares, principalHex),
      }]
    }),
  }
}

/** What the log holds of `who`, as told to `who` alone. */
export function standingOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, who: PrincipalId, nowMs: number): LogStanding {
  const state = authorityStateOf(genesis, regs), device = deviceSubjectOf(who), mine = new Set(subjectsOf(state, device, nowMs)), waits = regs.joinRequests.get(who)
  mine.delete(ANYONE)
  // What whoever signs in has is nothing of theirs
  for (const group of [...mine]) { const filled = regs.fills.get(group)?.filled; if (filled !== undefined && setOf(filled) === SIGNED_IN) mine.delete(group) }
  const approval = approvalByProposal(state, who), g = regs.guardians, guard = g?.guardians.find(x => x.principalHex === who)
  const accountId = regs.accountOf(who) ?? waits?.accountId ?? null, worker = workerOf(regs, who)
  return {
    reads: capable(genesis, regs, who, 'read', PAGE, nowMs),
    waits: waits !== undefined,
    removed: regs.revoked.has(who),
    banned: isBannedSigner(regs, who) || (accountId !== null && regs.banned.has(accountSubject(accountId))),
    accountId,
    worksFor: worker === undefined ? null : { person: worker.person, ...(worker.page !== undefined ? { page: worker.page } : {}) },
    powers: [...mine].flatMap(set => regs.powersOf(set)).map(({ made: _, lender: __, ...power }) => power),
    epochs: Object.fromEntries([...regs.groups].filter(([group]) => groupAdmits(genesis, regs, group, who, nowMs))
      .map(([group, { currentEpoch }]) => [group, currentEpoch])),
    approval: approval && { proposalId: approval.proposalId, endorsements: approval.endorsements, threshold: approval.threshold, missing: approval.missing },
    recovery: recoveryOf(regs, who),
    guards: g === null || guard === undefined ? null : {
      keyringHex: g.keyringHex, shareIndex: guard.shareIndex, sealedShare: guard.sealedShare,
      requests: [...regs.recoveryRequests].map(([principalHex, r]) => ({
        principalHex, wrapKeyHex: r.wrapKeyHex, ...(r.label !== undefined ? { label: r.label } : {}), requestedAtMs: r.requestedAtMs, readyAtMs: r.requestedAtMs + g.delayMs, afterMs: regs.timeMs,
        answered: Object.hasOwn(r.shares, who), commitmentHex: r.commitments[guard.shareIndex - 1]!, number: (Object.hasOwn(r.numbers, who) ? r.numbers[who] : undefined) ?? null, shares: recoveryShareCount(g, r), threshold: g.threshold,
      })).sort((a, b) => a.requestedAtMs - b.requestedAtMs || (a.principalHex < b.principalHex ? -1 : 1)),
    },
    signing: Object.hasOwn(regs.signers.devices, who) || Object.hasOwn(regs.signers.proofs, who) || Object.hasOwn(regs.signers.helpers?.weights ?? {}, who)
      ? { signers: regs.signers, asks: regs.signersAsks } : null,
    takenOver: takenOver(regs, who).filter(t => t.out.includes(who)),
  }
}
