/** Which of a person's devices are theirs by more than a sign-in, and what is left to say (docs/AUTHORITY_MODEL.md §2.15). */
import type { SignerChange } from '@chronolog/authority'
import type { PrincipalId, StepName } from '@chronolog/canonical'
import type { AuthorityRegisters } from './authority-registers.js'

/** What a device that only signed in needs, until it may do all that its person may. */
export interface ConfirmNeeds {
  /**
   * What says that it is theirs, any one of them: their passkey or recovery code, another device of theirs, somebody who may let people in here, or
   * the days, after which nobody has said no.
   */
  readonly by: readonly ('passkey' | 'code' | 'device' | 'administrator' | 'days')[]
  /** From when the days do it, where it asked for that (ms). */
  readonly waitsUntilMs?: number
}

/** A device that took a page over by its person's sign-in alone. Until one of the keys from before says yes to it, any of them can take the page back. */
export interface TakenOver {
  readonly device: PrincipalId
  readonly atMs: number
  /** The devices it put out, since its person lost them. Each can still take the page back, and nothing else. */
  readonly out: readonly PrincipalId[]
  /** What takes the page back, if this key was there before (`takeBack`); null: it can't. */
  readonly back: { readonly changes: readonly SignerChange[]; readonly step: StepName } | null
}

/** Where a sign-in alone took the page over and nobody from before has said yes to it, the first one first; `me` asks. */
export function takenOver(regs: AuthorityRegisters, me: PrincipalId): TakenOver[] {
  return [...regs.takeovers].sort(([a], [b]) => Number(a) - Number(b)).map(([step, { device, atMs, out, older }]) => {
    const before = regs.signersBefore.get(step)?.signers
    return {
      device, atMs, out,
      back: before === undefined || !older.includes(me) ? null : { changes: [{ by: before.by, waitMs: before.waitMs }], step: { number: before.step.number, hash: before.step.hash } },
    }
  })
}
