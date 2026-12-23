/**
 * Who signs for a log, as rows of the authority's state (docs/AUTHORITY_MODEL.md §12). One list for each purpose:
 *
 *     roots       the roots of the log's state, and with them the views it exports
 *     closings    what closes a time
 *     list        Home's list of its owners' keys, any one of them signs. It says nothing of roots or closings:
 *                 a recovery key kept with the account signs here, so that whoever lost all devices is known to other pages at once
 *
 * `roots:<domain>` and `closings:<domain>` where a domain's record names signers of its own.
 *
 *     signers/<purpose>                  `SignersRow`
 *     signers/<purpose>/ended/<key>      `{ domain: id of the last vote that counts, or null }`, for each key that left the list
 *     signers/<purpose>/waiting/<fact>   `WaitingChange`, for each change that was announced and is not in force yet
 *
 * The first list is the one the log began with, and only a step makes another. Whoever loses a right in the
 * authority stays on the list until a step takes them off: else one admin would decide who has more than half
 * of it. The fold judges no votes, since those are not in the authority's log: the checker of a step
 * does (docs/FINALITY.md). No row changes by time alone.
 * A key stands here by its id, 64 hex digits; whoever signs sends the key itself along.
 */

/** One key of a list. */
export interface Signer {
  /** What it counts for, 1 unless the log weighs its signers. */
  readonly weight: number
  /** The end of its right in minutes, `NO_END` for none. */
  readonly until: number
  /** The date (ms) and the id of the fact that let it in; for the first list, when the log began and zeros. */
  readonly since: number
  readonly by: Uint8Array
  /** A service. It votes on results, but is never part of an owner's more than half: else a stolen laptop and the service were that. */
  readonly service: boolean
}

/** What the log says of going on without some of its signers. Every field is written; the library fills in the usual ones. */
export interface WithoutSigners {
  /**
   * Who counts the days of what waits: the key (`pid:`) of the service, or of somebody in a group that has no owner.
   * Never an account, whose own keys these are. Null: nobody does, and one key alone changes nothing.
   */
  readonly by: string | null
  /** The account (`acct:`) whose passkey and recovery code count; null: there are none. */
  readonly owner: string | null
  /** With how many left nothing final becomes open again. */
  readonly least: number
  /** What an entry gets on equal votes. */
  readonly tie: 'in' | 'out'
  /** How long a change by one key alone waits, and how long a device still goes over to a stronger one (ms). Changed by a step like the rest, which itself goes by the number before it. */
  readonly waitMs: number
}

/** A change of the list that came into force: how many there were, and the hash over it and the one before. Zeros at the start. */
export interface SignersStep {
  readonly number: number
  readonly hash: Uint8Array
  /** The keys behind it, by which it stands against another step after the same list (`goesOver`). */
  readonly keys: OwnerKeys
}

export interface SignersRow {
  /** The last step. A signature for the next one covers the change and this. */
  readonly step: SignersStep
  /** The settlement rules the list goes by. */
  readonly rules: string
  /** The weight that a signature of the list takes. At least as much of it has no end. */
  readonly need: number
  readonly signers: Readonly<Record<string, Signer>>
  /** The weight of signers that may lie, and how far ahead of a closing a signer may jump (ms); null where the log says nothing of it. */
  readonly liars: number | null
  readonly spanMs: number | null
  readonly without: WithoutSigners
}

export type SignerChange =
  | { readonly remove: readonly string[] }
  | { readonly admit: string }
  /** What the log says of going on without some signers. */
  | { readonly without: WithoutSigners }
  /** New proofs for an account. They end all it had. */
  | { readonly proofs: readonly string[] }
  /** Another service (`with` null: none). */
  | { readonly service: string; readonly with: string | null }
  /**
   * Who orders these domains from now on: the whole new finality of each, in canonical bytes. One step so
   * replaces several lost members of a committee, makes one of a single orderer, or takes a stolen key out
   * of all its domains. A key that orders is in no list, only here; a new one never ordered here and never was a device.
   */
  | { readonly orders: Readonly<Record<string, Uint8Array>> }

/**
 * The keys of an owner that stand behind a change: the passkey, the recovery code, and more than half of the
 * weight of the signers on the list, lost ones included and services left out. Whoever changes who orders needs those of the closings
 * of every domain it changes.
 */
export interface OwnerKeys {
  readonly passkey: boolean
  readonly code: boolean
  readonly half: boolean
}

/** A change that was announced. Changes wait side by side; none stops or restarts another. */
export interface WaitingChange {
  readonly change: SignerChange
  /**
   * The step it was announced after. Others may come before it is carried out, and it still counts: else
   * whoever lets in one more device would end every change that waits.
   */
  readonly before: SignersStep
  readonly keys: OwnerKeys
  /** The date of the announcement (ms). */
  readonly at: number
  /** The fact that carried it out. */
  readonly done: Uint8Array | null
}

/**
 * The word of whoever counts the days, signed at their end: they had this announcement from `from` to `to`, nobody
 * stopped it, and of all that waited after this list it is the only one they sign.
 */
export interface Waited {
  readonly from: number
  readonly to: number
}

/** The keys that count: an account's only where the log names it. */
const counted = (keys: OwnerKeys, without: WithoutSigners): OwnerKeys => (without.owner === null ? { passkey: false, code: false, half: keys.half } : keys)
const howMany = ({ passkey, code, half }: OwnerKeys): number => Number(passkey) + Number(code) + Number(half)

/**
 * From when a change may be carried out, or null if it can't be, or not yet. What the owner's keys can
 * do is said in these three functions and nowhere else.
 *
 * Any two act at once. One alone waits, since it may be stolen, and the days are the service's to count: a
 * date of its author's own may be false, and an announcement that was kept back is one nobody could stop.
 */
export function signerChange(keys: OwnerKeys, at: number, waited: Waited | null, without: WithoutSigners): number | null {
  const n = howMany(counted(keys, without))
  if (n >= 2) return at
  return n === 1 && without.by !== null && waited !== null && waited.to - waited.from >= without.waitMs ? waited.to : null
}

/** Whether somebody may stop what waits: with any of the keys, from a device that is on the list. */
export const mayStop = (by: OwnerKeys & { readonly signer: boolean }, without: WithoutSigners): boolean => by.signer && howMany(counted(by, without)) > 0

/**
 * Of two steps after the same list, whether a device that has held `held` for `heldMs` goes over to `other`: to the one with more
 * keys, and to passkey and code rather than one of them with votes. Between equals each keeps what it holds, and after the days
 * that one key alone waits nobody goes back. They are those of the list `before` both: a step that sets another number could
 * otherwise make itself one that nobody goes back over.
 */
export function goesOver(held: OwnerKeys, heldMs: number, other: OwnerKeys, before: Pick<SignersRow, 'without'>): boolean {
  const strength = (keys: OwnerKeys): number => { const k = counted(keys, before.without); return 2 * howMany(k) + Number(k.passkey && k.code) }
  return heldMs <= before.without.waitMs && strength(other) > strength(held)
}

/** What a log says of going on without signers unless its owners say something else. */
export const usualWithout = (by: string | null, owner: string | null, signers: number, need: number): WithoutSigners =>
  ({ by, owner, least: signers === 2 ? 1 : need, tie: 'in', waitMs: 7 * 24 * 60 * 60 * 1000 })
/** Above so many signers a log always needs its full number. */
export const MAX_WITHOUT = 16
