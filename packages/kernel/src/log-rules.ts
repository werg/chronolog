import type { GuestLimits } from './allowance.js'
import type { LogEntry } from './log-entry.js'

/** An open vote on a proposal of the log, as its programs are told (`ReducerTx.ballot` of `@chronolog/materializer`). */
export interface Ballot {
  readonly vote: string
  readonly kinds: readonly string[]
  readonly openedMs: number
  readonly expiresMs: number
  readonly people: number
  readonly voter: string | null
}

/** Somebody who has not joined and may write here all the same: a grant to `@anyone`, `@signed-in` or their key gives `write` on the topic. */
export interface GuestStanding {
  /** The account that its credential names, or null: anyone's write. */
  readonly account: string | null
  /** The name a signed-in guest writes under (`guest_name`); absent when it stays anonymous. */
  readonly displayName?: string
  /** How much guests may write in this domain. Without them its entry isn't counted. */
  readonly limits?: GuestLimits
}

/** As what somebody writes a topic (`LogRules.admit`). */
export interface Standing {
  /** The account they signed in as, as a member or with the entry itself. */
  readonly account?: string
  readonly guest?: GuestStanding
  /**
   * The page is open to this key, which hasn't joined: its write joins the page, so it writes as a member under its role and never as a guest, and
   * programs see the words that role gives it (`ctx.can`).
   */
  readonly joins?: readonly string[]
  /** Whether an approver of the log was asked about just what the entry says (docs/APPROVALS.md). Absent where nothing of the topic needs that. */
  readonly approved?: boolean
  /** The vote on a proposal of the log that the topic belongs to, and who the author is there. Absent: none that is open. */
  readonly ballot?: Ballot
}

/** What somebody may do with the reducers below a topic (docs/TOPIC_TREE.md). */
export interface Introducing {
  readonly holds: boolean
  /** Whether the log leaves that name free. */
  readonly free: boolean
  /** Whether they may replace anybody's (`bind`). */
  readonly binds: boolean
  /** Whom what they introduce belongs to. */
  readonly owner: string
  /** The key speaks for all of that person. */
  readonly trusted: boolean
  readonly key: string
}

/** How a program was shown to keep a law. */
export interface LawStands {
  readonly by: string
  readonly from: string | null
  readonly output: string | null
  readonly atMs: number
}

/** What the root of a log says where an entry is folded: as of its place in the log, for the domain that is folded. */
export interface LogRules {
  /** This device hasn't read the log's rules yet: a name that nothing is bound to here may be a topic. */
  readonly unread?: true
  /** As what the author of `entry` writes `topic`, or null: they may not. Every device asks for itself, since whoever orders entries can't read a private one's author. */
  admit(entry: LogEntry, topic: string): Standing | null
  /** The account the author of `entry` writes as, a member's or one they signed in as with the entry itself. */
  person(entry: LogEntry): string | null
  /** Whether somebody has a right on something, for programs that ask (`ctx.can`). */
  can(principalHex: string, action: string, resource: string): boolean
  /** Most fuel that one command on `topic` may take. */
  fuel(topic: string): number
  /** The domain that a name is in. What another domain has nothing here writes: it began since, or hadn't begun yet (docs/ONE_TREE.md). */
  domainOf?(name: string): string
  /**
   * Whether a binding or the genesis's settings name it exactly: then no template makes it, and nobody introduces it. With `binds` whether that holds for
   * who may bind it, too: the settings alone keep nobody from it who could.
   */
  reserved?(name: string, binds?: boolean): boolean
  /** What `author` may do with the reducer of `topic`. */
  introduces?(author: string, account: string | null, topic: string): Introducing
  /** The interpreter that the domain lists under this name. */
  interpreter?(name: string): string | null
  /** The rule by which the domain goes by another log under this name. Null: it doesn't. Undefined where nothing of the rules is known yet. */
  source?(name: string): unknown
  /** This log's own signers, for what a sibling domain shows (`of: ['self', domain]`). */
  signers?(): { readonly log: Uint8Array; readonly signers: unknown }
  /** Whether a STARK proof holds that the domain's registry lists a verifier for. */
  proven?(verifier: string, statement: Uint8Array, stark: Uint8Array): boolean | 'unlisted' | 'not-loaded'
  /** Whether `program` is shown to keep `law`, and not convicted since: how, and since when. */
  lawShown?(program: string, law: string): LawStands | null
  /** Whether `topic` is held to a law that isn't shown of the program with this hash, or of which that was convicted. Then the program doesn't answer. */
  unshown?(topic: string, programHash: string): boolean
  /** Each principal's words, as data for sandboxed programs. */
  words?(): Readonly<Record<string, readonly string[]>>
  /** The program capabilities that the log declares, sorted. */
  declared?(): readonly string[]
}
