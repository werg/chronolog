import type { GuestLimits } from './allowance.js'
import type { LogEntry } from './log-entry.js'

/** Who may do what, and where, at one moment of the log. `at` is a target: `topic:<name>`, `branch:<name>`, `keys:<group>` or `page`. */
export interface WhoMay {
  /** Null: the log knows no such word. */
  readonly can: (who: string, word: string, at: string) => boolean | null
  /** All words of somebody there, sorted. */
  readonly words: (who: string, at: string) => readonly string[]
  /** Everybody with the word there, by principal id, sorted. */
  readonly holders: (word: string, at: string) => readonly string[]
  readonly inCircle: (who: string, circle: string) => boolean
}

/** What somebody lacked. */
export interface Lacks {
  readonly word: string
  /** A target, as in `WhoMay`. */
  readonly at: string
  /** Whose right it is, where that isn't the entry's author. */
  readonly who?: string
  /** The topic whose program asked for it. Absent: the log itself did. */
  readonly by?: string
}
/** Why something is refused for want of a right: `AUTHORITY_ASK:<word>@<place>`. Only the host makes it, so it is always true. */
export const AUTHORITY_ASK = 'AUTHORITY_ASK'
export const askReason = ({ word, at }: Lacks): string => `${AUTHORITY_ASK}:${word}@${at}`
/** The word and the place in a reason, where only that was kept (an entry history). No word has an `@`. */
export function lacksIn(reason: string): Pick<Lacks, 'word' | 'at'> | null {
  const found = /^AUTHORITY_ASK:([^@\s]+)@(\S.*)$/u.exec(reason)
  return found === null ? null : { word: found[1]!, at: found[2]! }
}

/** An open vote on a proposal of the log, as its programs are told (`ReducerTx.ballot` of `@chronolog/materializer`). */
export interface Ballot {
  readonly vote: string
  /** The place of the rule that counts it. */
  readonly at: string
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
  /** The page is open to this key, which hasn't joined: its write joins it, so it writes as a member and never as a guest. */
  readonly joins?: true
  /** Of a key that hasn't joined: what it may do by the sign-in its entry carries. The registers don't know it. */
  readonly may?: Pick<WhoMay, 'can' | 'words'>
  /** Its account is an agent's. */
  readonly agent?: true
  /** More than a sign-in says whose the key is. */
  readonly confirmed?: true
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
export interface LogRules extends WhoMay {
  /** This device hasn't read the log's rules yet: a name that nothing is bound to here may be a topic. */
  readonly unread?: true
  /** As what the author of `entry` writes `topic`, or null: they may not. Every device asks for itself, since whoever orders entries can't read a private one's author. */
  admit(entry: LogEntry, topic: string): Standing | null
  /** Who the author of `entry` is, as a member or by the sign-in that the entry carries, without the question whether they may write. */
  standsAs(entry: LogEntry): Pick<Standing, 'account' | 'may' | 'agent' | 'confirmed'>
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
  /** Whether `program` is shown to keep `law` at the place of `topic`, and not convicted since: how, and since when. */
  lawShown?(program: string, law: string, topic: string): LawStands | null
  /** Whether `topic` is held to a law that isn't shown of the program with this hash, or of which that was convicted. Then the program doesn't answer. */
  unshown?(topic: string, programHash: string): boolean
}
