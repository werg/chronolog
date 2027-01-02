import type { GuestLimits } from './allowance.js'
import type { LogEntry } from './log-entry.js'

/**
 * Who may do what, and where, at one moment of the log. `at` is a target: `topic:<name>`, `branch:<name>`, `keys:<group>` or `page`. `reads`: the kinds of narrowings that whoever
 * asks reads, and holds what is done to (`only` of a power, docs/POWERS.md §2). What is narrowed by any other counts for nothing, and without `reads` all that is narrowed.
 */
export interface WhoMay {
  /** Null: the log knows no such word. */
  readonly can: (who: string, word: string, at: string, reads?: readonly string[]) => boolean | null
  /** All words of somebody there, sorted. */
  readonly words: (who: string, at: string) => readonly string[]
  /** Everybody with the word there, by principal id, sorted. */
  readonly holders: (word: string, at: string) => readonly string[]
  readonly inCircle: (who: string, circle: string) => boolean
  /** By which power somebody has the word there, the first of several as rights are used (docs/POWERS.md §4.2), or null: they don't have it. */
  readonly via: (who: string, word: string, at: string, reads?: readonly string[]) => ByPower | null
  /** The narrowings of each line by which somebody has the word there: one that is empty is a line without any, and no line is no right. */
  readonly only: (who: string, word: string, at: string, reads: readonly string[]) => NarrowedLines
  /** Some power of the log is narrowed. Without it nobody has to find out what a program reads. */
  readonly narrowed?: boolean
}
/** As `OnlyLines` of `@chronolog/authority`: what is done has to be one of `any`, of each narrowing of one line. */
export type NarrowedLines = readonly (readonly { readonly of: string; readonly any: readonly string[] }[])[]
/** The power that somebody has a word by. */
export interface ByPower {
  /** Its id, in hex: the last one of its line. */
  readonly power: string
  /** Who is at the head of its line, as a subject (`acct:…`, or `pid:…` for a key without a person): whoever lent the first loan on it. Null: the power was given and not lent. */
  readonly head: string | null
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

/** Somebody who has not joined and may write here all the same: a power for `@anyone`, a group of whoever signs in or their key gives `write` on the topic. */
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
  /**
   * What the author may do, where that isn't what the log says of their key at large: one that hasn't joined has what the sign-in in its entry gives, and one
   * whose entry names the powers it goes by (the note `by`) has these and no others. So whoever folds the entry asks here about its author, and needs to know of neither.
   */
  readonly may?: Pick<WhoMay, 'can' | 'words' | 'via' | 'only'>
  /** Its account is an agent's. */
  readonly agent?: true
  /** Who answers for an agent, by account. Absent for everybody else, and for an agent that nobody answers for. */
  readonly answers?: string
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

/** Words that a program declares, by name, and what it says of each (`DeclaredWords` of `@chronolog/protocol`). */
export type ProgramWords = Readonly<Record<string, { readonly label?: string; readonly lend?: 'never' | 'once' }>>
/** What a binding says of the words of its program, and which program that is. */
export interface BoundWords {
  readonly programHash: string
  readonly words: ProgramWords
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
  standsAs(entry: LogEntry): Pick<Standing, 'account' | 'may' | 'agent' | 'answers' | 'confirmed'>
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
  /** What the binding of `topic`, or of the template it is made by, says of its program's words, which is what rights go by. Null: nothing is bound to it. */
  declares?(topic: string): BoundWords | null
  /** Whether `topic` is held to a law that isn't shown of the program with this hash, or of which that was convicted. Then the program doesn't answer. */
  unshown?(topic: string, programHash: string): boolean
}
