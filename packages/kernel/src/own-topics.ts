import type { DomainProgram } from './domain-fold.js'
import type { LogRules } from './log-rules.js'

/**
 * The command that gives a topic a reducer of its own, replaces that, seals it or hands the topic on (docs/TOPIC_TREE.md). The fold
 * carries it out: no program sees it. It is an ordinary command of the topic's domain, so topics are introduced side by side.
 */
export const SET_REDUCER = 'setReducer'

/** What stands beside a topic that somebody introduced: its reducer, and whose it is. */
export interface OwnTopic {
  readonly programHash: string
  /** The program as its introducer named it, for whoever has to load it: plain data. */
  readonly program: unknown
  /** Who may change it, and introduce topics below it: a subject of the log's authority. */
  readonly owner: string
  /** The key it was introduced with, where that key is not fully its person's: it may change this one as they may. */
  readonly with: string | null
  /** 0 at first, one more for each change of the reducer. */
  readonly revision: number
  /** Nobody changes its reducer any more. */
  readonly sealed: boolean
  /** Who may introduce topics right below it: its owner alone, or whoever may write there. */
  readonly below: 'owner' | 'writers'
}

/** One `setReducer`, and all that a decision about it may depend on. */
export interface ReducerAsked {
  readonly topic: string
  readonly domain: string
  readonly input: unknown
  readonly author: string
  readonly account: string | null
  readonly rules: LogRules
  /** Whether the topic is there, and what stands beside it. */
  readonly there: boolean
  readonly has: (topic: string) => boolean
  readonly was: OwnTopic | undefined
  /** Whether a topic, or a family of them, stands below the name. */
  readonly over: boolean
  /** The nearest topic above it that somebody introduced. */
  readonly above: OwnTopic | undefined
}

export type ReducerDecision = { readonly own: OwnTopic; readonly state?: unknown } | { readonly refused: string }

export interface TopicIntroducer {
  /** What `asked` comes to. A new topic begins with `state`. */
  decide(asked: ReducerAsked): ReducerDecision | Promise<ReducerDecision>
  /** The program that an introduced topic runs. */
  program(own: OwnTopic, domain: string): DomainProgram | Promise<DomainProgram>
}

/** The names above `topic`, the nearest first: `a/b` and `a` for `a/b/c`. */
export function* namesAbove(topic: string): Generator<string, undefined> {
  for (let end = topic.lastIndexOf('/'); end > 0; end = topic.lastIndexOf('/', end - 1)) yield topic.slice(0, end)
}
