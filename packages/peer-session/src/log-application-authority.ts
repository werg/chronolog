import type { AuthorityAssertion } from './authority-statements.js'
import { topicSettingsOf } from './domain-records.js'
import type { LogPeers } from './log-application-peers.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import type { LogOperation, LogTopicUpdate } from './log-application-write-types.js'
import type { LogWrites } from './log-application-writes.js'
import { onlyHere, ruleStatement } from './log-session-rules.js'
import type { TopicOptions } from './log-session-types.js'
import type { AuthorityFactResult, LogSession, RuleAsks, SetReducerParams, SubmitAuthorityOptions } from './log-session.js'
import type { OwnersKey } from './signer-steps.js'
import type { Lacks } from '@chronolog/kernel'

/** The rules of the log don't take a change of its authority. */
export class ChangeRefused extends Error {
  /** The right that its author lacks, where it is refused for that. `app.why(error)` says who could give it. */
  readonly lacks?: Pick<Lacks, 'word' | 'at'>
  constructor(readonly code: string, readonly reason: string, lacks?: Pick<Lacks, 'word' | 'at'>) {
    super(`${code}: ${reason}`)
    if (lacks !== undefined) this.lacks = lacks
  }
}

/** The same of an answer, with whose agreement it takes (`RuleAsksError`). */
function refusalOf(res: { readonly code: string; readonly reason?: unknown; readonly lacks?: Pick<Lacks, 'word' | 'at'> } & RuleAsks): ChangeRefused {
  const { rules, together, assertions } = res, err = new ChangeRefused(res.code, typeof res.reason === 'string' ? res.reason : '', res.lacks)
  return res.code !== 'AUTHORITY_RULE_ASKS' ? err : Object.assign(err, { rules: rules ?? [], assertions: assertions ?? [], ...(together === undefined ? {} : { together }) })
}

/** What begins a domain at a name: what it says, and where it has readers of its own, that whoever was given something above has it there only if they govern there (docs/POWERS.md §2). */
export const beginning = (topic: string, settings: TopicOptions): readonly AuthorityAssertion[] => [
  { relation: 'settings', topic, ...topicSettingsOf(topic, settings) },
  ...(settings.readers === undefined || settings.readers === 'public' ? [] : [ruleStatement(onlyHere(topic))]),
]

/** What `LogAuthorityWriter` works with. */
export interface LogAuthorityWriterParts {
  readonly session: LogSession
  readonly peers: Pick<LogPeers, 'pushLockboxes_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly sync: Pick<LogSync, 'kick_'>
  readonly writes: Pick<LogWrites, 'submit'>
}

/** How everything says something of the log's authority, and binds programs to topics. */
export class LogAuthorityWriter {
  readonly #parts: LogAuthorityWriterParts
  readonly #session: LogSession

  constructor(parts: LogAuthorityWriterParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** Say something of the authority. `insteadOf`: a change made here that came too late, which it says again. */
  async say_(assertions: readonly AuthorityAssertion[], options: Omit<SubmitAuthorityOptions, 'authorTimeMs'> = {}): Promise<{ readonly factId: string; readonly sent: boolean }> {
    const res = await this.#session.submitAuthority(assertions, options)
    if (!res.ok) throw refusalOf(res)
    // Linked members take their keys over the link, after the fact that commits them
    if (options.lockboxes !== undefined) this.#parts.peers.pushLockboxes_(options.lockboxes)
    // The service gave no answer: a sync hands it in like a write, and says it again to the links if it took too long meanwhile
    if (!res.sent) this.#parts.sync.kick_(0)
    this.#parts.status.emit_()
    return res
  }

  /** The same by another key: one this device holds, or a passkey in the approval window. */
  async sayAs_(author: OwnersKey, assertions: readonly AuthorityAssertion[]): Promise<AuthorityFactResult> {
    const res = await this.#session.submitAuthorityAs(author, assertions)
    if (res.ok && !res.sent) this.#parts.sync.kick_(0)
    return res
  }

  /**
   * Bind `topic` to a pinned module on-log (needs `bind`): a new topic starts from `initialState`. `topic` may be a list, whose topics are bound together, and `account/*` stands for
   * every topic of that name. A bound topic given no `initialState` (or its own) is upgraded through
   * `rebindTopic`: it keeps its state, nothing is submitted when it already runs the program, and a
   * rebind that lost a race is refused (`AUTHORITY_REBIND_STALE`). A bound topic given a different
   * `initialState` is replaced and reset by a raw `bind`. Every device folds the binding
   * from its receipt time: the topic then shows in read views and takes writes.
   */
  async bindTopic(params: Parameters<LogSession['bindTopic']>[0]): Promise<void> {
    const res = await this.#session.bindTopic(params)
    if (!res.ok) throw refusalOf(res)
    this.#parts.status.emit_()
  }

  /**
   * Give a topic a reducer of its own, or change, seal or hand on one that this member introduced (`LogSession.setReducer`, docs/TOPIC_TREE.md). `then`: commands
   * that go into the same write, such as the topic's first. The write is taken whole or not at all. With `settings` a new topic begins a domain of its own
   * first, as `begin` does, with what it says for all below it: `{}` where `game/*` says all of it, and otherwise at least an order or readers (needs `govern`). Refused
   * (`DOMAIN_NAME_TAKEN`) where there is a topic at or below its name already. A name that is a domain stays as it is.
   */
  async setReducer({ then = [], operationId, settings, ...params }: SetReducerParams & { readonly settings?: TopicOptions; readonly then?: readonly LogTopicUpdate[]; readonly operationId?: string }): Promise<LogOperation> {
    if (settings !== undefined && this.#session.domainOf(params.topic) !== params.topic) await this.say_(beginning(params.topic, settings))
    const { topic, command, input, content } = await this.#session.reducerCommand(params)
    return this.#parts.writes.submit({ updates: [{ topic, command, input }, ...then], content, ...(operationId === undefined ? {} : { operationId }) })
  }

  /**
   * Rebind a bound topic to another pinned program (`LogSession.rebindTopic`; needs `bind`): the
   * topic keeps its state and runs the new program from the fact's position on. Resolves
   * `{ submitted: false }` when the topic already runs it, so calling it on every open is safe;
   * throws with the refusal's `code` (`AUTHORITY_REBIND_STALE`, `AUTHORITY_REBIND_UNBOUND`,
   * `AUTHORITY_SEALED`, `AUTHORITY_UNAUTHORIZED`; `RuleAsksError` where others have to agree: `decided` asks them).
   */
  async rebindTopic(params: Parameters<LogSession['rebindTopic']>[0]): Promise<{ readonly submitted: boolean; readonly programHash: string }> {
    const res = await this.#session.rebindTopic(params)
    if (!res.ok) throw refusalOf(res)
    if (res.submitted) this.#parts.status.emit_()
    return { submitted: res.submitted, programHash: res.programHash }
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogAuthorityWriterCalls = Pick<LogAuthorityWriter, 'bindTopic' | 'setReducer' | 'rebindTopic'>
