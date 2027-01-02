/**
 * Portable TypeScript types for authoring deterministic Chronolog reducers,
 * SQL components, interpretation programs, and admission modules.
 */

import type { OnlyLines } from '@chronolog/authority'

export type ReducerJsonPrimitive = string | number | boolean | null
export type ReducerJsonValue = ReducerJsonPrimitive | ReducerJsonObject | ReducerJsonArray
export type ReducerJsonObject = { readonly [key: string]: ReducerJsonValue }
export type ReducerJsonArray = readonly ReducerJsonValue[]

/** What somebody may do: a word that every log has, `do:` with a command's name for that one alone, or a word that the log declares, such as `escrow.arbiter`. */
export type Word =
  | 'read' | 'write' | 'introduce' | 'admit' | 'device' | 'courier' | 'bind' | 'govern' | 'seal' | 'anchor' | 'decide' | 'moderate' | 'vouch' | 'enter' | 'host'
  | `do:${string}`
  | `${string}.${string}`

/** What a program says of a word of its own. */
export interface WordDescription {
  /** For people to read, at most 64 characters. */
  readonly label?: string
  /** `never`: only who was given the word by its name has it, and no agent. `once`: what is lent of it is lent no further. Without it the word is lent like any other. */
  readonly lend?: 'never' | 'once'
}

/** Where a right is asked about, and whose it is. */
export interface Asking {
  /** A topic by its name, `/` for the whole page, or `topic:`, `branch:` or `keys:` with a name. Default: the topic that runs. */
  readonly at?: string
  /** A principal id. Default: the author. A query has none, and there nobody holds anything by default. */
  readonly who?: string
}

export interface ReducerEvent {
  readonly topic: string
  readonly type?: string
  readonly payload?: ReducerJsonValue
  readonly effectId?: string
}

export interface ReducerTx<TPayload extends ReducerJsonValue = ReducerJsonValue> {
  /** This command's own id: nobody else's has it, nor one of the same author that does something else. */
  readonly opId: string
  /** In `applyFrom` alone: the topic that sent these commands (`applies`), the hash of its program, and the id of the command it sent them with. Only the fold sets it. */
  readonly from?: { readonly topic: string; readonly program: string; readonly opId: string }
  readonly factId?: string
  readonly author: string
  /** The date of the entry this belongs to. Deadlines, order and every other rule go by it. */
  readonly authorTimestampMs: number
  /**
   * What the author's clock said when this ran for them: the date, or earlier where the topic's binding allows it (`config.clockBehindMs`), since a long run
   * is dated when it goes out. For what a person or a program reads as the time of day, and never for a rule: the author picks it.
   */
  readonly clockMs: number
  /** The fuel this command may spend here, the same on every device. Past it the whole entry is refused. */
  readonly factFuel: number
  readonly operationId: string
  readonly payload: TPayload
  readonly logId?: string
  readonly visibility?: 'public' | 'encrypted'
  readonly updateIndex?: number
  readonly intent?: string
  readonly updates?: readonly { readonly topic: string; readonly input: ReducerJsonValue }[]
  /**
   * What the topics above this one say to the write, the highest first: those whose program has `config.phases` with `admit` in it and gave something (`given` in its result).
   */
  readonly above?: readonly { readonly topic: string; readonly given: ReducerJsonValue }[]
  /**
   * Rows of other logs that the write shows (docs/SHOWN.md), checked before the command runs: each `root` is what `by` says, and the rows stand under it. `of` is the
   * name of a source of this domain, `[log, domain]` for one that introduced itself, or null: then `by` is null too, and only `root` says what it is.
   * Bytes are lowercase hex. A row that is `taken` was taken by nobody before.
   */
  readonly shown?: readonly {
    readonly of: string | readonly [log: string, domain: string] | readonly ['self', string] | null
    readonly root: string
    readonly by: { readonly throughMs: number; readonly authorityMs: number; readonly step: { readonly number: number; readonly hash: string }; readonly weight: number } | null
    readonly rows: readonly { readonly path: readonly (string | number)[]; readonly found: false | 'value' | 'record' | 'map' | 'list' | 'text' | 'bytes'; readonly value: ReducerJsonValue; readonly taken: readonly (string | number)[] | null }[]
    readonly zk?: {
      readonly verifier: string
      readonly shape: 'seat' | 'message' | 'total' | 'lasting' | 'map_message' | 'balance'
      readonly anchorPath: readonly (string | number)[]
      readonly depth: number
      readonly listRoot: string
      readonly mark: string
      readonly scope: string
      readonly cohortsMask: string
      readonly forbiddenCohortsMask: string
      readonly validAtMinute: number
      /**
       * Of a `seat` or `lasting`: its secret counts since before the first minute, and its member has been one since the second or longer. So a program that wants
       * seats from before a minute `T` refuses where one is greater than `T`: `4294967295` says that it was not asked. In other shapes both are 0 and say nothing.
       */
      readonly secretBeforeMinute: number
      readonly memberSinceMaxMinute: number
      readonly least: string
      readonly msgKind: number
      readonly to: number
      readonly purpose: string
      readonly taken: readonly (string | number)[] | null
    }
  }[]
  /**
   * Present when the author wrote without joining (a guest: a power for `@anyone`, a group of whoever signs in or its key gives it `write`): the account its
   * sign-in credential names, or `null` for anyone's write, and the name a signed-in guest chose to
   * write under (`displayName`; absent when it stays anonymous). Absent: the author is a member.
   */
  readonly guest?: { readonly account: string | null; readonly displayName?: string }
  /**
   * The account the author signed in as: a member device's account, or a signed-in guest's (then
   * `guest.account`). Every device of one person carries the same account; absent for a device that
   * joined without one and for anyone's write.
   */
  readonly account?: string
  /**
   * Present where the log lets something of this topic change only with an approval (docs/APPROVALS.md): whether this entry has one that
   * counts. The program says what of its topic that is, and refuses it where this is false.
   */
  readonly approved?: boolean
  /**
   * Present in the domain where voices on the log's own proposals stand (`votes` of a rule's `agree`), in the topic of an open vote and those below it
   * (`<votes>/<vote>`, `<votes>/<vote>/…`).
   */
  readonly ballot?: ReducerBallot
  /** The author's account is an agent's. Absent where it isn't. */
  readonly agent?: true
  /** Who answers for that agent, by account. Absent for everybody else, and for an agent that nobody answers for. */
  readonly answers?: string
  /** More than a sign-in says that the author's device is its person's. Absent where nothing does. */
  readonly confirmed?: true
}

export interface ReducerBallot {
  readonly vote: string
  /** The place of the rule that counts it. */
  readonly at: string
  /** What is proposed, by the names of its relations. */
  readonly kinds: readonly string[]
  readonly openedMs: number
  /** After this nobody can go on with it. */
  readonly expiresMs: number
  /** How many could vote when it was proposed. */
  readonly people: number
  /** The author's name as a voter, the same on all of a person's devices, or null: they have no voice here. It says nothing about who they are, and programs go by nothing else. */
  readonly voter: string | null
}

export interface ReducerContext<TConfig extends ReducerJsonValue = ReducerJsonValue> {
  /** Lowercase-hex log ID (`null` only for log-independent derivations). */
  readonly logId: string | null
  /** The topic's binding configuration, deep-frozen. */
  readonly config: TConfig
  /** Read another visible topic's current state (deep-frozen). */
  topic<T extends ReducerJsonValue = ReducerJsonValue>(name: string): T | undefined
  /** Execute a nested read-only query against another visible topic. */
  query<T extends ReducerJsonValue = ReducerJsonValue>(topic: string, input?: ReducerJsonValue): T
  /**
   * Read-only view of a sibling domain during `query()` (never available in `reduce()`), gated by
   * `flowRulePermitsRead(thisDomainLabel, targetDomainLabel)`.
   */
  readonly domain?: (name: string) => {
    topic<T extends ReducerJsonValue = ReducerJsonValue>(topic: string): T | undefined
    query<T extends ReducerJsonValue = ReducerJsonValue>(topic: string, input?: ReducerJsonValue): T
  }
  /** Whether somebody has a right somewhere. A word that the log doesn't know is an error, and not a no. */
  can(word: Word, asking?: Asking): boolean
  /** As `can`, and refuses the command where the answer is no: the refusal says which word is missing where (`AUTHORITY_ASK:<word>@<place>`). */
  need(word: Word, asking?: Asking): void
  /** Whether somebody is in a circle, by its id (`circle:…`). `who`: a principal id, by default the author. */
  inCircle(id: string, who?: string): boolean
  /**
   * By which power somebody has a right somewhere, the first of several as the log goes by them: its id, and who is at the head of its line (`acct:…`, or `pid:…`
   * for a key without a person), which is whoever lent the first loan on it. `head` is null where the power was given and not lent. Null: they don't have the right.
   * So a program that keeps something for a person asks for whom an agent acts.
   */
  via(word: Word, asking?: Asking): { readonly power: string; readonly head: string | null } | null
  /**
   * What a right is narrowed to (`only` of a power): of each line by which somebody has it all its narrowings, for `isMeant`. An empty line is the right in full, and no line is no
   * right. Lines with a kind that this command or query doesn't declare (`reads`) count for nothing. `can`, `need` and `via` count none that is narrowed: only here the program sees by what.
   */
  only(word: Word, asking?: Asking): OnlyLines
  /** Check whether `program` is shown (and unconvicted) to keep `law` in the log's authority (`AuthorityRegisters.shown`). */
  lawShown(program: string, law: string): { readonly by: string; readonly from: string | null; readonly output: string | null; readonly atMs: number } | null
  /** Immediately reject the current operation with a deterministic machine code. */
  reject(code: string, detail?: string): never
  /** Look up the last accepted operation ID that mutated `topic`. */
  topicLastOpId(topic: string): string | null
  /** Look up the last accepted operation ID authored by `author`. */
  authorLastOpId(author: string): string | null
  /** Look up the signed timestamp (ms) of `author`'s last accepted operation. */
  authorLastOpTime(author: string): number | null
  /** The id of what this command sets off: made of its entry's id, its place there and `slot`. */
  effectId(slot: string): string
  /**
   * Whether this entry's date is before `timeMs`. Every rule with a time limit asks this and never compares `tx.authorTimestampMs` itself: anybody can date an entry
   * back, so a limit holds only because the voters close the domain past it, and they do that for the times asked here. A time in the command's own input becomes a deadline by
   * asking. One from the state has to be one already (`DEADLINE_NOT_SET` otherwise).
   */
  before(timeMs: number): boolean
  /** Makes `timeMs`, which the program worked out, a deadline of this topic, and gives it back: `state.until = ctx.deadline(tx.authorTimestampMs + 86_400_000)`. */
  deadline(timeMs: number): number
  /**
   * What this topic's newest commands returned as their `result`, oldest first. For a query an
   * application asks; null in a command and in a query a program asks: no write depends on results.
   */
  results<T extends ReducerJsonValue = ReducerJsonValue>(): readonly ReducerWriteResult<T>[] | null
  /**
   * What an earlier update of this write answered as its `result`, by its place in `tx.updates`:
   * null when it answered nothing, for this update, a later one, and in a query.
   */
  resultOf<T extends ReducerJsonValue = ReducerJsonValue>(updateIndex: number): T | null
  /**
   * Reconstruct a structured object or value from verified `tx.shown` rows matching `filter`
   * (e.g. `{ domain: 'ledger', prefix: ['topic', 'payments', id] }` -> `{ order, amount }`).
   * Returns `null` when no matching shown row is present.
   */
  shownRow<T extends ReducerJsonValue = ReducerJsonValue>(filter: {
    readonly domain?: string
    readonly source?: string
    readonly logId?: string
    readonly prefix: readonly (string | number)[]
    readonly taken?: boolean
  }): T | null
  /**
   * Find the first verified zero-knowledge predicate summary (`tx.shown[i].zk`) matching `filter`.
   * Returns `null` when no matching ZK proof is present.
   */
  shownZk(filter?: {
    readonly domain?: string
    readonly source?: string
    readonly logId?: string
    readonly verifier?: string
    readonly shape?: 'seat' | 'message' | 'total' | 'lasting' | 'map_message' | 'balance'
    readonly anchorPath?: readonly (string | number)[]
  }): NonNullable<NonNullable<ReducerTx['shown']>[number]['zk']> | null
}

/** One kept result: what the command returned, and the write that carried it. */
export interface ReducerWriteResult<T extends ReducerJsonValue = ReducerJsonValue> {
  readonly factId: string
  readonly operationId: string
  readonly authorHex: string
  readonly timeMs: number
  readonly result: T
}

/** Asynchronous outbox message emitted by a reducer for another domain or log (docs/CROSS_DOMAIN.md §2.3). */
export interface ReducerOutboxMessage {
  readonly to: { readonly logId?: string; readonly domain: string; readonly topic: string }
  readonly slot: string
  readonly payload: ReducerJsonValue
  readonly amount?: number | string
  readonly kind?: number
  readonly asset?: number
  readonly sender?: number
  readonly receiver?: number
  readonly ends?: number | null
}

export type ReducerOutcome<TState extends ReducerJsonValue = ReducerJsonValue> =
  | {
      readonly ok: true
      readonly keep?: false
      readonly state: TState
      /** What the command answers; the topic keeps the newest (`config.results` of them). */
      readonly result?: ReducerJsonValue
      readonly events?: readonly ReducerEvent[]
      /** Times to come that are deadlines of this topic from now on, as with `ctx.deadline`: for a program that can't call that. */
      readonly deadline?: number | readonly number[]
      /** Commands for other topics of the domain, which get them right after this one, or the whole write is refused. */
      readonly applies?: readonly { readonly topic: string; readonly commands: readonly { readonly command: string; readonly arguments: ReducerJsonValue }[] }[]
      /** Asynchronous outbox messages for sibling domains or external logs, committed under `out/<receiver>/<id>`. */
      readonly outbox?: readonly ReducerOutboxMessage[]
    }
  | {
      readonly ok: true
      /** The state stays as it was: such commands on one topic run at once. */
      readonly keep: true
      readonly state?: undefined
      readonly result?: ReducerJsonValue
    }
  | {
      readonly ok: false
      readonly code: string
      readonly detail?: string
    }

export interface ReducerCommandDescription {
  readonly name: string
  readonly description?: string
  readonly input?: ChronologInputSchema
  /** Of a command: the word that it needs at its topic besides `write`. The log asks before the program runs. */
  readonly needs?: Word
  /** The kinds of narrowings that its run reads with `ctx.only`, and holds what it does to. Its `needs` is met by a right narrowed by these kinds, and by no other narrowed one. */
  readonly reads?: readonly string[]
}

export interface ReducerDescription {
  readonly commands?: readonly ReducerCommandDescription[]
  readonly queries?: readonly ReducerCommandDescription[]
  /** The words of its own that people are given, each `<ns>.<name>`, at most 64. The topic's binding says the same, or the log refuses every command. */
  readonly words?: Readonly<Record<string, WordDescription>>
}

export interface ReducerModule<
  TState extends ReducerJsonValue = ReducerJsonValue,
  TPayload extends ReducerJsonValue = ReducerJsonValue,
  TQueryInput extends ReducerJsonValue = ReducerJsonValue,
  TQueryOutput extends ReducerJsonValue = ReducerJsonValue,
  TConfig extends ReducerJsonValue = ReducerJsonValue,
> {
  reduce(state: TState | null, tx: ReducerTx<TPayload>, ctx: ReducerContext<TConfig>): ReducerOutcome<TState>
  query?(state: TState | null, input: TQueryInput | null, ctx: ReducerContext<TConfig>): TQueryOutput
  /** What the program is, the same for every state. What its commands need and the words that it declares are read from here. */
  describe?(): ReducerDescription
}

export interface ChronologInputSchema {
  readonly type?: 'string' | 'number' | 'integer' | 'boolean' | 'null' | 'object' | 'array'
  readonly enum?: readonly ReducerJsonValue[]
  readonly const?: ReducerJsonValue
  readonly properties?: Readonly<Record<string, ChronologInputSchema>>
  readonly required?: readonly string[]
  readonly additionalProperties?: boolean | ChronologInputSchema
  readonly items?: ChronologInputSchema
  readonly minLength?: number
  readonly maxLength?: number
  readonly minimum?: number
  readonly maximum?: number
  readonly minItems?: number
  readonly maxItems?: number
}

export interface ChronologSchemaValidationResult {
  readonly ok: boolean
  readonly code?: string
  readonly detail?: string
}

export interface ChronologSqliteExecOptions {
  readonly mode?: 'admin' | 'user' | 'readonly'
}

export interface ChronologSqliteExecResult {
  readonly changes: number
  readonly lastInsertRowid?: number
}

export interface ChronologSqliteQueryResult {
  readonly columns: readonly string[]
  readonly rows: readonly (readonly ReducerJsonValue[])[]
}

export interface ChronologSqliteDb {
  exec(sql: string, params?: readonly ReducerJsonValue[], options?: ChronologSqliteExecOptions): ChronologSqliteExecResult
  query(sql: string, params?: readonly ReducerJsonValue[]): ChronologSqliteQueryResult
  validateExpr(table: string, sqlOp: 'INSERT' | 'UPDATE' | 'DELETE', expr: string): void
  commit(): string
  close(): void
}

export interface ChronologRlsTablePolicy {
  readonly insert?: string
  readonly update?: string
  readonly delete?: string
  readonly sealRecipients?: string
  readonly groupBox?: string
}

export type ChronologRlsPolicy = Readonly<Record<string, ChronologRlsTablePolicy>>

export interface ChronologDefinedCommand<
  TState extends ReducerJsonValue = ReducerJsonValue,
  TArgs extends ReducerJsonValue = ReducerJsonObject,
  TConfig extends ReducerJsonValue = ReducerJsonValue,
> {
  readonly description?: string
  readonly input?: ChronologInputSchema
  /** The word that the command needs at its topic besides `write`. The log asks before the program runs. */
  readonly needs?: Word
  /** The kinds of narrowings that its run reads with `ctx.only`, and holds what it does to. Its `needs` is met by a right narrowed by these kinds, and by no other narrowed one. */
  readonly reads?: readonly string[]
  readonly pre?:
    | ((state: TState, args: TArgs, tx: ReducerTx, ctx: ReducerContext<TConfig>) => boolean | ReducerOutcome<TState> | void)
    | readonly ((state: TState, args: TArgs, tx: ReducerTx, ctx: ReducerContext<TConfig>) => boolean | ReducerOutcome<TState> | void)[]
  readonly post?:
    | ((nextState: TState, args: TArgs, tx: ReducerTx, ctx: ReducerContext<TConfig>, prevState: TState) => boolean | ReducerOutcome<TState> | void)
    | readonly ((nextState: TState, args: TArgs, tx: ReducerTx, ctx: ReducerContext<TConfig>, prevState: TState) => boolean | ReducerOutcome<TState> | void)[]
  run(
    state: TState,
    args: TArgs,
    tx: ReducerTx,
    ctx: ReducerContext<TConfig>,
  ): TState | ReducerOutcome<TState> | { readonly state: TState; readonly events?: readonly ReducerEvent[] }
}

export interface ChronologDefinedQuery<
  TState extends ReducerJsonValue = ReducerJsonValue,
  TArgs extends ReducerJsonValue = ReducerJsonObject,
  TOut extends ReducerJsonValue = ReducerJsonValue,
  TConfig extends ReducerJsonValue = ReducerJsonValue,
> {
  readonly description?: string
  readonly input?: ChronologInputSchema
  run(state: TState, args: TArgs, ctx: ReducerContext<TConfig>): TOut
}

export interface ChronologDefinedReducerSpec<
  TState extends ReducerJsonValue = ReducerJsonValue,
  TConfig extends ReducerJsonValue = ReducerJsonValue,
> {
  readonly initialState?: TState
  /** The words of its own that people are given, each `<ns>.<name>`, at most 64. The topic's binding says the same, or the log refuses every command. */
  readonly words?: Readonly<Record<string, WordDescription>>
  readonly commands?: Readonly<Record<string, ChronologDefinedCommand<TState, ReducerJsonObject, TConfig> | ((state: TState, args: ReducerJsonObject, tx: ReducerTx, ctx: ReducerContext<TConfig>) => TState | ReducerOutcome<TState> | { readonly state: TState; readonly events?: readonly ReducerEvent[] })>>
  readonly queries?: Readonly<Record<string, ChronologDefinedQuery<TState, ReducerJsonObject, ReducerJsonValue, TConfig> | ((state: TState, args: ReducerJsonObject, ctx: ReducerContext<TConfig>) => ReducerJsonValue)>>
  readonly pre?:
    | ((state: TState, args: ReducerJsonValue, tx: ReducerTx, ctx: ReducerContext<TConfig>) => boolean | ReducerOutcome<TState> | void)
    | readonly ((state: TState, args: ReducerJsonValue, tx: ReducerTx, ctx: ReducerContext<TConfig>) => boolean | ReducerOutcome<TState> | void)[]
  readonly post?:
    | ((nextState: TState, args: ReducerJsonValue, tx: ReducerTx, ctx: ReducerContext<TConfig>, prevState: TState) => boolean | ReducerOutcome<TState> | void)
    | readonly ((nextState: TState, args: ReducerJsonValue, tx: ReducerTx, ctx: ReducerContext<TConfig>, prevState: TState) => boolean | ReducerOutcome<TState> | void)[]
}

/**
 * Zero-overhead TypeScript helper for raw Chronolog reducer modules.
 * Compiles away to an identity return while giving full type inference for
 * `state`, `tx`, `ctx`, `query` and `describe`.
 */
export function typedReducer<
  TState extends ReducerJsonValue = ReducerJsonValue,
  TPayload extends ReducerJsonValue = ReducerJsonValue,
  TQueryInput extends ReducerJsonValue = ReducerJsonValue,
  TQueryOutput extends ReducerJsonValue = ReducerJsonValue,
  TConfig extends ReducerJsonValue = ReducerJsonValue,
>(
  mod: ReducerModule<TState, TPayload, TQueryInput, TQueryOutput, TConfig>,
): ReducerModule<TState, TPayload, TQueryInput, TQueryOutput, TConfig> {
  return mod
}
