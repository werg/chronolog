/**
 * Ambient TypeScript module declarations for the Chronolog deterministic QuickJS-NG
 * sandbox builtins (`chronolog:*`) and pinned standard modules (`chronolog/*`).
 *
 * Enable in any external reducer TypeScript project by adding one of:
 *   - `"types": ["@chronolog/pack/reducer-env"]` in `tsconfig.json`
 *   - `/// <reference types="@chronolog/pack/reducer-env" />`
 *   - `/// <reference types="@chronolog/peer-session/reducer-env" />`
 */

declare module 'chronolog:crypto' {
  export function sha256(input: string | Uint8Array): string
  /**
   * A crypto `message` is its UTF-8 bytes when a string, its bytes when a Uint8Array; any other type
   * throws `crypto:message_invalid`.
   */
  export function hmacSha256(keyHex: string, message: string | Uint8Array): string
  export function verifyMLDSA65(pubKeyHex: string, message: string | Uint8Array, sigHex: string): boolean
  export function verifyP256(pubKeyHex: string, message: string | Uint8Array, sigHex: string, format?: 'der' | 'compact'): boolean
  /** `limits`, when given, names all three bounds (at most 2 MiB, 65,536 nodes and depth 32). */
  export function canonicalJson(value: unknown, limits?: { readonly maxDepth: number; readonly maxBytes: number; readonly maxNodes: number }): string
}

declare module 'chronolog:cas' {
  export function put(bytes: string | readonly number[] | Uint8Array, links?: readonly string[]): string
  /**
   * The node as JSON text, `{"bytesHex":"…","links":[…]}`: parse it before use. A node this replica
   * does not hold interrupts the call until it is fetched.
   */
  export function get(hash: string): string
}

declare module 'chronolog:blob' {
  /** Logical bytes of a raw CAS leaf or canonical blob-DAG root; null for other linked nodes. */
  export function size(ref: string): number | null
  /**
   * `blob@2`: up to `length` (at most 16 MiB) bytes of a canonical blob DAG from `offset`, charged
   * per byte; fewer at its end. A missing node interrupts the call until it is fetched.
   */
  export function read(ref: string, offset: number, length: number): Uint8Array
}

declare module 'chronolog:derive' {
  export interface DeriveRequest {
    readonly fn: string
    readonly inputs?: unknown
    readonly context?: unknown
    /** Answer `{ output, reads }` with the read set. Not part of any key. */
    readonly reads?: boolean
  }
  export interface DeriveOutput {
    readonly rejected?: unknown
    readonly status?: string
    readonly cumulativeFuelUsed?: string
    readonly quantumFuelUsed: number
    readonly memoryRoot?: string
    readonly checkpointRoot?: string | null
    readonly stdout?: string
    readonly stdoutBytes?: number
    readonly stdoutDelta?: string
    readonly stdoutDeltaBytes?: number
    readonly stdoutDeltaRef?: string
    readonly stderr?: string
    readonly stderrBytes?: number
    readonly frame?: unknown
    readonly tty?: unknown
    readonly openFds?: readonly unknown[]
    readonly commands?: readonly unknown[]
    readonly writes?: Readonly<Record<string, readonly unknown[]>>
    readonly waitReason?: string
    readonly waitTimeoutMs: number
    readonly processes?: readonly unknown[]
    readonly leader?: unknown
    readonly exitCode?: number
    readonly signal?: number
    readonly value?: unknown
    readonly output?: unknown
    readonly reads?: { readonly entries?: Readonly<Record<string, unknown>> } | null
    readonly [key: string]: unknown
  }
  /** The derivation's output (with `reads: true`, `{ output, reads }`): the same whether this replica ran it or took a claim. */
  export function derive<T = DeriveOutput>(request: DeriveRequest): T
}

declare module 'chronolog:sqlite' {
  export interface SqliteDdlGrant {
    readonly createTable?: boolean
    /** Table names, or null for none. */
    readonly alterTable?: readonly string[] | null
    readonly dropTable?: readonly string[] | null
    readonly indexOn?: readonly string[] | null
    readonly createView?: boolean
    readonly dropView?: readonly string[] | null
  }
  export interface SqliteExecOptions {
    readonly mode?: 'admin' | 'user' | 'readonly'
    readonly ddl?: SqliteDdlGrant
  }
  export interface SqliteExecResult {
    readonly changes: number
    readonly lastInsertRowid?: number
    /** The schema objects a `mode: 'user'` statement with `ddl` created or dropped. */
    readonly createdTables?: readonly string[]
    readonly createdViews?: readonly string[]
    readonly droppedTables?: readonly string[]
    readonly droppedViews?: readonly string[]
  }
  export interface SqliteQueryResult {
    readonly columns: readonly string[]
    readonly rows: readonly (readonly (string | number | boolean | null)[])[]
  }
  export interface SqliteDb {
    exec(sql: string, params?: readonly (string | number | boolean | null)[], options?: SqliteExecOptions): SqliteExecResult
    query(sql: string, params?: readonly (string | number | boolean | null)[]): SqliteQueryResult
    validateExpr(table: string, sqlOp: 'INSERT' | 'UPDATE' | 'DELETE', expr: string): void
    commit(): string
    close(): void
  }
  export function openDb(dbRoot?: string | null): SqliteDb
}

declare module 'chronolog:pages' {
  export interface MerklePagesOpenOptions {
    /** Page size of a new file (default 4096). A reopened root keeps the size its manifest records. */
    readonly pageSize?: 4096 | 16384 | 65536
    readonly readOnly?: boolean
  }
  export interface MerklePagesDiff {
    readonly baseRoot: string | null
    readonly nextRoot: string | null
    readonly baseByteLength: number
    readonly nextByteLength: number
    readonly addedPages: readonly number[]
    readonly removedPages: readonly number[]
    readonly modifiedPages: readonly number[]
    readonly totalChangedPages: number
  }
  /** Content to write: UTF-8 text, bytes (typed array, ArrayBuffer, array of byte values), or `{ base64 }` / `{ text }`. */
  export type MerklePagesData = string | Uint8Array | ArrayBuffer | ArrayBufferView | readonly number[] | { readonly base64: string } | { readonly text: string }
  export interface MerklePageFileHandle {
    size(): number
    pageSize(): 4096 | 16384 | 65536
    /** Bytes from `offset` (default 0), `length` of them (default: to the end); zeros past the end. */
    read(offset?: number, length?: number): Uint8Array
    /** The same range decoded as UTF-8 (invalid sequences become U+FFFD). */
    readText(offset?: number, length?: number): string
    /** The same range as padded base64 (RFC 4648): JSON-safe for any size. */
    readBase64(offset?: number, length?: number): string
    write(offset: number, data: MerklePagesData): void
    truncate(size: number): void
    /** The committed root, a `cas:sha256-` reference. */
    commit(): string
    close(): void
  }
  export function open(root?: string | null, options?: MerklePagesOpenOptions): MerklePageFileHandle
  export function diffRoots(fromRoot: string | null, toRoot: string | null): MerklePagesDiff
}

declare module 'chronolog:prolly' {
  export interface ProllyCreateOptions {
    readonly keyMode?: 'order-keyed' | 'hash-keyed'
    readonly domain?: string
  }
  export interface ProllyRangeQueryOptions {
    readonly prefix?: string
    readonly start?: string
    readonly end?: string
    readonly limit?: number
  }
  export type ProllyStringMutation =
    | { readonly type: 'set'; readonly key: string; readonly value: string }
    | { readonly type: 'delete'; readonly key: string }
  export interface ProllyStringEntry {
    readonly key: string
    readonly value: string
    readonly valueHash: string
  }
  /**
   * Roots are `cas:sha256-` references (a bare hash is accepted too). A value naming a
   * `cas:sha256-` reference links it, so the tree's CAS closure (GC, export, sync) includes it.
   */
  export interface ProllySpliceTreeSpec {
    readonly path: string
    readonly tree: string
    readonly nextIno: number
    readonly author: string
    readonly opId: string
    readonly nowMs: number
    readonly maxFileBytes?: number
    readonly adminPrefixes?: readonly string[]
    readonly lockedPrefixes?: readonly string[]
    readonly homePrefix?: string | null
    readonly homeUserPrefix?: string | null
  }
  export type ProllySpliceTreeResult =
    | { readonly ok: true; readonly treeRoot: string; readonly nextIno: number; readonly files: number }
    | { readonly ok: false; readonly code: string; readonly detail?: string }
  export function createEmpty(options?: ProllyCreateOptions): string
  export function get(root: string, key: string): string | null
  export function set(root: string, key: string, value: string): string
  export function del(root: string, key: string): string
  /** `type: string` admits plain JavaScript literals; the host refuses any other than `set` and `delete`. */
  export function mutate(root: string, ops: readonly (ProllyStringMutation | { readonly type: string; readonly key: string; readonly value?: string })[]): string
  export function range(root: string, options?: ProllyRangeQueryOptions): readonly ProllyStringEntry[]
  /**
   * The keys that only one of two order-keyed trees has or that have another value in the other one, in order; null is a tree without anything. Only nodes that
   * differ are read. Null: a read of this device (never a program's call that all replicas make) lacks nodes of `from`.
   */
  export function changedKeys(from: string | null, to: string | null, options?: Omit<ProllyRangeQueryOptions, 'prefix'>): readonly string[] | null
  export function count(root: string): number
  export function spliceTree(root: string, spec: ProllySpliceTreeSpec): ProllySpliceTreeResult
}

declare module 'chronolog/reducer' {
  export interface InputSchema {
    readonly type?: 'string' | 'number' | 'integer' | 'boolean' | 'null' | 'object' | 'array'
    readonly enum?: readonly unknown[]
    readonly const?: unknown
    readonly properties?: Readonly<Record<string, InputSchema>>
    readonly required?: readonly string[]
    readonly additionalProperties?: boolean | InputSchema
    readonly items?: InputSchema
    readonly minLength?: number
    readonly maxLength?: number
    readonly minimum?: number
    readonly maximum?: number
    readonly minItems?: number
    readonly maxItems?: number
    /** Strings only. */
    readonly pattern?: string
  }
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
    readonly type: string
    readonly payload?: unknown
    readonly effectId?: string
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
  export interface ReducerTx<TPayload = unknown> {
    /**
     * This command's own id, to name what it makes. It covers the author, the log, the request and what the write does, so
     * nobody else's command has it, nor one of the same author that does something else. A write signed again keeps it.
     * What another topic made for this write comes with `applies`, never by comparing ids in a state.
     */
    readonly opId: string
    /** In `applyFrom` alone: the topic that sent these commands, the hash of its program, and the id of the command it sent them with. Only the fold sets it. */
    readonly from?: { readonly topic: string; readonly program: string; readonly opId: string }
    /**
     * Page log: the fact id of the write being folded, shared by every part of a multi-part write.
     * It is the id the fold's last writes name once the write is accepted (`ctx.topicLastOpId`,
     * `ctx.authorLastOpId`, SQL `chronolog_topic_last_op`, `chronolog_author_last_op`). SQL
     * `chronolog_tx.fact_id` defaults to `opId` when the fact id is absent.
     */
    readonly factId?: string
    readonly author: string
    /** The date of the entry this belongs to. Deadlines, order and every other rule go by it. */
    readonly authorTimestampMs: number
    /**
     * What the author's clock said when this ran for them: the date, or earlier where the topic's binding allows it (`config.clockBehindMs`), since a long run
     * is dated when it goes out. For what a person or a program reads as the time of day, and never for a rule: the author picks it.
     */
    readonly clockMs: number
    readonly operationId: string
    readonly payload: TPayload
    readonly logId?: string
    readonly visibility?: 'public' | 'encrypted'
    readonly updateIndex?: number
    /**
     * What the topics above this one say to the write, the highest first: those whose program has `config.phases` with `admit` in it and gave something (`given` in its result).
     */
    readonly above?: readonly { readonly topic: string; readonly given: unknown }[]
    /** The author's account is an agent's. Absent where it isn't. */
    readonly agent?: true
    /** Who answers for that agent, by account. Absent for everybody else, and for an agent that nobody answers for. */
    readonly answers?: string
    /** More than a sign-in says that the author's device is its person's. Absent where nothing does. */
    readonly confirmed?: true
    /** The fuel this command may spend here, the same on every device. Past it the whole entry is refused. */
    readonly factFuel: number
    readonly intent?: string
    readonly updates?: readonly { readonly topic: string; readonly input: unknown }[]
    /**
     * Rows of other logs that the write shows (docs/SHOWN.md), checked before the command runs: each `root` is what `by` says, and the rows stand under it. `of` is the
     * name of a source of this domain, `[log, domain]` for one that introduced itself, or null: then `by` is null too, and only `root` says what it is.
     * Bytes are lowercase hex. A row that is `taken` was taken by nobody before.
     */
    readonly shown?: readonly {
      readonly of: string | readonly [log: string, domain: string] | readonly ['self', string] | null
      readonly root: string
      readonly by: { readonly throughMs: number; readonly authorityMs: number; readonly step: { readonly number: number; readonly hash: string }; readonly weight: number } | null
      readonly rows: readonly { readonly path: readonly (string | number)[]; readonly found: false | 'value' | 'record' | 'map' | 'list' | 'text' | 'bytes'; readonly value: unknown; readonly taken: readonly (string | number)[] | null }[]
      readonly zk?: {
        readonly verifier: string
        readonly shape: 'seat' | 'message' | 'total' | 'lasting' | 'map_message' | 'balance'
        readonly anchorPath: readonly (string | number)[]
        readonly depth: number
        readonly listRoot: string
        readonly mark: string
        readonly scope: string
        readonly cohortsMask: string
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
  }
  /** What is done has to be one of `any` (docs/POWERS.md §2): `{ of: 'path', any: ['docs'] }`. */
  export interface Narrowing { readonly of: string; readonly any: readonly string[] }
  /** Of each line by which somebody has a right all its narrowings. */
  export type OnlyLines = readonly (readonly Narrowing[])[]
  /** Whether one of these lines lets somebody mean this, which names a value of each kind that is meant: `isMeant(ctx.only('wiki.edit'), { path: 'docs' })`. A kind that it doesn't name is not meant. */
  export function isMeant(lines: OnlyLines, what: Readonly<Record<string, string>>): boolean
  export interface ReducerContext<TConfig = unknown> {
    readonly logId: string | null
    readonly config: TConfig
    topic<T = unknown>(name: string): T | undefined
    query<T = unknown>(topic: string, input?: unknown): T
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
    reject(code: string, detail?: string): never
    /** Inside a write, as before it. Page log: a fact id (compare with `tx.factId`). */
    topicLastOpId(topic: string): string | null
    authorLastOpId(author: string): string | null
    authorLastOpTime(author: string): number | null
    /** The id of what this command sets off, by its place in the entry and the slot. Another write has another one. */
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
    results<T = unknown>(): readonly ReducerWriteResult<T>[] | null
    /**
     * What an earlier update of this write answered as its `result`, by its place in `tx.updates`:
     * null when it answered nothing, for this update, a later one, and in a query.
     */
    resultOf<T = unknown>(updateIndex: number): T | null
  }
  /** One kept result: what the command returned, and the write that carried it. */
  export interface ReducerWriteResult<T = unknown> {
    readonly factId: string
    readonly operationId: string
    readonly authorHex: string
    readonly timeMs: number
    readonly result: T
  }
  /**
   * Commands for another topic of the domain (`applies`): it gets them right after this one, as this write's author, with its
   * command `applyFrom { commands }`, or the whole write is refused. Its binding says whose it takes (`config.takesFrom`).
   */
  export interface TopicCommands {
    readonly topic: string
    readonly commands: readonly { readonly command: string; readonly arguments: unknown }[]
  }
  /**
   * `result` is what the command answers; the topic keeps the newest (`config.results` of them).
   * `keep: true` leaves the state as it was: such commands on one topic run at once.
   */
  export type ReducerOutcome<TState = unknown> =
    | { readonly ok: true; readonly keep: true; readonly state?: undefined; readonly result?: unknown }
    | { readonly ok: true; readonly keep?: false; readonly state: TState; readonly result?: unknown; readonly events?: readonly ReducerEvent[]; readonly applies?: readonly TopicCommands[]; readonly deadline?: number | readonly number[] }
    | { readonly ok: false; readonly code: string; readonly detail?: string }
  /** Infer the TypeScript value shape accepted by an `InputSchema` literal. */
  export type InputSchemaType<S> =
    S extends { readonly const: infer C } ? C
    : S extends { readonly enum: readonly (infer E)[] } ? E
    : S extends { readonly type: 'string' } ? string
    : S extends { readonly type: 'number' | 'integer' } ? number
    : S extends { readonly type: 'boolean' } ? boolean
    : S extends { readonly type: 'null' } ? null
    : S extends { readonly type: 'array'; readonly items: infer I } ? readonly InputSchemaType<I>[]
    : S extends { readonly type: 'array' } ? readonly unknown[]
    : S extends { readonly type: 'object'; readonly properties: infer P extends Readonly<Record<string, InputSchema>> }
      ? (S extends { readonly required: readonly (infer Req extends keyof P)[] }
          ? { readonly [K in Req]: InputSchemaType<P[K]> } & { readonly [K in Exclude<keyof P, Req>]?: InputSchemaType<P[K]> }
          : { readonly [K in keyof P]?: InputSchemaType<P[K]> })
      : S extends { readonly type: 'object' } ? Record<string, unknown>
      : Record<string, unknown>
  export interface CommandSpec<TState = unknown, TArgs = Record<string, unknown>, TSchema extends InputSchema = InputSchema> {
    readonly description?: string
    readonly input?: TSchema
    /** The word that the command needs at its topic besides `write`. The log asks before the program runs. */
    readonly needs?: Word
    /** The kinds of narrowings that its run reads with `ctx.only`, and holds what it does to. Its `needs` is met by a right narrowed by these kinds, and by no other narrowed one. */
    readonly reads?: readonly string[]
    readonly pre?: unknown
    readonly post?: unknown
    run(state: TState, args: TArgs, tx: ReducerTx, ctx: ReducerContext): TState | ReducerOutcome<TState> | { readonly state: TState; readonly events?: readonly ReducerEvent[]; readonly applies?: readonly TopicCommands[] }
  }
  export interface QuerySpec<TState = unknown, TArgs = Record<string, unknown>, TOut = unknown, TSchema extends InputSchema = InputSchema> {
    readonly description?: string
    readonly input?: TSchema
    /** The kinds of narrowings that its run reads with `ctx.only`, and holds what it does to. Its `needs` is met by a right narrowed by these kinds, and by no other narrowed one. */
    readonly reads?: readonly string[]
    run(state: TState, args: TArgs, ctx: ReducerContext): TOut
  }
  export type CommandHandler<TState = unknown, TArgs = Record<string, unknown>> =
    | CommandSpec<TState, TArgs>
    | ((state: TState, args: TArgs, tx: ReducerTx, ctx: ReducerContext) => unknown)
  export type QueryHandler<TState = unknown, TArgs = Record<string, unknown>, TOut = unknown> =
    | QuerySpec<TState, TArgs, TOut>
    | ((state: TState, args: TArgs, ctx: ReducerContext) => TOut)
  export interface DefineReducerSpec<
    TState = unknown,
    TCommands extends Readonly<Record<string, CommandHandler<TState, never>>> = Readonly<Record<string, CommandHandler<TState, Record<string, unknown>>>>,
    TQueries extends Readonly<Record<string, QueryHandler<TState, never, unknown>>> = Readonly<Record<string, QueryHandler<TState, Record<string, unknown>, unknown>>>,
  > {
    readonly initialState?: TState
    /** The words of its own that people are given, each `<ns>.<name>`, at most 64. The topic's binding says the same, or the log refuses every command. */
    readonly words?: Readonly<Record<string, WordDescription>>
    readonly commands?: TCommands
    readonly queries?: TQueries
    readonly pre?: unknown
    readonly post?: unknown
  }
  export interface BuiltReducer<
    TState = unknown,
    TCommands = Readonly<Record<string, unknown>>,
    TQueries = Readonly<Record<string, unknown>>,
  > {
    readonly _commands?: TCommands
    readonly _queries?: TQueries
    reduce(state: TState | null, tx: ReducerTx, ctx: ReducerContext): ReducerOutcome<TState>
    query(state: TState | null, envelope: unknown, ctx: ReducerContext): unknown
    describe(): {
      readonly commands: readonly { readonly name: string; readonly description: string; readonly input: InputSchema; readonly needs?: Word; readonly reads?: readonly string[] }[]
      readonly queries: readonly { readonly name: string; readonly description: string; readonly input: InputSchema; readonly reads?: readonly string[] }[]
      readonly words?: Readonly<Record<string, WordDescription>>
    }
  }
  export type ReducerCommandInput<H> =
    H extends { readonly input: infer S extends InputSchema } ? InputSchemaType<S>
    : H extends { run(state: never, args: infer A, tx: ReducerTx, ctx: ReducerContext): unknown } ? A
    : H extends (state: never, args: infer A, tx: ReducerTx, ctx: ReducerContext) => unknown ? A
    : Record<string, unknown>
  export type ReducerQueryInput<H> =
    H extends { readonly input: infer S extends InputSchema } ? InputSchemaType<S>
    : H extends { run(state: never, args: infer A, ctx: ReducerContext): unknown } ? A
    : H extends (state: never, args: infer A, ctx: ReducerContext) => unknown ? A
    : Record<string, unknown>
  export type ReducerQueryResult<H> =
    H extends { run(state: never, args: never, ctx: ReducerContext): infer R } ? R
    : H extends (state: never, args: never, ctx: ReducerContext) => infer R ? R
    : unknown
  export function defineReducer<
    TState = Record<string, unknown>,
    const TCommands extends Readonly<Record<string, CommandHandler<TState, never>>> = Readonly<Record<string, CommandHandler<TState, Record<string, unknown>>>>,
    const TQueries extends Readonly<Record<string, QueryHandler<TState, never, unknown>>> = Readonly<Record<string, QueryHandler<TState, Record<string, unknown>, unknown>>>,
  >(spec: DefineReducerSpec<TState, TCommands, TQueries>): BuiltReducer<TState, TCommands, TQueries>
  export function componentProgram(component: {
    reduce?(state: unknown, tx: ReducerTx, ctx: ReducerContext): unknown
    query?(state: unknown, input: unknown, ctx: ReducerContext): unknown
    /** `input` is an `InputSchema`; typed `object` so plain JavaScript literals (`type: string`) fit. What a command needs may rest on `ctx.config`; `ctx` is missing where only names and inputs are read. */
    describe(state?: unknown, ctx?: ReducerContext): { readonly commands: readonly { readonly name: string; readonly description?: string; readonly input?: object; readonly needs?: string; readonly reads?: readonly string[] }[]; readonly queries: readonly { readonly name: string; readonly description?: string; readonly input?: object; readonly reads?: readonly string[] }[]; readonly words?: Readonly<Record<string, { readonly label?: string; readonly lend?: string }>> }
  }): BuiltReducer
  export default defineReducer
}

declare module 'chronolog/schema' {
  import type { InputSchema } from 'chronolog/reducer'
  export function checkedInputSchema(schema: InputSchema): InputSchema
  export function validateInput(schema: InputSchema, value: unknown): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly detail?: string }
  export const validate: typeof validateInput
  export function migrateState<T = Record<string, unknown>>(state: unknown, migrations: Readonly<Record<number, (prev: unknown) => unknown>>): T
  export default validate
}

declare module 'chronolog/publications' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const signedReleases: BuiltReducer
}

declare module 'chronolog/rls' {
  import type { SqliteDb } from 'chronolog:sqlite'
  export function applyRls(db: SqliteDb, policies: object): void
  export function ensureTableOwners(db: SqliteDb): void
  export function getOwnedTables(db: SqliteDb, owner: string): string[]
  export function recordTableOwners(db: SqliteDb, createdTables: readonly string[], droppedTables: readonly string[], owner: string): void
  export function stampRowOp(db: SqliteDb, tables: string | readonly string[], options?: { readonly updatedAt?: boolean }): void
  export function ensureConflictsTable(db: SqliteDb): void
  export function recordConflict(db: SqliteDb, tx: object, failure?: { readonly code?: string; readonly detail?: unknown }): void
  export function ensureAuditTable(db: SqliteDb): void
  export function enableAuditLog(db: SqliteDb, tables: string | readonly string[]): void
  export function queryAuditHistory(db: SqliteDb, options?: { readonly limit?: number; readonly table?: string; readonly [filter: string]: unknown }): unknown
}

declare module 'chronolog/sql' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const sqlDatabaseComponent: BuiltReducer
  export const sqlDatabase: BuiltReducer
  export default sqlDatabase
}

declare module 'chronolog/sqlite-helpers' {
  import type { SqliteDb, SqliteQueryResult } from 'chronolog:sqlite'
  import type { BuiltReducer, InputSchema, ReducerContext, ReducerTx, Word } from 'chronolog/reducer'
  export interface SqlReducerState {
    readonly dbRoot: string | null
    readonly initialized?: boolean
  }
  export interface SqlCommandSpec<TArgs = Record<string, unknown>, TSchema extends InputSchema = InputSchema> {
    readonly description?: string
    readonly input?: TSchema
    /** The word that the command needs at its topic besides `write`. The log asks before the program runs. */
    readonly needs?: Word
    /** The kinds of narrowings that its run reads with `ctx.only`, and holds what it does to. Its `needs` is met by a right narrowed by these kinds, and by no other narrowed one. */
    readonly reads?: readonly string[]
    run(db: SqliteDb, args: TArgs, tx: ReducerTx, ctx: ReducerContext): unknown
  }
  export interface SqlQuerySpec<TArgs = Record<string, unknown>, TOut = unknown, TSchema extends InputSchema = InputSchema> {
    readonly description?: string
    readonly input?: TSchema
    /** The kinds of narrowings that its run reads with `ctx.only`, and holds what it does to. Its `needs` is met by a right narrowed by these kinds, and by no other narrowed one. */
    readonly reads?: readonly string[]
    run(db: SqliteDb, args: TArgs, ctx: ReducerContext): TOut
  }
  export type SqlCommandHandler<TArgs = Record<string, unknown>> =
    | SqlCommandSpec<TArgs>
    | ((db: SqliteDb, args: TArgs, tx: ReducerTx, ctx: ReducerContext) => unknown)
  export type SqlQueryHandler<TArgs = Record<string, unknown>, TOut = unknown> =
    | SqlQuerySpec<TArgs, TOut>
    | ((db: SqliteDb, args: TArgs, ctx: ReducerContext) => TOut)
  export interface DefineSqlSpec<
    TCommands extends Readonly<Record<string, SqlCommandHandler<never>>> = Readonly<Record<string, SqlCommandHandler<Record<string, unknown>>>>,
    TQueries extends Readonly<Record<string, SqlQueryHandler<never, unknown>>> = Readonly<Record<string, SqlQueryHandler<Record<string, unknown>, unknown>>>,
  > {
    readonly setup?: (db: SqliteDb) => void
    readonly policies?: Readonly<Record<string, { readonly insert?: string; readonly update?: string; readonly delete?: string }>>
    readonly commands?: TCommands
    readonly queries?: TQueries
  }
  export function rowsToObjects<T extends Record<string, unknown> = Record<string, unknown>>(res: SqliteQueryResult): T[]
  export function withDb<T>(dbRoot: string | null | undefined, fn: (db: SqliteDb) => T): T
  export function withDb<T>(dbRoot: string | null | undefined, fn: (db: SqliteDb) => T, options: { readonly commit: true }): { readonly value: T; readonly dbRoot: string }
  export function defineSqlComponent<
    const TCommands extends Readonly<Record<string, SqlCommandHandler<never>>> = Readonly<Record<string, SqlCommandHandler<Record<string, unknown>>>>,
    const TQueries extends Readonly<Record<string, SqlQueryHandler<never, unknown>>> = Readonly<Record<string, SqlQueryHandler<Record<string, unknown>, unknown>>>,
  >(spec: DefineSqlSpec<TCommands, TQueries>): BuiltReducer<SqlReducerState, TCommands, TQueries>
  export function defineSqlReducer<
    const TCommands extends Readonly<Record<string, SqlCommandHandler<never>>> = Readonly<Record<string, SqlCommandHandler<Record<string, unknown>>>>,
    const TQueries extends Readonly<Record<string, SqlQueryHandler<never, unknown>>> = Readonly<Record<string, SqlQueryHandler<Record<string, unknown>, unknown>>>,
  >(spec: DefineSqlSpec<TCommands, TQueries>): BuiltReducer<SqlReducerState, TCommands, TQueries>
}

declare module 'chronolog/crdt' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const lwwMapComponent: BuiltReducer
  export const orSetComponent: BuiltReducer
  export const pnCounterComponent: BuiltReducer
  export const orderedListComponent: BuiltReducer
  export const lwwMap: BuiltReducer
  export const orSet: BuiltReducer
  export const pnCounter: BuiltReducer
  export const orderedList: BuiltReducer
}

declare module 'chronolog/text' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const collaborativeTextComponent: BuiltReducer
  export const collaborativeText: BuiltReducer
}

declare module 'chronolog/accounts' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const doubleEntryAccountsComponent: BuiltReducer
  export const doubleEntryAccounts: BuiltReducer
}

declare module 'chronolog/workflow' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const stateMachineComponent: BuiltReducer
  export const stateMachine: BuiltReducer
}

declare module 'chronolog/source' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const sourceRepo: BuiltReducer
}

declare module 'chronolog/builders' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const attestedBuilders: BuiltReducer
}

declare module 'chronolog/registry' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const packageRegistryComponent: BuiltReducer
  export const packageRegistry: BuiltReducer
}

declare module 'chronolog/release-channel' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const releaseChannel: BuiltReducer
  export default releaseChannel
}

declare module 'chronolog/upgrade-planner' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export function planUpgrade(input: Record<string, unknown>): Record<string, unknown>
  export const upgradePlanner: BuiltReducer
  export default upgradePlanner
}

declare module 'chronolog/quotas' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export interface TokenBucketResult {
    readonly ok: boolean
    readonly remaining?: number
    readonly retryAfterMs?: number
    readonly buckets?: Record<string, unknown>
  }
  export function consumeTokenBucket(buckets: unknown, actor: string, nowMs: number, options?: { readonly capacity?: number; readonly refillPerSec?: number; readonly cost?: number; readonly maxBuckets?: number }): TokenBucketResult
  export function enforcePublicQuota(buckets: unknown, tx: unknown, ctx: unknown, config?: Record<string, unknown> & { readonly moderator?: string | null; readonly guests?: boolean }): unknown
  export function moderateItem(hidden: unknown, itemId: string, hide: boolean, tx: unknown, ctx: unknown, reason?: string, options?: { readonly moderator?: string | null; readonly guests?: boolean }): unknown
  export const tokenBucketQuotas: BuiltReducer
  export default tokenBucketQuotas
}

declare module 'chronolog/roll' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export function emptyRollState(): Record<string, unknown>
  export const rollProgram: BuiltReducer
  export default rollProgram
}

declare module 'chronolog/effects' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const effects: BuiltReducer
  export default effects
}

declare module 'chronolog/vfs' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const vfsComponent: BuiltReducer
  export default vfsComponent
}

declare module 'chronolog/proc-tree' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const PROC_TREE_FORMAT: string
  export const PROC_SPEC_FORMAT: string
  export const EXCHANGE_WINDOW_BYTES: number
  /** What its processes wrote comes back as `applies`. A program that runs several of its commands in one returns them all. */
  export const procTreeComponent: BuiltReducer
  export default procTreeComponent
}
