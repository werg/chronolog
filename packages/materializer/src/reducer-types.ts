/**
 * Portable TypeScript types for authoring deterministic Chronolog reducers,
 * SQL components, interpretation programs, and admission modules.
 */

export type ReducerJsonPrimitive = string | number | boolean | null
export type ReducerJsonValue = ReducerJsonPrimitive | ReducerJsonObject | ReducerJsonArray
export type ReducerJsonObject = { readonly [key: string]: ReducerJsonValue }
export type ReducerJsonArray = readonly ReducerJsonValue[]

export type ReducerCapability =
  | 'reader'
  | 'writer'
  | 'administrator'
  | 'publisher'
  | 'member'
  | 'guardian'
  | 'agent'
  | `scope:${string}`

export interface ReducerCommandRequestIdentity {
  readonly logId: string
  readonly topic: string
  readonly partition: string
  readonly author: string
  readonly commandId: string
}

export interface ReducerEvent {
  readonly topic: string
  readonly type?: string
  readonly payload?: ReducerJsonValue
  readonly effectId?: string
}

export interface ReducerTx<TPayload extends ReducerJsonValue = ReducerJsonValue> {
  readonly opId: string
  readonly factId?: string
  readonly author: string
  readonly authorTimestampMs: number
  readonly operationId: string
  readonly payload: TPayload
  readonly logId?: string
  readonly visibility?: 'public' | 'encrypted'
  readonly updateIndex?: number
  readonly request?: ReducerCommandRequestIdentity
  readonly requestKey?: string
  readonly intent?: string
  readonly importedFrom?: ReducerJsonValue
  readonly historyInclusion?: ReducerJsonValue
  readonly attestation?: { readonly payload: ReducerJsonValue; readonly signature: string }
  readonly updates?: readonly { readonly topic: string; readonly input: ReducerJsonValue }[]
  /**
   * Present when the author wrote without joining (a guest: a grant to `@anyone`, `@signed-in` or its key gives it `write`): the account its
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
}

export interface ReducerContext<TConfig extends ReducerJsonValue = ReducerJsonValue> {
  /** Lowercase-hex log ID (`null` only for log-independent derivations). */
  readonly logId: string | null
  /** Deep-frozen topic binding configuration from `$reducers.topics[topic].config`. */
  readonly config: TConfig
  /** Deep-frozen immutable views/context produced by the pinned interpretation program. */
  readonly views: ReducerJsonValue
  /** Read another visible topic's current state (deep-frozen). */
  topic<T extends ReducerJsonValue = ReducerJsonValue>(name: string): T | undefined
  /** Execute a nested read-only query against another visible topic. */
  query<T extends ReducerJsonValue = ReducerJsonValue>(topic: string, input?: ReducerJsonValue): T
  /** Check whether `actor` (defaults to `tx.author`) holds a capability in the log's authority grants. */
  can(capability: ReducerCapability, actor?: string): boolean
  /** Immediately reject the current operation with a deterministic machine code. */
  reject(code: string, detail?: string): never
  /** Read a verified cross-log mount descriptor by mount name. */
  mount(name: string): ReducerJsonValue
  /** Execute a read-only query against a mounted log's pinned snapshot. */
  mountQuery<T extends ReducerJsonValue = ReducerJsonValue>(name: string, topic: string, input?: ReducerJsonValue): T
  /** Look up a prior operation's committed outcome in the visible partition. */
  opOutcome(opId: string): 'accepted' | 'rejected' | null
  /** Look up the last accepted operation ID that mutated `topic`. */
  topicLastOpId(topic: string): string | null
  /** Look up the last accepted operation ID authored by `author`. */
  authorLastOpId(author: string): string | null
  /** Look up the signed timestamp (ms) of `author`'s last accepted operation. */
  authorLastOpTime(author: string): number | null
  /** Derive a deterministic, idempotent effect identifier for `(slot, generation)`. */
  effectId(slot: string, generation?: number): string
  /** Read a device-local view from an ephemeral topic. */
  importLocalView<T extends ReducerJsonValue = ReducerJsonValue>(domain: string, viewName: string, key: string): T | undefined
}

export type ReducerOutcome<TState extends ReducerJsonValue = ReducerJsonValue> =
  | {
      readonly ok: true
      readonly state: TState
      readonly events?: readonly ReducerEvent[]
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
}

export interface ReducerDescription {
  readonly commands?: readonly ReducerCommandDescription[]
  readonly queries?: readonly ReducerCommandDescription[]
}

export interface ReducerAssumptionFailure {
  readonly code: string
  readonly detail?: string
  readonly checkIndex?: number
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
  describe?(state: TState | null, ctx: ReducerContext<TConfig>): ReducerDescription
  onConflict?(
    state: TState | null,
    tx: ReducerTx<TPayload>,
    ctx: ReducerContext<TConfig>,
    failure: ReducerAssumptionFailure,
  ): ReducerOutcome<TState>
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
  readonly requiredCapability?: ReducerCapability
  readonly requiredScope?: string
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
  readonly requiredCapability?: ReducerCapability
  readonly requiredScope?: string
  run(state: TState, args: TArgs, ctx: ReducerContext<TConfig>): TOut
}

export interface ChronologDefinedReducerSpec<
  TState extends ReducerJsonValue = ReducerJsonValue,
  TConfig extends ReducerJsonValue = ReducerJsonValue,
> {
  readonly initialState?: TState
  readonly commands?: Readonly<Record<string, ChronologDefinedCommand<TState, ReducerJsonObject, TConfig> | ((state: TState, args: ReducerJsonObject, tx: ReducerTx, ctx: ReducerContext<TConfig>) => TState | ReducerOutcome<TState> | { readonly state: TState; readonly events?: readonly ReducerEvent[] })>>
  readonly queries?: Readonly<Record<string, ChronologDefinedQuery<TState, ReducerJsonObject, ReducerJsonValue, TConfig> | ((state: TState, args: ReducerJsonObject, ctx: ReducerContext<TConfig>) => ReducerJsonValue)>>
  readonly pre?:
    | ((state: TState, args: ReducerJsonValue, tx: ReducerTx, ctx: ReducerContext<TConfig>) => boolean | ReducerOutcome<TState> | void)
    | readonly ((state: TState, args: ReducerJsonValue, tx: ReducerTx, ctx: ReducerContext<TConfig>) => boolean | ReducerOutcome<TState> | void)[]
  readonly post?:
    | ((nextState: TState, args: ReducerJsonValue, tx: ReducerTx, ctx: ReducerContext<TConfig>, prevState: TState) => boolean | ReducerOutcome<TState> | void)
    | readonly ((nextState: TState, args: ReducerJsonValue, tx: ReducerTx, ctx: ReducerContext<TConfig>, prevState: TState) => boolean | ReducerOutcome<TState> | void)[]
}

export interface InterpretationFact {
  readonly opId: string
  readonly author: string
  readonly authorTimestampMs: number
  readonly operationId: string
  readonly visibility: 'public' | 'encrypted'
  readonly group?: string
  readonly epoch?: number
  readonly updates?: readonly { readonly topic: string; readonly input: ReducerJsonValue }[]
}

export interface OrderKeyInterpretation<TConfig extends ReducerJsonValue = ReducerJsonValue> {
  orderKey(fact: InterpretationFact, ctx: ReducerContext<TConfig>): readonly ReducerJsonPrimitive[] | null
}

export interface AppendOnlyInterpretation<TConfig extends ReducerJsonValue = ReducerJsonValue> {
  orderBatch(facts: readonly InterpretationFact[], ctx: ReducerContext<TConfig>): readonly string[]
}

export interface DeriveInterpretation<TConfig extends ReducerJsonValue = ReducerJsonValue> {
  derive(
    input: {
      readonly facts: readonly InterpretationFact[]
      readonly proposal?: ReducerJsonValue
      readonly dependencies?: Readonly<Record<string, ReducerJsonValue>>
    },
    ctx: ReducerContext<TConfig>,
  ): {
    readonly order: readonly string[]
    readonly context?: ReducerJsonValue
  }
}

export interface AdmissionModule<
  TState extends ReducerJsonValue = ReducerJsonValue,
  TConfig extends ReducerJsonValue = ReducerJsonValue,
> extends ReducerModule<TState, ReducerJsonValue, ReducerJsonValue, ReducerJsonValue, TConfig> {
  authorize?(state: TState | null, tx: ReducerTx, ctx: ReducerContext<TConfig>): { readonly ok: boolean; readonly code?: string; readonly detail?: string }
  authorizeLogTarget?(state: TState | null, tx: ReducerTx, ctx: ReducerContext<TConfig>): { readonly ok: boolean; readonly code?: string; readonly detail?: string }
  verify?(
    before: Readonly<Record<string, ReducerJsonValue>>,
    after: Readonly<Record<string, ReducerJsonValue>>,
    tx: ReducerTx,
    ctx: ReducerContext<TConfig>,
  ): { readonly ok: boolean; readonly code?: string; readonly detail?: string }
  admit?(
    state: TState | null,
    input: {
      readonly logId: string
      readonly ops: readonly InterpretationFact[]
      readonly evidence?: readonly ReducerJsonValue[]
      readonly pinnedFrontier?: ReducerJsonValue
    },
    ctx: ReducerContext<TConfig>,
  ): ReducerJsonValue
}

/**
 * Zero-overhead TypeScript helper for raw Chronolog reducer modules.
 * Compiles away to an identity return while giving full type inference for
 * `state`, `tx`, `ctx`, `query`, `describe`, and `onConflict`.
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
