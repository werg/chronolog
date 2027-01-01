/** Decides about `setReducer` (docs/TOPIC_TREE.md). Loaded with the first one: most pages never see any. */
import { encodeKernelCbor, type OwnTopic, type ReducerAsked, type ReducerDecision } from '@chronolog/kernel'
import { isTemplate, isTopicName } from '@chronolog/canonical'
import { isBindConfig } from './datalog-authority.js'
import { bindingProgramHash } from './named-bytes.js'
import { BATCH_INTERPRETER_REF, DEFAULT_INTERPRETER } from './program-registry.js'

/** A reducer as `setReducer` names it: what a `bind` of the log's authority names too. */
export interface ReducerProgram {
  readonly module: string
  readonly exportName: string
  readonly imports: Readonly<Record<string, string>>
  readonly builtins: Readonly<Record<string, string>>
  readonly config?: unknown
  /** A name that the domain lists. */
  readonly interpreter: string
}

/** The input of `setReducer`. */
export interface SetReducerInput {
  readonly program?: ReducerProgram
  /** What a new topic begins with. */
  readonly state?: unknown
  /** The reducer that this one replaces, as its author saw it. Without it the topic is new. */
  readonly from?: { readonly programHash: string; readonly revision: number }
  /** Nobody changes the reducer after this. */
  readonly sealed?: true
  /** Whose the topic is from now on: `acct:…` or `pid:…`. */
  readonly owner?: string
  /** Who may introduce topics right below it (`OwnTopic.below`). */
  readonly below?: 'owner' | 'writers'
}

/**
 * What is kept of an introduced reducer: its program and the hash of the interpreter that its name stood for. The hash alone: a state holds all content that it
 * names, and the standard interpreter comes with a device, so a log needn't have it.
 */
export interface KeptProgram extends ReducerProgram { readonly interpreterHash: string }

const CAS = /^cas:sha256-[0-9a-f]{64}$/u, OWNER = /^(?:pid:[0-9a-f]{64}|acct:[^\s\0]{1,256})$/u, HASH = /^[0-9a-f]{64}$/u
/** The most bytes that stand beside a topic: every device keeps them for each. A program's code lies in content. */
const MAX_PROGRAM_BYTES = 64 * 1024
const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> => v !== null && typeof v === 'object' && !Array.isArray(v)
const areNames = (v: unknown, value: (s: string) => boolean): v is Readonly<Record<string, string>> => isRecord(v) && Object.values(v).every(s => typeof s === 'string' && value(s))
const only = (v: Readonly<Record<string, unknown>>, keys: readonly string[]): boolean => Object.keys(v).every(key => keys.includes(key))

function readProgramOf(v: unknown): ReducerProgram | null {
  if (!isRecord(v) || !only(v, ['module', 'exportName', 'imports', 'builtins', 'config', 'interpreter'])) return null
  const { module, exportName = 'default', imports = {}, builtins = {}, config, interpreter = DEFAULT_INTERPRETER } = v
  if (typeof module !== 'string' || !CAS.test(module) || typeof exportName !== 'string' || typeof interpreter !== 'string' || !areNames(imports, s => CAS.test(s)) || !areNames(builtins, () => true)) return null
  if (config !== undefined && config !== null && !isBindConfig(config)) return null
  return { module, exportName, imports, builtins, interpreter, ...(config === undefined || config === null ? {} : { config }) }
}

function readInput(v: unknown): SetReducerInput | null {
  if (!isRecord(v) || !only(v, ['program', 'state', 'from', 'sealed', 'owner', 'below'])) return null
  const { program, state, from, sealed, owner, below } = v, read = program === undefined ? undefined : readProgramOf(program)
  if (read === null || (sealed !== undefined && sealed !== true) || (owner !== undefined && (typeof owner !== 'string' || !OWNER.test(owner))) || (below !== undefined && below !== 'owner' && below !== 'writers')) return null
  if (from !== undefined && (!isRecord(from) || !only(from, ['programHash', 'revision']) || typeof from['programHash'] !== 'string' || !HASH.test(from['programHash']) || !Number.isSafeInteger(from['revision']))) return null
  return { ...(read === undefined ? {} : { program: read }), ...(state === undefined ? {} : { state }), ...(from === undefined ? {} : { from: from as unknown as NonNullable<SetReducerInput['from']> }),
    ...(sealed === undefined ? {} : { sealed }), ...(owner === undefined ? {} : { owner }), ...(below === undefined ? {} : { below }) }
}

/**
 * The topics whose commands a new reducer may say it takes (`config.takesFrom`): those that are there, whose reducers whoever introduces it can look at,
 * and those below its own. Else somebody could introduce a topic of that name later, and send some. Who may `bind` names any, as a binding does.
 */
const takesUnknown = ({ topic, has }: ReducerAsked, config: unknown): boolean => {
  const from = isRecord(config) ? config['takesFrom'] : undefined
  return Array.isArray(from) && from.some(name => typeof name === 'string' && !name.startsWith(`${topic}/`) && !name.includes('*') && !has(name))
}

export function decide(asked: ReducerAsked): ReducerDecision {
  const { topic, author, account, rules, was, above } = asked, input = readInput(asked.input)
  if (input === null || !isTopicName(topic) || isTemplate(topic)) return { refused: 'REDUCER_MALFORMED' }
  const who = rules.introduces?.(author, account, topic)
  // What the log bound by its authority changes there alone
  if (rules.reserved?.(topic, who?.binds) === true) return { refused: 'REDUCER_IS_THE_LOGS' }
  if (who === undefined) return { refused: 'REDUCER_UNAUTHORIZED' }
  const mine = (own: OwnTopic): boolean => who.holds && ((who.trusted && own.owner === who.owner) || own.with === who.key || own.owner === who.key)
  let kept: KeptProgram | undefined, programHash = was?.programHash
  if (input.program !== undefined) {
    const interpreterRef = rules.interpreter?.(input.program.interpreter) ?? null
    // A batch program needs all topics it may ever use bound to it, which is for the log to say
    if (interpreterRef === null || interpreterRef === BATCH_INTERPRETER_REF) return { refused: 'REDUCER_INTERPRETER' }
    if (!who.binds && takesUnknown(asked, input.program.config)) return { refused: 'REDUCER_TAKES_UNKNOWN' }
    kept = { ...input.program, interpreterHash: interpreterRef.slice('cas:sha256-'.length) }
    if (encodeKernelCbor(kept).length > MAX_PROGRAM_BYTES) return { refused: 'REDUCER_TOO_LARGE' }
    programHash = bindingProgramHash({ ...input.program, interpreterRef })
  }
  if (was === undefined) {
    if (kept === undefined || input.from !== undefined) return { refused: 'REDUCER_NOT_THERE' }
    if (asked.there) return { refused: 'TOPIC_EXISTS' }
    // Whoever has a name has a say in all below it, and those who made something there didn't ask for that
    if (!who.binds && asked.over) return { refused: 'REDUCER_ABOVE_OTHERS' }
    if (!who.binds && !(who.holds && who.free && (above === undefined || above.below === 'writers' || mine(above)))) return { refused: 'REDUCER_UNAUTHORIZED' }
    return {
      own: { programHash: programHash!, program: kept, owner: input.owner ?? who.owner, with: who.trusted || input.owner !== undefined ? null : who.key, revision: 0, sealed: input.sealed === true, below: input.below ?? 'owner' },
      state: input.state ?? {},
    }
  }
  const changes = kept !== undefined && programHash !== was.programHash
  // Twice the same introduction is one, whoever's word came first
  if (kept !== undefined && input.from === undefined && (changes || !mine(was))) return { refused: 'TOPIC_EXISTS' }
  if (!who.binds && !mine(was)) return { refused: 'REDUCER_UNAUTHORIZED' }
  if (changes && was.sealed) return { refused: 'REDUCER_SEALED' }
  if (changes && (input.from?.programHash !== was.programHash || input.from.revision !== was.revision)) return { refused: 'REDUCER_STALE' }
  return { own: {
    ...was, ...(changes ? { programHash: programHash!, program: kept, revision: was.revision + 1 } : {}),
    sealed: was.sealed || input.sealed === true, below: input.below ?? was.below, ...(input.owner === undefined ? {} : { owner: input.owner, with: null }),
  } }
}
