/**
 * Pinned programs for the domain fold: a topic's on-log `bind` register names a content-addressed
 * ES module (QuickJS, with `chronolog:sqlite`, `chronolog:cas`, `chronolog:crypto` builtins and the
 * standard library) and the fold runs it through the reducer sandbox. Reducers keep their
 * contract: `reduce(state, tx, ctx)` gets the command's input as `tx.payload` and answers
 * `{ ok, state }` or `{ ok: false, code }`; `query(state, input, ctx)` answers reads.
 */
import { bytesToHex } from '@chronolog/canonical'
import { APPLY, DEADLINES_PER_COMMAND, PHASES, type Phase, decodeAnyEntry, lazyRecord, readEntry, TopicState, TopicTree, topicView, type OutboxEmission, type WriteResult, FoldInterruptedError, RESULTS_MAX, ProgramRejectedError, wasmFuel, type DomainFoldContext, type EntryDraft, type DomainFoldHeads, type Given, type DomainProgram, type LogEntry, type TopicCommands, type UsageCounterKind, type WhoMay } from '@chronolog/kernel'
import type { DeriveHost, DomainReadSnapshot, ReducerInvocationInput, ReducerEngine, ReducerSandbox } from '@chronolog/materializer'
import { isKind } from '@chronolog/authority'
import { programStart, type ProgramStart } from '@chronolog/materializer/program-start'
import { COMMAND_WORD, DEFAULT_RUNTIME_MANIFEST, isWord, PROGRAM_WORD, validateTopicExports, type DeclaredWord, type DeclaredWords, type JsonValue, type TopicExportSpec } from '@chronolog/protocol'
import { contentResourceHashes, parseCasRef, sealedContentIds, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import type { BindRegister } from './authority-registers.js'
import { bindingProgramHash } from './named-bytes.js'
import type { BatchBinding, BatchModules } from './batch-binding.js'
import { isBatch, type BatchAccess } from './batch-config.js'
import { BATCH_INTERPRETER_REF, QUICKJS_INTERPRETER_REF, SQLITE_BUILTIN_REF } from './program-registry.js'

/** Default memory ceiling for one reducer call. */
export const PROGRAM_MAX_MEMORY_BYTES = 256 * 1024 * 1024

/** A binding's program: what the fold runs, and what a session asks it for reads. */
export interface ModuleProgram extends DomainProgram {
  readonly binding: BindRegister
  /** Declarative state-tree exports configured on the binding (`config.exports`, docs/STATE_TREE.md §5). */
  readonly exports?: Readonly<Record<string, TopicExportSpec>>
  /** What its binding has to say of its words (`bind.words`), which leaves them out where there are none. */
  wordsOf(label: string): DeclaredWords | Promise<DeclaredWords>
  /** Run the module's `query(state, input, ctx)` against a topic state. */
  query(state: unknown, input: unknown, options: ProgramQueryOptions): Promise<unknown>
}

/** The program of a binding, whichever interpreter runs it. */
export type LogProgram = ModuleProgram | BatchBinding

/**
 * What a program reads beyond its own state. A write (`reduce`, from the fold's context) and a read
 * (`query`) hand the program the same surfaces, so `ctx.query`, `ctx.can`, `ctx.via` and SQL
 * `chronolog_topic`, `chronolog_topic_query`, `chronolog_can`, `chronolog_via_head`, `chronolog_topic_last_op` and
 * `chronolog_author_last_op` answer a read as they answer a write.
 */
export interface ProgramReadContext {
  readonly label: string
  /** The topics the program may read, by name. */
  readonly topics: Readonly<Record<string, unknown>>
  /** The program hash each topic runs, so a nested read of a topic runs that topic's `query`. */
  readonly topicPrograms: ReadonlyMap<string, string>
  /** Who may do what, and where, at that moment of the log. Left out: nobody holds anything. */
  readonly whoMay?: WhoMay | undefined
  /** The domain's topic and author heads: in a write, as they stood before it. */
  readonly foldHeads: DomainFoldHeads
}

export interface ProgramQueryOptions extends ProgramReadContext {
  /** The topic asked, whose state is `state`. */
  readonly topic: string
  /** The results the queried topic keeps, for `ctx.results()`. */
  readonly results: readonly WriteResult[]
  /** Others compare the answer with their own, so it depends on nothing that this device alone has or lacks. */
  readonly shared?: boolean
  readonly maxFuel?: number
  /** Sibling domains exposed read-only via `ctx.domain(name)` during `query()` (never `reduce()`). */
  readonly domains?: Readonly<Record<string, DomainReadSnapshot>>
}

export interface ModuleProgramOptions {
  /** The binding of a program hash, so a reducer's `ctx.query(topic)` runs that topic's program. */
  readonly bindingOf?: (programHash: string, domain: string) => BindRegister | undefined
  readonly logId: string
  readonly cas: ContentAddressedStore
  readonly sandbox: ReducerEngine
  readonly maxMemoryBytes?: number
  /** Fuel for reads (`query`); defaults to the fold's per-fact ceiling. */
  readonly queryFuel?: number
  /** The `chronolog:derive` host of a binding that is granted derivations (see `bindingDerivations`): asked for by its first run, not before. */
  readonly deriveHost?: (binding: BindRegister) => DeriveHost | undefined | Promise<DeriveHost | undefined>
  /**
   * This device's author, by id: folding a fact it signed is this device's write, so its reduce
   * (and the derivations it waits on) runs as `own` work on a pooled host; any other fact's as
   * `ingest`. Scheduling only: never part of the call's result.
   */
  readonly localAuthor?: string
  /** For bindings under the interpreter `batch`. */
  readonly batch?: BatchSource
  /** What a binding of a private domain runs, where it names sealed copies: undefined until `opens` has looked (own-content.ts). */
  readonly runs?: (binding: BindRegister) => BindRegister | undefined
  readonly opens?: (binding: BindRegister) => Promise<BindRegister>
  /** What a write of a private domain that declares content lets its programs read, with it in `cas`. */
  readonly declared?: (cas: ContentAddressedStore, domain: string, write: Pick<DomainFoldContext, 'updates' | 'content' | 'effectiveTimeMs'>) => Promise<readonly string[]>
}

/**
 * The descriptors a binding may derive with: its config's `derive.descriptors` (`cas:sha256-`
 * references), or null when it asks for none (then `chronolog:derive` is not granted).
 */
export function bindingDerivations(binding: Pick<BindRegister, 'config'>): readonly string[] | null {
  const config = binding.config as { readonly derive?: { readonly descriptors?: unknown } } | null | undefined
  const list = config?.derive?.descriptors
  if (!Array.isArray(list) || list.length === 0) return null
  return list.filter((d): d is string => typeof d === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(d))
}

/** The builtins a binding gets when it names none: the runtime's defaults. */
export const DEFAULT_PROGRAM_BUILTINS: Readonly<Record<string, string>> = DEFAULT_RUNTIME_MANIFEST.builtins

/**
 * Sandbox result codes (`{ ok: false, code }`) that are the program's own outcome: the same module,
 * state and input end with the same code on every replica, so the fold commits it as a refusal.
 * - `reducer:crash`: the program threw (a JavaScript exception, a WASM trap).
 * - `vm:stack_exhausted`, `vm:fuel_exhausted`, `vm:limit`: the deterministic stack, fuel and heap
 *   budgets (the heap is measured from the heap graph, not from host memory).
 * - `vm:invalid_output`, `vm:invalid_reducer_return`: what the program returned is not a valid answer.
 * - `vm:module_load_error`, `vm:module_rejected`, `vm:missing_method:*`: the pinned module does not
 *   load, validate, or export the method (its content is present: a missing node interrupts instead).
 * - `content:undeclared`: the program opened (or returned a reference to) content its entry does not
 *   declare and its state does not reach (`ReducerInvocationInput.contentReads`), decided before any read.
 * Every other code (one this list does not know) is a fault of this device, and so is anything the
 * sandbox throws (`MissingDependencyError` for a content node it lacks, `HostFaultError` for storage or memory
 * the device failed to provide, interrupts, timeouts, a crashed runtime):
 * the fold stops before the entry (`FoldInterruptedError`) and tries it again later.
 */
const DETERMINISTIC_SANDBOX_CODES: ReadonlySet<string> = new Set([
  'reducer:crash',
  'vm:stack_exhausted',
  'vm:fuel_exhausted',
  'vm:limit',
  'vm:invalid_output',
  'vm:invalid_reducer_return',
  'vm:module_load_error',
  'vm:module_rejected',
  'content:undeclared',
])

/** Whether a sandbox result code is a deterministic outcome of the program (`DETERMINISTIC_SANDBOX_CODES`). */
export function isDeterministicSandboxCode(code: string): boolean {
  return DETERMINISTIC_SANDBOX_CODES.has(code) || code.startsWith('vm:missing_method:')
}

/** A failed sandbox answer as the fold takes it: a refusal when deterministic, else an interruption. */
function sandboxFailure(code: string, detail: string | undefined): Error {
  return isDeterministicSandboxCode(code)
    ? new ProgramRejectedError(code, detail)
    : new FoldInterruptedError({ reason: 'host-fault', detail: detail === undefined ? code : `${code}: ${detail}` })
}

/** What an entry says that may name content. */
type Says = Pick<EntryDraft, 'commands' | 'says'>

/**
 * The content an entry names: what its command inputs reference (`contentResourceHashes`:
 * `cas:` references, blob and authored-content descriptors), and the module, imports, config and initial state of the topics it binds (`bind`,
 * such as `config.derive.descriptors`), and the interpreter that a registry entry names without its body.
 */
export function namedContent(entry: Says): readonly string[] {
  return contentResourceHashes(namedValues(entry))
}

/**
 * The private content references a sealed entry carries (`sealedContentIds`: encrypted
 * manifest roots), which it declares in clear. Never a `cas:` reference: it may name plaintext.
 */
export function sealedEntryContent(entry: Says): readonly string[] {
  return sealedContentIds(namedValues(entry))
}

function namedValues({ commands = [], says = [] }: Says): unknown[] {
  const fields = ({ value }: { readonly value: unknown }, ...names: readonly string[]) =>
    value === null || typeof value !== 'object' ? [] : names.map(name => (value as Record<string, unknown>)[name] ?? null)
  return [
    ...commands.map(c => c.input),
    ...says.flatMap(s => s.relation === 'bind' || s.relation === 'rebind' ? [...fields(s, 'module', 'imports', 'config', 'state'), ...fields({ value: fields(s, 'release')[0] ?? null }, 'converter')]
      : s.relation === 'registry_entry' && (fields(s, 'registry')[0] === 'interpreter' || fields(s, 'registry')[0] === 'builtin') && fields(s, 'body')[0] === null ? fields(s, 'ref').filter(ref => ref !== BATCH_INTERPRETER_REF) : []),
  ]
}

/**
 * The content an entry declares, which its programs may read and the service holds before it settles
 * the entry, so every replica can fetch it: in a public domain what it names and its `content` part; in a
 * private one the `content` part only, which stands in clear (the service cannot read the others).
 * A private writer declares there the content its sealed parts bring in, as the ids
 * the service stores: an encrypted manifest root (`ContentReference.id`, `sealedEntryContent`),
 * never a plaintext hash (`declarations` does it). What its claims name is not among it: nobody
 * has to wait for that (`claimedContent`). One that takes another over declares what that one declares.
 */
export function declaredContent(entry: Pick<LogEntry, 'commands' | 'says' | 'content' | 'takes'>, label: string): readonly string[] {
  if (entry.takes !== null) return declaredContent(entry.takes.entry, label)
  if (label !== 'public') return entry.content
  const named = namedContent(entry)
  return entry.content.length === 0 ? named : [...new Set([...named, ...entry.content])].sort()
}

/** The same of an entry as everybody has it: of a sealed one the content it declares in clear. */
export function contentOf({ label, entry }: { readonly label: string; readonly entry?: Uint8Array }): readonly string[] {
  const outer = decodeAnyEntry(entry!)
  if (!('sealing' in outer)) return declaredContent(readEntry(outer), label)
  return ((outer.content?.part[1] ?? []) as readonly Uint8Array[]).map(bytesToHex)
}

function partitionOf(label: string): CasPartition {
  return label === 'public' ? 'public' : 'private'
}

const USAGE_KINDS: readonly UsageCounterKind[] = ['wasmOps', 'jsTicks', 'sqlSteps', 'pageReads', 'pageWrites', 'casBytes', 'bytesHashed', 'sigVerifies']

/**
 * Charge a sandbox call's reported usage to the fold's meter. The sandbox reports WASM as metered
 * instructions and debits them per `WASM_INSTRUCTIONS_PER_FUEL`, so the fold counts them in the
 * same units: a domain's `limits.fuel` buys the same WASM work on both meters.
 */
function chargeUsage(ctx: DomainFoldContext, usage: unknown): void {
  if (usage === null || typeof usage !== 'object') return
  for (const kind of USAGE_KINDS) {
    const n = (usage as Record<string, unknown>)[kind]
    if (typeof n === 'number' && n > 0) ctx.meter.charge(kind, kind === 'wasmOps' ? wasmFuel(n) : n)
  }
}

/** What reading a program's needs and words may cost (`DomainProgram.needsOf`, `wordsOf`). A rule of the log like every limit: a program that takes more has none that can be read. No entry pays for it, so it is
 * little: a `describe()` that never ends holds a device up for seconds, once for each program. */
const DESCRIBE_FUEL = 100_000

/** `describe()` says what a program is, so nothing is worked out for it: a module that asks for a derivation there gets an error, and the same everywhere. */
const NOTHING_DERIVED: DeriveHost = { answer: () => ({ error: 'DERIVE_IN_DESCRIBE' }), resolve: () => Promise.resolve() }

/**
 * The word that each command needs besides `write`, by the command's name, as a program says it of itself (`describe().commands[].needs`). What can't be
 * read as one refuses: a need that nobody heeds would be worse than a program that doesn't run.
 */
function needsIn(said: JsonValue): ReadonlyMap<string, string> {
  const invalid = (what: string): ProgramRejectedError => new ProgramRejectedError('COMMAND_NEEDS_INVALID', what)
  const commands = said !== null && typeof said === 'object' && !Array.isArray(said) ? (said as Record<string, JsonValue>)['commands'] ?? [] : []
  if (!Array.isArray(commands)) throw invalid('commands')
  const needs = new Map<string, string>()
  for (const entry of commands as readonly JsonValue[]) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) continue
    const { name, needs: word } = entry as Record<string, JsonValue>
    if (word === undefined) continue
    if (typeof name !== 'string') throw invalid('a command without a name')
    // The fold calls the phases: nobody chose to, so there is nobody to ask. A command's own word can't be given to anybody yet
    if (typeof word !== 'string' || !isWord(word) || COMMAND_WORD.test(word) || PHASES.includes(name as Phase) || (needs.get(name) ?? word) !== word) throw invalid(name)
    needs.set(name, word)
  }
  // Every command needs `write` as it is
  for (const [name, word] of needs) if (word === 'write') needs.delete(name)
  return needs
}

/** The kinds that a command or a query reads at most. */
const READS_MAX = 16
/** The kinds of narrowings (`Power.only`) that each command and each query reads, as the program says (`describe().commands[].reads`, `.queries[].reads`). Read and refused as the needs are. */
function readsIn(said: JsonValue, of: 'commands' | 'queries'): ReadonlyMap<string, readonly string[]> {
  const invalid = (what: string): ProgramRejectedError => new ProgramRejectedError('COMMAND_READS_INVALID', what)
  const entries = said !== null && typeof said === 'object' && !Array.isArray(said) ? (said as Record<string, JsonValue>)[of] ?? [] : []
  const reads = new Map<string, readonly string[]>()
  for (const entry of Array.isArray(entries) ? entries as readonly JsonValue[] : []) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) continue
    const { name, reads: kinds } = entry as Record<string, JsonValue>
    if (kinds === undefined) continue
    if (typeof name !== 'string') throw invalid(of)
    if (!Array.isArray(kinds) || kinds.length > READS_MAX || !kinds.every(isKind) || reads.has(name) || PHASES.includes(name as Phase)) throw invalid(name)
    reads.set(name, [...kinds] as string[])
  }
  return reads
}
/** What is read under all of these names: whichever of them a program goes by, it reads that. */
const readAs = (reads: ReadonlyMap<string, readonly string[]>, names: readonly unknown[]): readonly string[] =>
  names.filter(name => typeof name === 'string').map(name => reads.get(name) ?? []).reduce<readonly string[] | undefined>((all, some) => all?.filter(kind => some.includes(kind)) ?? some, undefined) ?? []

/** As many as a binding holds, and how long what people read of each may be. */
const DECLARED_MAX = 64, DECLARED_LABEL_MAX = 64
/**
 * The words that a program declares (`describe().words`): each `<ns>.<name>`, with a label for people and how far it can be lent. What can't be read refuses, as a need
 * does: whoever misspells `lend` would otherwise have a word that anybody lends on.
 */
function wordsIn(said: JsonValue): DeclaredWords {
  const invalid = (what: string): ProgramRejectedError => new ProgramRejectedError('COMMAND_WORDS_INVALID', what)
  const words = said !== null && typeof said === 'object' && !Array.isArray(said) ? (said as Record<string, JsonValue>)['words'] ?? {} : {}
  if (typeof words !== 'object' || Array.isArray(words)) throw invalid('words')
  const entries = Object.entries(words as Record<string, JsonValue>)
  if (entries.length > DECLARED_MAX) throw invalid('words')
  return Object.fromEntries(entries.map(([word, says]): [string, DeclaredWord] => {
    if (!PROGRAM_WORD.test(word) || says === null || typeof says !== 'object' || Array.isArray(says)) throw invalid(word)
    const { label, lend, ...more } = says as Record<string, JsonValue>
    if (Object.keys(more).length > 0) throw invalid(word)
    if (label !== undefined && (typeof label !== 'string' || label.length === 0 || label.length > DECLARED_LABEL_MAX)) throw invalid(word)
    if (lend !== undefined && lend !== 'never' && lend !== 'once') throw invalid(word)
    return [word, { ...(label === undefined ? {} : { label }), ...(lend === undefined ? {} : { lend }) }]
  }))
}

/** What starting a binding's program depends on: every call of it passes the same, so a start serves them all. */
function bindingStart(binding: NamedProgram, label: string, options: { readonly cas: ContentAddressedStore; readonly maxMemoryBytes?: number | undefined; readonly derives?: boolean }): ProgramStart {
  return {
    ...(options.derives === true ? { derives: true } : {}),
    imports: binding.imports,
    builtins: Object.keys(binding.builtins).length > 0 ? { ...DEFAULT_PROGRAM_BUILTINS, ...binding.builtins } : DEFAULT_PROGRAM_BUILTINS,
    moduleSpecifier: binding.module,
    exportName: binding.exportName,
    cas: options.cas,
    casPartition: partitionOf(label),
    maxMemoryBytes: options.maxMemoryBytes ?? PROGRAM_MAX_MEMORY_BYTES,
  }
}

/** The interpreter of a binding as a call names it: only one that this device wasn't built with. */
export const interpreterOf = ({ interpreterRef }: Pick<BindRegister, 'interpreterRef'>): Pick<ReducerInvocationInput, 'interpreter'> =>
  interpreterRef === QUICKJS_INTERPRETER_REF ? {} : { interpreter: interpreterRef }

/** A program as its `bind` names it. */
export type NamedProgram = Pick<BindRegister, 'module' | 'exportName' | 'imports' | 'builtins' | 'config'>

/**
 * Start the programs of a page's first view while the log is still being asked for: an app carries
 * the code it expects the log to bind, so its first fold finds the programs compiled and SQLite
 * open instead of waiting for both. Only time is saved: a log that binds another version runs that
 * one, and what was started for this one is never used. One program after another, in the order
 * given, stopping at `signal` (the log answered with other programs); one that does not start here
 * is left to its first call.
 */
export async function startPrograms(programs: readonly NamedProgram[], options: { readonly cas: ContentAddressedStore; readonly sandbox: ReducerEngine; readonly label?: string; readonly signal?: AbortSignal }): Promise<void> {
  for (const program of programs) {
    if (options.signal?.aborted === true || options.sandbox.disposed) return
    const start = bindingStart(program, options.label ?? 'public', { cas: options.cas, derives: bindingDerivations(program) !== null })
    await options.sandbox.invoke(programStart(start)).catch(() => { /* its first call says why */ })
    // Whatever waits (the log's answer, a click) goes before the next one
    await new Promise<void>(resolve => { setTimeout(resolve, 0) })
  }
}

/** A fold program for one on-log binding. */
export function createModuleProgram(binding: BindRegister, options: ModuleProgramOptions): ModuleProgram {
  if (binding.programHash !== bindingProgramHash(binding)) throw new Error('PROGRAM_BINDING_HASH_MISMATCH')
  if (binding.interpreterRef === BATCH_INTERPRETER_REF) throw new Error(`BATCH_PROGRAM_NOT_READY:${binding.programHash}`)
  type Nested = NonNullable<ReducerInvocationInput['topicBindings']>[string]
  /** What a nested read of a topic runs, one object for each program: a worker is sent it once. */
  const nestedOf = new Map<string, Nested>()
  const nested = (hash: string): Nested | undefined => {
    const known = nestedOf.get(hash)
    if (known !== undefined) return known
    const b = options.bindingOf?.(hash, binding.domain)
    if (b === undefined) return undefined
    const made: Nested = {
      module: b.module,
      export: b.exportName,
      ...interpreterOf(b),
      ...(b.config !== undefined ? { config: b.config as JsonValue } : {}),
      ...(b.imports !== run!.imports && JSON.stringify(b.imports) !== JSON.stringify(run!.imports) ? { imports: b.imports } : {}),
      ...(Object.keys(b.builtins).length > 0 ? { builtins: { ...DEFAULT_PROGRAM_BUILTINS, ...b.builtins } } : {}),
    }
    nestedOf.set(hash, made)
    return made
  }
  const programAt = (programs: ReadonlyMap<string, string>, topic: string): Nested | undefined => {
    const hash = programs.get(topic)
    return hash === undefined ? undefined : nested(hash)
  }
  const topicBindings = (programs: ReadonlyMap<string, string>): ReducerInvocationInput['topicBindings'] => options.bindingOf === undefined ? undefined
    : lazyRecord({ has: topic => programAt(programs, topic) !== undefined, names: () => programs.keys(), get: topic => programAt(programs, topic)! })
  let run = options.runs === undefined ? binding : options.runs(binding)
  // One host per binding: its answers serve every fold of it (re-runs, later parts, candidates)
  let derive: DeriveHost | undefined, ready = false, opening: Promise<void> | null = null
  const unsealed = async (): Promise<void> => { run ??= await options.opens!(binding) }
  /** What a run needs besides its state. Asked for by the first one: a page that shows a topic without running it loads nothing for that. */
  const opened = () => opening ??= (async () => {
    await unsealed()
    derive = await options.deriveHost?.(run!)
    ready = true
  })().finally(() => { opening = null })
  // One invocation shape for writes and reads: only the method, its input and `tx` differ
  const base = ({ label, topics, topicPrograms, whoMay, foldHeads }: ProgramReadContext) => {
    const bindings = topicBindings(topicPrograms)
    return {
      ...bindingStart(run!, label, options),
      ...interpreterOf(run!),
      // A module that imports `chronolog:derive` loads for reads too
      ...(derive !== undefined ? { derive } : {}),
      // The binding's signed config, deep-frozen as `ctx.config` (part of the program hash)
      ...(run!.config !== undefined ? { config: run!.config as JsonValue } : {}),
      logId: options.logId,
      topics: topics as Readonly<Record<string, JsonValue>>,
      foldHeads,
      reportUsage: true,
      ...(bindings !== undefined ? { topicBindings: bindings } : {}),
      ...(whoMay !== undefined ? { whoMay } : {}),
    }
  }

  /** What a program says of itself: the word that each command needs, the kinds of narrowings that its commands and queries read, and the words that it declares. */
  interface Described { readonly needs: ReadonlyMap<string, string>; readonly commandReads: ReadonlyMap<string, readonly string[]>; readonly queryReads: ReadonlyMap<string, readonly string[]>; readonly words: DeclaredWords }
  let says: Described | ProgramRejectedError | undefined, reading: Promise<Described | ProgramRejectedError> | null = null
  /**
   * What the program says of its commands and words, or why that can't be read. It rests on the program alone: it is told of no topic, log, entry or right, and
   * content it reads has to be its own, so every device comes to the same. What this device lacks throws, and is asked for again.
   */
  const readSays = async (label: string): Promise<Described | ProgramRejectedError> => {
    // What runs processes isn't loaded for this: nothing is derived here
    await unsealed()
    const res = await options.sandbox.invoke({
      ...bindingStart(run!, label, options), ...interpreterOf(run!),
      ...(options.deriveHost === undefined || bindingDerivations(run!) === null ? {} : { derive: NOTHING_DERIVED }),
      ...(run!.config === undefined ? {} : { config: run!.config as JsonValue }),
      method: 'describe', logId: null, state: null, payload: null, topics: {}, readOnly: true, contentReads: { declared: [] }, maxFuel: DESCRIBE_FUEL,
    })
    // It may refuse under any code it likes: what fails on this device alone is thrown
    if (!res.ok) return res.code === 'vm:missing_method:describe' ? { needs: new Map<string, string>(), commandReads: new Map<string, readonly string[]>(), queryReads: new Map<string, readonly string[]>(), words: {} } : new ProgramRejectedError(res.code, res.detail)
    try { return { needs: needsIn(res.value), commandReads: readsIn(res.value, 'commands'), queryReads: readsIn(res.value, 'queries'), words: wordsIn(res.value) } } catch (error) {
      if (error instanceof ProgramRejectedError) return error
      throw error
    }
  }
  /** `of` what it says, at once where that was read before. What can't be read refuses whoever asks. */
  const said = <T>(label: string, of: (all: Described) => T): T | Promise<T> => {
    const told = (all: Described | ProgramRejectedError): T => {
      if (all instanceof ProgramRejectedError) throw all
      return of(all)
    }
    if (says !== undefined) return told(says)
    reading ??= readSays(label).then(all => says = all).finally(() => { reading = null })
    return reading.then(told)
  }

  /** An entry names its command up to three times, and which of them a program goes by is its own affair. */
  const namesOf = (command: string, input: unknown): readonly unknown[] => {
    const named = input as { readonly command?: unknown; readonly action?: unknown } | null | undefined
    return [command, named?.command, named?.action]
  }

  /** The kinds that a run under these names reads. It is looked up only where some power of the log is narrowed: another run has nothing to read, and pays for no `describe()`. */
  const readsNow = async (whoMay: WhoMay | undefined, label: string, of: 'commandReads' | 'queryReads', names: readonly unknown[]): Promise<readonly string[]> =>
    whoMay?.narrowed === true ? said(label, all => readAs(all[of], names)) : []

  const instances = (binding.config as { instanceCommands?: unknown } | null)?.instanceCommands
  // `config.results`: how many of its commands' results the topic keeps (kernel `DomainProgram.results`);
  // signed with the binding, so every replica keeps the same. A malformed one is ignored, as unknown config is
  const results = (binding.config as { results?: unknown } | null)?.results
  // `config.takesFrom`: the topics whose writes this one takes (kernel `DomainProgram.takesFrom`)
  const takesFrom = (binding.config as { takesFrom?: unknown } | null)?.takesFrom
  // `config.phases`: what it says of the writes to the topics below its own (kernel `Phase`)
  const phases = (binding.config as { phases?: unknown } | null)?.phases
  // `config.takesOutboxFrom`: the cross-domain / cross-log senders whose outbox deliveries this topic accepts
  const takesOutboxFrom = (binding.config as { takesOutboxFrom?: unknown } | null)?.takesOutboxFrom
  // `config.clockBehindMs`: how old the clock may be that a run saw (kernel `DomainProgram.clockBehindMs`)
  const clockBehindMs = (binding.config as { clockBehindMs?: unknown } | null)?.clockBehindMs
  // `config.exports`: declarative state-tree exports (docs/STATE_TREE.md §5)
  const exportsSpec = validateTopicExports((binding.config as { exports?: unknown } | null)?.exports)
  return {
    ...(Array.isArray(instances) && instances.every((v): v is string => typeof v === 'string') ? { instanceCommands: instances } : {}),
    // `config.approves`: only entries whose author was asked (kernel `DomainProgram.approves`)
    ...((binding.config as { approves?: unknown } | null)?.approves === true ? { approves: true } : {}),
    ...(Array.isArray(takesFrom) && takesFrom.every((v): v is string => typeof v === 'string') ? { takesFrom } : {}),
    ...(Array.isArray(phases) && phases.length > 0 && phases.every((v): v is Phase => PHASES.includes(v as Phase)) ? { phases } : {}),
    ...(Array.isArray(takesOutboxFrom) && takesOutboxFrom.every((v): v is string => typeof v === 'string') ? { takesOutboxFrom } : {}),
    ...(Number.isSafeInteger(clockBehindMs) && (clockBehindMs as number) > 0 ? { clockBehindMs: clockBehindMs as number } : {}),
    ...(exportsSpec !== null ? { exports: exportsSpec } : {}),
    hash: binding.programHash,
    parallel: true,
    wellFormed: true,
    ...(Number.isSafeInteger(results) && (results as number) >= 0 && (results as number) <= RESULTS_MAX ? { results: results as number } : {}),
    binding,
    needsOf: (command, input, label) => said(label, ({ needs }) => [...new Set(namesOf(command, input).flatMap(name => (typeof name === 'string' ? needs.get(name) : undefined) ?? []))]),
    readsOf: (command, input, label) => said(label, ({ commandReads }) => readAs(commandReads, namesOf(command, input))),
    wordsOf: label => said(label, ({ words }) => words),
    async reduce(state, command, input, ctx) {
      // Programs find their command in the input too: there as well, only the fold hands on what another topic sent
      const asked = input as { readonly command?: unknown; readonly action?: unknown } | null | undefined
      if (ctx.from === undefined && (asked?.command === APPLY || asked?.action === APPLY)) throw new ProgramRejectedError(`APPLY_ONLY_BY_FOLD:${ctx.topic}`)
      if (Array.isArray(phases) && [asked?.command, asked?.action].some(said => said !== undefined && said !== command && phases.includes(said))) throw new ProgramRejectedError(`PHASE_ONLY_BY_FOLD:${ctx.topic}`)
      if (!ready) await opened()
      const host = derive
      const declared = ctx.label === 'public' || ctx.content.length === 0 || options.declared === undefined ? declaredContent({ commands: ctx.updates, says: [], content: ctx.content, takes: null }, ctx.label)
        : await options.declared(options.cas, binding.domain, ctx)
      // What it reads counts for this run alone: what another topic's program asks of a right is its own run
      const reads = PHASES.includes(command as Phase) ? [] : await readsNow(ctx.whoMay, ctx.label, 'commandReads', namesOf(command, input))
      const invocation: ReducerInvocationInput = {
        ...base({ label: ctx.label, topics: ctx.readableTopics(), topicPrograms: ctx.topicPrograms(), whoMay: ctx.whoMay, foldHeads: ctx.foldHeads() }),
        ...(ctx.lawShown === undefined ? {} : { lawShown: (program: string, law: string) => ctx.lawShown!(program, law) }),
        // A step runs only on state that stays: where the fold may still change what this read, it reads again first
        ...(host === undefined ? {} : { derive: {
          answer: (request, view, factId) => host.answer(request, view, factId),
          resolve: async (request, view, factId, resolving) => {
            if (host.answer(request, view) === undefined) ctx.beforeWork()
            await host.resolve(request, view, factId, { ...resolving, beforeWork: doubted => { ctx.beforeWork(doubted) } })
          },
        } }),
        method: 'reduce',
        ...(reads.length > 0 ? { reads } : {}),
        topic: ctx.topic,
        ...(ctx.updateIndex > 0 ? { earlierResults: ctx.updates.slice(0, ctx.updateIndex).map((_, i) => (ctx.resultOf(i) ?? null) as JsonValue) } : {}),
        state: (state ?? null) as JsonValue,
        payload: (input ?? null) as JsonValue,
        // `opId` names this command, and nobody else can make one of the same name (`commandIdOf`); a write signed again
        // keeps it. `operationId` is whatever its author called the request, `factId` the entry
        tx: {
          logId: options.logId,
          opId: ctx.opId,
          ...(ctx.from !== undefined ? { from: ctx.from } : {}),
          // The entry's id: what the fold's last writes name once it is accepted (`ctx.topicLastOpId`)
          factId: ctx.factId,
          author: ctx.authorHex,
          authorTimestampMs: ctx.effectiveTimeMs,
          clockMs: ctx.clockMs,
          operationId: ctx.request.id,
          intent: command,
          visibility: ctx.label === 'public' ? 'public' : 'encrypted',
          // What the topics above say to it (`admit`)
          ...(ctx.above.length > 0 ? { above: ctx.above.map(({ topic, given }) => ({ topic, given: given as JsonValue })) } : {}),
          // What it shows of other logs, checked
          ...(ctx.shown.length > 0 ? { shown: ctx.shown.map(givenJson) } : {}),
          // The entry's commands and this one's place among them
          updates: ctx.updates.map(u => ({ topic: u.topic, input: u.input instanceof Uint8Array ? bytesToHex(u.input) : (u.input ?? null) as JsonValue })),
          updateIndex: ctx.updateIndex,
          // A guest writes by a power for `@anyone`, for a group of whoever signs in, or for its key, and is no member: programs tell them apart
          ...(ctx.guest !== undefined ? { guest: { account: ctx.guest.account, ...(ctx.guest.displayName !== undefined ? { displayName: ctx.guest.displayName } : {}) } } : {}),
          // The account the author signed in as, member or guest: one person's devices share it
          ...(ctx.account !== undefined ? { account: ctx.account } : {}),
          // What the log knows of the author beside that: an agent's account, and more than a sign-in to say whose the key is
          ...(ctx.agent === true ? { agent: true } : {}),
          // Who answers for that agent
          ...(ctx.answers !== undefined ? { answers: ctx.answers } : {}),
          ...(ctx.confirmed === true ? { confirmed: true } : {}),
          // Present where the log lets something of this topic change only with an approval: whether this entry has one
          ...(ctx.approved !== undefined ? { approved: ctx.approved } : {}),
          // Which vote on a proposal of the log this is of, and who speaks
          ...(ctx.ballot !== undefined ? { ballot: ctx.ballot } : {}),
        },
        named: [...new Set([...ctx.updates.map(u => u.topic), ...ctx.expects])],
        readOnly: false,
        maxFuel: Math.max(1, ctx.meter.remaining),
        priority: options.localAuthor !== undefined && ctx.authorHex === options.localAuthor ? 'own' : 'ingest',
        // What another topic sent names only content that its program could read, or made
        contentReads: { declared: [...declared,
          ...(ctx.from !== undefined ? contentResourceHashes([input ?? null]) : [])] },
      }
      const res = await options.sandbox.invoke(invocation)
      chargeUsage(ctx, res.usage)
      if (!res.ok) throw sandboxFailure(res.code, res.detail)
      const out = res.value
      if (out === null || typeof out !== 'object' || Array.isArray(out) || typeof (out as Record<string, unknown>)['ok'] !== 'boolean') {
        throw new ProgramRejectedError('vm:invalid_reducer_return')
      }
      const rec = out as Record<string, JsonValue>
      if (rec['ok'] !== true) {
        throw new ProgramRejectedError(typeof rec['code'] === 'string' && rec['code'].length > 0 ? rec['code'] : 'reducer:rejected',
          typeof rec['detail'] === 'string' ? rec['detail'] : undefined, res.lacks)
      }
      // `applies`: commands for other topics, which the fold hands them right after this part and checks (derived applies)
      const applies = rec['applies'] as unknown as readonly TopicCommands[] | undefined
      // `outbox`: async cross-domain / cross-log messages committed under `out/<receiver>/<id>`
      const outbox = rec['outbox'] as unknown as readonly OutboxEmission[] | undefined
      // `keep: true`: the state is as it was; `result`: what the command answers, which the topic keeps
      const { keep, result, deadline } = rec
      if (keep !== undefined && keep !== true) throw new ProgramRejectedError('vm:invalid_reducer_return', 'keep')
      return {
        state: keep === true || rec['state'] === undefined ? null : rec['state'],
        ...(keep === true ? { keep: true } : {}),
        ...(result !== undefined ? { result } : {}),
        ...(applies !== undefined ? { applies } : {}),
        ...(outbox !== undefined ? { outbox } : {}),
        ...(deadline === undefined ? res.deadlines === undefined ? {} : { deadlines: res.deadlines } : { deadlines: { set: [...res.deadlines?.set ?? [], ...timesOf(deadline)], relied: res.deadlines?.relied ?? [] } }),
      }
    },
    async query(state, input, queryOptions) {
      if (!ready) await opened()
      const named = input as { readonly query?: unknown; readonly command?: unknown; readonly action?: unknown } | null | undefined
      // A program of which that can't be read answers as one that reads none
      const reads = await readsNow(queryOptions.whoMay, queryOptions.label, 'queryReads', [named?.query, named?.command, named?.action]).catch((error: unknown) => {
        if (error instanceof ProgramRejectedError) return []
        throw error
      })
      const res = await options.sandbox.invoke({
        ...base(queryOptions),
        ...(reads.length > 0 ? { reads } : {}),
        domainLabel: queryOptions.label,
        ...(queryOptions.domains === undefined ? {} : { domains: queryOptions.domains }),
        method: 'query',
        topic: queryOptions.topic,
        results: queryOptions.results as unknown as JsonValue,
        state: (state ?? null) as JsonValue,
        payload: (input ?? null) as JsonValue,
        readOnly: true,
        ...(queryOptions.shared === true ? {} : { ownRead: true }),
        maxFuel: queryOptions.maxFuel ?? options.queryFuel ?? 10_000_000,
      })
      if (!res.ok) throw new ProgramRejectedError(res.code, res.detail, res.lacks)
      return res.value
    },
  }
}

/** `deadline` in an answer: a time, or several. */
function timesOf(deadline: JsonValue): readonly number[] {
  const times = Array.isArray(deadline) ? deadline : [deadline]
  if (times.length > DEADLINES_PER_COMMAND || !times.every((t): t is number => Number.isSafeInteger(t))) throw new ProgramRejectedError('vm:invalid_reducer_return', 'deadline')
  return times
}

/** What a write shows of another log, for a program that takes JSON: bytes as lowercase hex, and a whole number beyond what JSON holds as text. */
function givenJson({ of, root, by, rows, zk }: Given): JsonValue {
  const plain = (v: unknown): JsonValue => v instanceof Uint8Array ? bytesToHex(v) : typeof v === 'bigint' ? String(v) : Array.isArray(v) ? v.map(plain) : (v ?? null) as JsonValue
  return {
    of: plain(of), root: bytesToHex(root), by: by === null ? null : { throughMs: by.throughMs, authorityMs: by.authorityMs, step: { number: by.step.number, hash: by.step.hash }, weight: by.weight },
    rows: rows.map(({ path, found, value, taken }) => ({ path: plain(path), found, value: plain(value), taken: plain(taken) })),
    ...(zk === undefined ? {} : {
      zk: {
        verifier: zk.verifier,
        shape: zk.shape,
        anchorPath: plain(zk.anchorPath),
        depth: zk.depth,
        listRoot: bytesToHex(zk.listRoot),
        mark: bytesToHex(zk.mark),
        scope: bytesToHex(zk.scope),
        cohortsMask: String(zk.cohortsMask),
        forbiddenCohortsMask: String(zk.forbiddenCohortsMask),
        validAtMinute: zk.validAtMinute,
        secretBeforeMinute: zk.secretBeforeMinute,
        memberSinceMaxMinute: zk.memberSinceMaxMinute,
        least: String(zk.least),
        msgKind: zk.msgKind,
        to: zk.to,
        purpose: bytesToHex(zk.purpose),
        taken: plain(zk.taken),
      },
    }),
  }
}

/** What runs batch programs: loaded when a binding needs it, and one for all that fold a log, so they share compiled modules. */
export class BatchSource {
  #loaded: Promise<{ readonly BatchBinding: typeof BatchBinding; readonly modules: BatchModules }> | null = null
  constructor(readonly cas: ContentAddressedStore, readonly access: BatchAccess) {}
  load(): Promise<{ readonly BatchBinding: typeof BatchBinding; readonly modules: BatchModules }> {
    this.#loaded ??= Promise.all([import('./batch-binding.js'), this.access.topicsReady()]).then(([{ BatchBinding, BatchModules }]) => ({ BatchBinding, modules: new BatchModules(this.cas, this.access) }))
    this.#loaded.catch(() => { this.#loaded = null })
    return this.#loaded
  }
}

/**
 * Programs by binding, built once each. A binding's module and imports must be in the CAS (pulled
 * with the log's content); `missing` names what is not, so a session fetches it and asks again.
 */
/** A session's programs: their derivations run too, so their sandbox is a host's. */
export type SessionProgramOptions = ModuleProgramOptions & { readonly sandbox: ReducerSandbox }

export class ModulePrograms {
  readonly #programs = new Map<string, LogProgram>()
  readonly options: SessionProgramOptions
  constructor(options: SessionProgramOptions) {
    this.options = { ...options, bindingOf: (hash, domain) => { const program = this.get(hash, domain); return program === undefined || isBatch(program) ? undefined : this.#runs(program.binding) } }
  }

  #runs(binding: BindRegister): BindRegister { return this.options.runs?.(binding) ?? binding }

  /** A domain's program for `programHash` (a hash names code; derivation grants and claims belong to one domain). */
  get(programHash: string, domain: string): LogProgram | undefined {
    return this.#programs.get(JSON.stringify([domain, programHash]))
  }

  /** The program for `binding`, ready to be folded with. */
  async prepare(binding: BindRegister): Promise<LogProgram> {
    if (binding.interpreterRef !== BATCH_INTERPRETER_REF || this.options.batch === undefined) return this.forBinding(binding)
    const { BatchBinding, modules } = await this.options.batch.load(), key = JSON.stringify([binding.domain, binding.programHash]), held = this.#programs.get(key)
    const program = isBatch(held) ? held : new BatchBinding(await this.options.opens?.(binding) ?? binding, { logId: this.options.logId, modules })
    this.#programs.set(key, program)
    await program.ready()
    return program
  }

  /** The program for `binding`, created on first use, or the batch program that was prepared. */
  forBinding(binding: BindRegister): LogProgram {
    // The program hash describes immutable code/config, not execution scope. Derivation
    // grants, claims and private-domain refusal callbacks belong to one domain.
    const key = JSON.stringify([binding.domain, binding.programHash])
    let program = this.#programs.get(key)
    if (program === undefined) {
      program = createModuleProgram(binding, this.options)
      this.#programs.set(key, program)
    }
    return program
  }

  /** A program that is only asked what it says of itself: the one that is there, or one that isn't kept. One kept from here would run later under a binding that nobody has made yet. */
  describing(binding: BindRegister): LogProgram {
    return this.get(binding.programHash, binding.domain) ?? createModuleProgram(binding, this.options)
  }

  /** Every program created so far for `domain`'s bindings. */
  *ofDomain(domain: string): IterableIterator<LogProgram> {
    for (const program of this.#programs.values()) if (program.binding.domain === domain) yield program
  }

  /** Lazy nested-query bindings for `domain`, used by read-only cross-domain `ctx.domain(d).query()`. */
  bindingsFor(domain: string, programs: ReadonlyMap<string, string>): ReducerInvocationInput['topicBindings'] {
    type Nested = NonNullable<ReducerInvocationInput['topicBindings']>[string]
    const cache = new Map<string, Nested>()
    const lookup = (topic: string): Nested | undefined => {
      const hash = programs.get(topic)
      if (hash === undefined) return undefined
      let known = cache.get(hash)
      if (known === undefined) {
        const prog = this.get(hash, domain)
        if (prog === undefined || isBatch(prog)) return undefined
        const b = this.#runs(prog.binding)
        known = {
          module: b.module,
          export: b.exportName,
          ...interpreterOf(b),
          ...(b.config !== undefined ? { config: b.config as JsonValue } : {}),
          imports: b.imports,
          ...(Object.keys(b.builtins).length > 0 ? { builtins: { ...DEFAULT_PROGRAM_BUILTINS, ...b.builtins } } : {}),
        }
        cache.set(hash, known)
      }
      return known
    }
    return lazyRecord({ has: topic => lookup(topic) !== undefined, names: () => programs.keys(), get: topic => lookup(topic)! })
  }

  /** Interpreters that the CAS has whole. */
  readonly #interpretersHere = new Set<string>()
  /** Foreign heavy builtins that the CAS has whole. */
  readonly #builtinsHere = new Set<string>()

  /**
   * Content hashes of the binding's module, import targets, interpreter and any foreign builtins absent from the CAS. `begins`: and of what a batch program begins with, for whoever fetches all of it at once.
   * Nobody else waits for that: where a state is there already, nothing begins (`BatchBinding.first` asks for it where something does).
   */
  async missing(binding: BindRegister, begins = false): Promise<readonly string[]> {
    const { module, imports } = this.#runs(binding), refs = new Set<string>([module, ...Object.values(imports)])
    if (begins && binding.interpreterRef === BATCH_INTERPRETER_REF && typeof binding.initialState === 'string') refs.add(binding.initialState)
    const converter = binding.takes?.migrationProgram
    for (const ref of [converter?.pkgRef, converter?.testPkgRef]) if (ref !== undefined) refs.add(ref)
    const absent: string[] = []
    for (const ref of refs) {
      const m = /^cas:sha256-([0-9a-f]{64})$/u.exec(ref)
      if (m === null) continue
      if (!(await this.options.cas.ensureLoaded(m[1]!))) absent.push(m[1]!)
    }
    const { interpreter } = binding.interpreterRef === BATCH_INTERPRETER_REF ? {} : interpreterOf(binding)
    if (interpreter !== undefined && !this.#interpretersHere.has(interpreter)) {
      if (await (await import('./body-in-log.js')).bodyIsHere(this.options.cas, interpreter)) this.#interpretersHere.add(interpreter)
      else absent.push(parseCasRef(interpreter))
    }
    const sqliteRef = binding.builtins['chronolog:sqlite']
    if (sqliteRef !== undefined && sqliteRef !== SQLITE_BUILTIN_REF && /^cas:sha256-[0-9a-f]{64}$/u.test(sqliteRef) && !this.#builtinsHere.has(sqliteRef)) {
      if (await (await import('./body-in-log.js')).bodyIsHere(this.options.cas, sqliteRef)) this.#builtinsHere.add(sqliteRef)
      else absent.push(parseCasRef(sqliteRef))
    }
    return absent
  }
}


/** A pinned state's topics as a query reads them, `note` told each. */
export function queryTopics(states: ReadonlyMap<string, unknown>, note?: (name: string) => void): Readonly<Record<string, unknown>> {
  const raw = (name: string): unknown => states instanceof TopicState ? states.raw(name) : states.get(name)
  return topicView({
    size: states.size,
    // A batch program's topic has nothing to read here: only its module knows what it says
    has: name => states.has(name) && !(raw(name) instanceof TopicTree),
    names: () => [...states.keys()].filter(name => !(raw(name) instanceof TopicTree)),
    raw,
    ...(note === undefined ? {} : { note }),
  }, (_, name) => states.get(name))
}
