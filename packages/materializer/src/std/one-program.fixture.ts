import { utf8 } from '@chronolog/canonical'
import type { Lacks, WhoMay } from '@chronolog/kernel'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { DeriveHost } from '../derive-bridge.js'
import { QuickJsSandbox, type ReducerInvocationInput } from '../quickjs-sandbox.js'
import { seedStandardModules, standardProgramSource } from '../std-modules.js'
import { mayAll } from '../who-may.fixture.js'

const LOG = 'ab'.repeat(32), SQLITE = DEFAULT_RUNTIME_MANIFEST.builtins['chronolog:sqlite']!
/** Nothing is derived or stored in tables here: a program that gets that far has let its author in. */
const NO_DERIVATIONS: DeriveHost = { answer: () => undefined, resolve: () => Promise.reject(new Error('NO_DERIVATIONS')) }

export interface ProgramDescription {
  readonly commands: readonly { readonly name: string; readonly description: string; readonly input: JsonValue; readonly needs?: string; readonly reads?: readonly string[] }[]
}
export interface ProgramAnswer { readonly ok: boolean; readonly code?: string; readonly state?: JsonValue; readonly lacks?: Lacks }
interface Call {
  readonly state?: JsonValue
  readonly topics?: Record<string, JsonValue>
  readonly config?: JsonValue
  /** It writes under a grant to everybody, and is no member. */
  readonly guest?: boolean
  readonly agent?: boolean
}

/**
 * One program by itself, at the topic `t`, with no kernel before it: what its commands need as it declares them is not asked here. `module`: the name of a
 * standard program, or a source text. `may`: each principal's words, or whoever answers, `circles`: who is in which.
 */
export async function oneProgram(module: string, exportName = 'default', may: Readonly<Record<string, readonly string[]>> | WhoMay = {}, circles: Readonly<Record<string, readonly string[]>> = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas)
  const text = module.startsWith('chronolog/') ? Object.hasOwn(imports, module) ? null : await standardProgramSource(module) : module
  const moduleSpecifier = text === null ? module : casRef(await cas.put(utf8(text), [], 'public'))
  const sandbox = new QuickJsSandbox({ sqliteDriver: { builtinId: SQLITE, openDb: () => { throw new Error('NO_DATABASE') } } })
  const whoMay = typeof may.can === 'function' ? may as WhoMay : mayAll(may as Readonly<Record<string, readonly string[]>>, circles)
  let seq = 0
  const base = { imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier, exportName, cas, casPartition: 'public' as const, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 10_000_000, derive: NO_DERIVATIONS }
  const invoke = async (input: Pick<ReducerInvocationInput, 'method' | 'logId' | 'state' | 'payload' | 'topics' | 'readOnly'> & Partial<ReducerInvocationInput>) => {
    const res = await sandbox.invoke({ ...base, ...input })
    if (!res.ok) throw new Error(`${res.code}: ${res.detail ?? ''}`)
    return res
  }
  const program = {
    dispose: () => { sandbox.dispose() },
    async describe(config?: JsonValue): Promise<ProgramDescription> {
      return (await invoke({ method: 'describe', logId: null, state: null, payload: null, topics: {}, readOnly: true, ...(config === undefined ? {} : { config }) })).value as unknown as ProgramDescription
    },
    async query(payload: JsonValue, state: JsonValue = null): Promise<JsonValue> {
      return (await invoke({ method: 'query', logId: LOG, topic: 't', whoMay, state, payload, topics: {}, readOnly: true })).value
    },
    async reduce(author: string, command: string, payload: JsonValue, { state = null, topics = {}, config, guest = false, agent = false }: Call = {}): Promise<ProgramAnswer> {
      const opId = (++seq).toString(16).padStart(64, '0')
      const res = await invoke({
        method: 'reduce', logId: LOG, topic: 't', whoMay, state, payload, topics, readOnly: false, ...(config === undefined ? {} : { config }),
        tx: {
          logId: LOG, author, authorTimestampMs: seq, operationId: opId, opId, intent: command, updates: [{ topic: 't', input: payload }], updateIndex: 0, visibility: 'public',
          ...(guest ? { guest: { account: null } } : {}), ...(agent ? { agent: true as const } : {}),
        },
      })
      return { ...res.value as unknown as ProgramAnswer, ...('lacks' in res && res.lacks !== undefined ? { lacks: res.lacks } : {}) }
    },
    /** `reduce`, after what the command declares that it needs: the log asks for that before the program runs. */
    async asked(author: string, command: string, payload: JsonValue, call: Call = {}): Promise<ProgramAnswer> {
      const needs = (await program.describe(call.config)).commands.find(({ name }) => name === command)?.needs
      if (needs !== undefined && whoMay.can(author, needs, 'topic:t') !== true) return { ok: false, code: `AUTHORITY_ASK:${needs}@topic:t` }
      return program.reduce(author, command, payload, call)
    },
  }
  return program
}
