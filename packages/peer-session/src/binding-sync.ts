import { bytesToHex, CanonicalError, decodeUtf8, isTemplate, JSON_MAX_VALUES, JSON_VALUE_LIMITS, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainFoldEngine } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, parseCasRef, putBlobDag, putDerivationNode, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { BindRegister } from './datalog-authority.js'
import type { LogProgram, ModulePrograms } from './log-programs.js'
import { BATCH_INTERPRETER_REF } from './program-registry.js'

/** A program that converts a topic's state for the program a binding goes over to: its state in, `{ passed: true, state }` out. */
export interface MigrationProgramSpec {
  readonly pkgRef: string
  readonly exportName?: string
  readonly profile: 'quickjs-inline' | 'wasi-proc-v3'
  readonly maxFuel?: number
  readonly maxMemoryBytes?: number
  readonly testPkgRef?: string
  readonly fromSchemaVersions: readonly string[]
  readonly toSchemaVersion: string
}

export interface LocalMigrationDerivation {
  readonly drvRef: string
  readonly drvHash: string
  readonly preMigrationStateRef: string
  readonly programRef: string
  readonly fromSchemaVersion: string
  readonly toSchemaVersion: string
}

const limitsOf = (program: MigrationProgramSpec) => ({ maxFuel: program.maxFuel ?? 10_000_000, maxMemoryBytes: program.maxMemoryBytes ?? 64 * 1024 * 1024 })

/** The run of a migration that is a command: it reads `{ state, fromSchemaVersion, toSchemaVersion, topicConfig }` as JSON from its standard input. */
async function putCommandMigration(cas: ContentAddressedStore, program: MigrationProgramSpec, stateRef: string, versions: Readonly<Record<string, JsonValue>>, partition: 'public' | 'private') {
  const [{ readWasiProcV3Descriptor }, { putWasiProcV3Derivation }] = await Promise.all([import('@chronolog/materializer/wasi-proc-v3'), import('@chronolog/materializer/wasi-proc-v3-derivation')])
  const descriptor = await readWasiProcV3Descriptor(cas, program.pkgRef, partition), limits = limitsOf(program)
  if (descriptor.queriesLog || descriptor.maxFuel > limits.maxFuel || descriptor.maxMemoryBytes > limits.maxMemoryBytes) throw new Error('BIND_MIGRATION_LIMITS')
  const state = await readJson(cas, stateRef, partition)
  const stdin = await putBlobDag(cas, utf8(canonicalJson({ ...versions, state }, STDIN_LIMITS)), partition)
  return putWasiProcV3Derivation(cas, { fn: program.pkgRef, inputs: { args: ['migrate'], stdinRef: casRef(stdin.hash) } }, partition)
}
/** A state is as large as a topic's may be, and beside it there is room for the config and the versions. */
const STATE_LIMITS = { ...JSON_VALUE_LIMITS, maxNodes: JSON_MAX_VALUES }, STDIN_LIMITS = { ...STATE_LIMITS, maxBytes: STATE_LIMITS.maxBytes + 2 ** 20, maxNodes: STATE_LIMITS.maxNodes + 2 ** 16, maxDepth: STATE_LIMITS.maxDepth + 1 }

async function readJson(cas: ContentAddressedStore, ref: string, partition: 'public' | 'private'): Promise<JsonValue> {
  const node = await cas.get(parseCasRef(ref), partition)
  if (node === null) throw new Error(`BIND_CONTENT_MISSING:${ref}`)
  return JSON.parse(decodeUtf8(node.bytes)) as JsonValue
}

/**
 * Instantiate a local `chronolog-drv/v2` migration derivation pinning the upstream `migrationProgram`
 * template to THIS downstream log's exact `preMigrationStateRoot` (`S_before`).
 */
export async function instantiateLocalMigrationDerivation(
  cas: ContentAddressedStore,
  params: {
    readonly migrationProgram: MigrationProgramSpec
    readonly preMigrationStateRef: string
    readonly currentSchemaVersion: string
    readonly topicConfig?: JsonValue
    readonly partition?: 'public' | 'private'
  },
): Promise<LocalMigrationDerivation> {
  const { migrationProgram } = params
  if (!migrationProgram.fromSchemaVersions.includes(params.currentSchemaVersion)) {
    throw new Error(
      `MIGRATION_SCHEMA_INCOMPATIBLE: migration supports [${migrationProgram.fromSchemaVersions.join(', ')}], not ${params.currentSchemaVersion}`,
    )
  }
  const partition = params.partition ?? 'public'
  const versions = {
    fromSchemaVersion: params.currentSchemaVersion,
    toSchemaVersion: migrationProgram.toSchemaVersion,
    ...(params.topicConfig !== undefined ? { topicConfig: params.topicConfig } : {}),
  }
  const storedDrv = migrationProgram.profile === 'wasi-proc-v3'
    ? await putCommandMigration(cas, migrationProgram, params.preMigrationStateRef, versions, partition)
    : await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: migrationProgram.profile,
      fn: migrationProgram.pkgRef,
      inputs: [
        { name: 'state', ref: params.preMigrationStateRef },
        ...(migrationProgram.testPkgRef !== undefined ? [{ name: 'test', ref: migrationProgram.testPkgRef }] : []),
      ],
      params: { ...versions, ...(migrationProgram.exportName !== undefined ? { exportName: migrationProgram.exportName } : {}) },
      limits: limitsOf(migrationProgram),
      verifiable: true,
    }, partition)
  return {
    drvRef: storedDrv.ref,
    drvHash: storedDrv.hash,
    preMigrationStateRef: params.preMigrationStateRef,
    programRef: migrationProgram.pkgRef,
    fromSchemaVersion: params.currentSchemaVersion,
    toSchemaVersion: migrationProgram.toSchemaVersion,
  }
}


/** A form of the state another one is to become, and by which program. */
interface Conversion { readonly program: MigrationProgramSpec; readonly config: unknown; readonly from: string }

/** What was converted last: the final fold and the provisional one come to the same state, and so does one that runs again for a late entry. */
const converted = new WeakMap<ModulePrograms, Map<string, { readonly state: JsonValue } | string>>()
const CONVERTED_KEPT = 4

/** A converter answers `{ passed: true, state }`. A string says why the topic can't be converted, the same on every device; what this device lacks or fails at is thrown. */
async function convert(programs: ModulePrograms, engine: DomainFoldEngine, { program, config, from }: Conversion, before: JsonValue): Promise<{ readonly state: JsonValue } | string> {
  const known = converted.get(programs) ?? new Map<string, { readonly state: JsonValue } | string>()
  const name = bytesToHex(sha256Sync(utf8([canonicalJson({ program, config: config ?? null, from } as unknown as JsonValue), canonicalJson(before, STATE_LIMITS)].join('\n')))), held = known.get(name)
  if (held !== undefined) return held
  const { cas: source, sandbox } = programs.options
  const [{ DerivationRefusedError, evaluateDerivation }, { wasiProcV3Stdout }] = await Promise.all([import('@chronolog/materializer/derivation'), import('@chronolog/materializer/wasi-proc-v3')])
  // Only what the converter pins, and what it is given here, can reach its answer
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), partition = engine.label === 'public' ? 'public' : 'private'
  const closure = await source.collectSubgraph([program.pkgRef, ...program.testPkgRef === undefined ? [] : [program.testPkgRef]].map(parseCasRef), { allowedPartition: 'public', maxNodes: 32768, maxBytes: 64 * 1024 * 1024 })
  await cas.putManyVerified(closure.map(n => ({ ...n, partition })))
  const run = async (spec: MigrationProgramSpec, state: JsonValue): Promise<Record<string, JsonValue> | string> => {
    const input = casRef(await cas.put(utf8(canonicalJson(state, STATE_LIMITS)), [], partition))
    const drv = await instantiateLocalMigrationDerivation(cas, { migrationProgram: spec, preMigrationStateRef: input, currentSchemaVersion: from, topicConfig: config as JsonValue, partition })
    let output: JsonValue
    try { output = await readJson(cas, (await evaluateDerivation({ cas, sandbox, partition, drvRefOrHash: drv.drvRef, skipMemo: true })).outputRef, partition) } catch (error) {
      if (error instanceof DerivationRefusedError) return `the converter failed: ${error.rejected.slice(0, 200)}`
      if (error instanceof SyntaxError || error instanceof CanonicalError) return 'the converter gave no JSON'
      throw error
    }
    if (spec.profile === 'wasi-proc-v3') {
      if ((output as { readonly exitCode: number }).exitCode !== 0) return `the converter ended with ${(output as { readonly exitCode: number }).exitCode}`
      try { output = JSON.parse(decodeUtf8(await wasiProcV3Stdout(cas, output, partition))) as JsonValue } catch (cause) {
        if (cause instanceof SyntaxError || cause instanceof CanonicalError) return 'the converter gave no JSON'
        throw cause
      }
    }
    return output !== null && typeof output === 'object' && !Array.isArray(output) && (output as Record<string, JsonValue>)['passed'] === true ? output as Record<string, JsonValue> : 'the converter gave no state'
  }
  const keep = <T extends { readonly state: JsonValue } | string>(made: T): T => {
    if (known.size >= CONVERTED_KEPT) known.delete(known.keys().next().value!)
    converted.set(programs, known.set(name, made))
    return made
  }
  const out = await run(program, before)
  if (typeof out === 'string') return keep(out)
  if (!Object.hasOwn(out, 'state')) return keep('the converter gave no state')
  const state = out['state']!
  try { canonicalJson(state, STATE_LIMITS) } catch { return keep('the converter gave a state no topic can have') }
  if (program.testPkgRef !== undefined && typeof await run({ ...program, pkgRef: program.testPkgRef }, state) === 'string') return keep('the new state did not pass the test')
  return keep({ state })
}

/** Whether what `binding` runs had to take over a state on the way (`BindRegister.earlier`): then each change is tried once, at its place. */
export const takesOver = (binding: BindRegister): boolean => binding.interpreterRef === BATCH_INTERPRETER_REF || binding.earlier !== undefined

/** Whether `engine` doesn't run `binding`'s program where it was bound. */
export function needsBindingSync(engine: DomainFoldEngine, binding: BindRegister): boolean {
  if (takesOver(binding)) return (engine.followed.get(binding.topics[0]!)?.revision ?? -1) < binding.revision
  return !engine.hasProgram(binding.programHash) || binding.topics.some(t => engine.getBinding(t) !== binding.programHash)
}

/** The topics `bindings` name themselves: no template takes these along. */
export function exactNames(bindings: Iterable<BindRegister>): ReadonlySet<string> {
  return new Set([...bindings].flatMap(b => b.topics.filter(t => !isTemplate(t))))
}

/** Run `binding`'s program where it was bound: on its topics, and, for `account/*`, on every topic made by it that no binding names (`exact`). States are converted on the way. */
export async function syncBinding(
  engine: DomainFoldEngine,
  binding: BindRegister,
  programs: ModulePrograms,
  exact: Pick<ReadonlySet<string>, 'has'>,
  program: (binding: BindRegister) => Promise<LogProgram> = b => programs.prepare(b),
): Promise<void> {
  if (!takesOver(binding)) { bindModule(engine, binding, exact); return }
  await (await import('./topic-tree-adopt.js')).followBindings(engine, binding, {
    program,
    module: async (b, form) => {
      const states = await formsFor(engine, b, form, programs, exact)
      if (typeof states === 'string') return states
      for (const [topic, state] of states) engine.bindMigrated(topic, b.programHash, state)
      bindModule(engine, b, exact)
      return null
    },
  })
}

/**
 * The states that `binding`'s program goes on from, where the topics' state is in the form `form` now: none where it takes them as they are. All of them, or
 * a string that says why it can't follow. Nothing has changed yet.
 */
async function formsFor(engine: DomainFoldEngine, { topics, takes, follows, config }: BindRegister, form: string | null | undefined, programs: ModulePrograms, exact: Pick<ReadonlySet<string>, 'has'>): Promise<ReadonlyMap<string, JsonValue> | string> {
  const states = new Map<string, JsonValue>(), to = follows?.stateSchemaVersion, program = takes?.migrationProgram
  if (takes === undefined || form === undefined || form === to || takes.compatibleSchemaVersions.includes(form!)) return states
  if (program === null || program === undefined || !program.fromSchemaVersions.includes(form!)) return `no way from state ${form} to ${to}`
  const held = topics.flatMap(name => (isTemplate(name) ? [...engine.topicsOf(name)].filter(topic => !exact.has(topic) && engine.getBinding(topic) === engine.getBinding(name)) : [name]))
  await engine.hydrateTopics(held)
  for (const topic of held) {
    const made = await convert(programs, engine, { program, config, from: form! }, engine.getTopicState(topic) as JsonValue)
    if (typeof made === 'string') return `${topic}: ${made}`
    states.set(topic, made.state)
  }
  return states
}

function bindModule(engine: DomainFoldEngine, binding: BindRegister, exact: Pick<ReadonlySet<string>, 'has'>): void {
  for (const name of binding.topics) {
    if (engine.getBinding(name) === binding.programHash) continue
    if (isTemplate(name)) engine.bindTemplate(name, binding.programHash, exact)
    else engine.rebind(name, binding.programHash, binding.beganWith !== undefined && Object.hasOwn(binding.beganWith, name) ? binding.beganWith[name] : binding.initialState)
  }
}
