import { CanonicalError, decodeUtf8, isTemplate, utf8 } from '@chronolog/canonical'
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
/** A state and a topic's config, each within the limits of its own, and room for the versions. */
const STDIN_LIMITS = { maxBytes: 4 * 65_536, maxNodes: 4 * 8192, maxDepth: 40 }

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


export interface BoundMigration {
  readonly program: MigrationProgramSpec
  readonly config: unknown
  readonly from: string
}

/** A migration returns JSON { passed: true, state }. No binding or state changes until all tests pass. */
async function runStep(programs: ModulePrograms, engine: DomainFoldEngine, step: BoundMigration, before: JsonValue): Promise<JsonValue> {
  const { cas: source, sandbox } = programs.options
  // Only pinned program dependencies and explicit inputs can affect migration output.
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const partition = engine.label === 'public' ? 'public' : 'private'
  const { program, from } = step
  const roots = [parseCasRef(program.pkgRef)]
  if (program.testPkgRef) roots.push(parseCasRef(program.testPkgRef))
  const closure = await source.collectSubgraph(roots, { allowedPartition: 'public', maxNodes: 32768, maxBytes: 64 * 1024 * 1024 })
  await cas.putManyVerified(closure.map(n => ({ ...n, partition })))
  const stateRef = casRef(await cas.put(utf8(canonicalJson(before)), [], partition))
  const [{ DerivationRefusedError, evaluateDerivation }, { wasiProcV3Stdout }] = await Promise.all([import('@chronolog/materializer/derivation'), import('@chronolog/materializer/wasi-proc-v3')])
  const run = async (spec: MigrationProgramSpec, input: string) => {
    const drv = await instantiateLocalMigrationDerivation(cas, { migrationProgram: spec, preMigrationStateRef: input, currentSchemaVersion: from, topicConfig: step.config as JsonValue, partition })
    const descriptorNodes = await cas.collectSubgraph([drv.drvHash], { allowedPartition: partition, maxNodes: 32768, maxBytes: 64 * 1024 * 1024 })
    await source.putManyVerified(descriptorNodes)
    const { outputRef } = await evaluateDerivation({ cas, sandbox, partition, drvRefOrHash: drv.drvRef, skipMemo: true }).catch((error: unknown) => {
      throw error instanceof DerivationRefusedError ? new Error('BIND_MIGRATION_FAILED', { cause: error }) : error
    })
    const output = await readJson(cas, outputRef, partition)
    if (spec.profile !== 'wasi-proc-v3') return output as Record<string, JsonValue>
    if ((output as { readonly exitCode: number }).exitCode !== 0) throw new Error('BIND_MIGRATION_FAILED')
    try { return JSON.parse(decodeUtf8(await wasiProcV3Stdout(cas, output, partition))) as Record<string, JsonValue> } catch (cause) {
      throw cause instanceof SyntaxError || cause instanceof CanonicalError ? new Error('BIND_MIGRATION_FAILED', { cause }) : cause
    }
  }
  const output = await run(program, stateRef)
  if (output?.['passed'] !== true || !Object.hasOwn(output, 'state')) throw new Error('BIND_MIGRATION_FAILED')
  const after = output['state']!
  const encoded = canonicalJson(after)
  if (program.testPkgRef) {
    const testInput = casRef(await cas.put(utf8(encoded), [], partition))
    const test = await run({ ...program, pkgRef: program.testPkgRef }, testInput)
    if (test?.['passed'] !== true) throw new Error('BIND_MIGRATION_FAILED')
  }
  return after
}

/** Whether a batch program runs or ran under `binding`. */
export const runsBatch = (binding: BindRegister): boolean => binding.interpreterRef === BATCH_INTERPRETER_REF || binding.earlier !== undefined

/** Whether `engine` doesn't run `binding`'s program where it was bound. */
export function needsBindingSync(engine: DomainFoldEngine, binding: BindRegister): boolean {
  if (runsBatch(binding)) return (engine.followed.get(binding.topics[0]!)?.revision ?? -1) < binding.revision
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
  if (!runsBatch(binding)) { await syncModule(engine, binding, programs, exact); return }
  await (await import('./topic-tree-adopt.js')).followBindings(engine, binding, { program, module: b => syncModule(engine, b, programs, exact) })
}

async function syncModule(engine: DomainFoldEngine, binding: BindRegister, programs: ModulePrograms, exact: Pick<ReadonlySet<string>, 'has'>): Promise<void> {
  const steps = binding.migrations ?? []
  for (const name of binding.topics) {
    const held = engine.getBinding(name)
    if (held === binding.programHash) continue
    const due = steps.slice(held === undefined ? 0 : binding.migrationDepths?.[held] ?? 0)
    const convert = async (topic: string, initialState: unknown): Promise<void> => {
      if (due.length === 0) { engine.rebind(topic, binding.programHash, initialState); return }
      await engine.hydrateTopics([topic])
      let state = (held === undefined ? initialState : engine.getTopicState(topic)) as JsonValue
      for (const step of due) state = await runStep(programs, engine, step, state)
      engine.bindMigrated(topic, binding.programHash, state)
    }
    if (!isTemplate(name)) { await convert(name, binding.initialState); continue }
    // One that was converted before something stopped this runs the new program already
    if (held !== undefined && due.length > 0) for (const topic of [...engine.topicsOf(name)]) if (engine.getBinding(topic) === held && !exact.has(topic)) await convert(topic, {})
    engine.bindTemplate(name, binding.programHash, exact)
  }
}
