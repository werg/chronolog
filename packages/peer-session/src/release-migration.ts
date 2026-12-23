import { isTemplate, utf8 } from '@chronolog/canonical'
import type { DomainFoldEngine } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, parseCasRef, putDerivationNode, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { MigrationProgramSpec } from './release-track.js'
import type { BindRegister } from './datalog-authority.js'
import type { ModulePrograms } from './log-programs.js'

export interface LocalMigrationDerivation {
  readonly drvRef: string
  readonly drvHash: string
  readonly preMigrationStateRef: string
  readonly programRef: string
  readonly fromSchemaVersion: string
  readonly toSchemaVersion: string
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
  const inputs: { readonly name: string; readonly ref: string }[] = [
    { name: 'state', ref: params.preMigrationStateRef },
  ]
  if (migrationProgram.testPkgRef !== undefined) {
    inputs.push({ name: 'test', ref: migrationProgram.testPkgRef })
  }
  const storedDrv = await putDerivationNode(
    cas,
    {
      format: 'chronolog-drv/v2',
      profile: migrationProgram.profile,
      fn: migrationProgram.pkgRef,
      inputs,
      params: {
        fromSchemaVersion: params.currentSchemaVersion,
        toSchemaVersion: migrationProgram.toSchemaVersion,
        ...(migrationProgram.exportName !== undefined ? { exportName: migrationProgram.exportName } : {}),
        ...(params.topicConfig !== undefined ? { topicConfig: params.topicConfig } : {}),
      },
      limits: {
        maxFuel: migrationProgram.maxFuel ?? 10_000_000,
        maxMemoryBytes: migrationProgram.maxMemoryBytes ?? 64 * 1024 * 1024,
      },
      verifiable: true,
    },
    partition,
  )
  return {
    drvRef: storedDrv.ref,
    drvHash: storedDrv.hash,
    preMigrationStateRef: params.preMigrationStateRef,
    programRef: migrationProgram.pkgRef,
    fromSchemaVersion: params.currentSchemaVersion,
    toSchemaVersion: migrationProgram.toSchemaVersion,
  }
}


export interface TrackedMigration {
  readonly program: MigrationProgramSpec
  readonly config: unknown
  readonly from: string
}

/** A migration returns JSON { passed: true, state }. No binding or state changes until all tests pass. */
async function runStep(programs: ModulePrograms, engine: DomainFoldEngine, step: TrackedMigration, before: JsonValue): Promise<JsonValue> {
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
  const [{ evaluateDerivation }, { executeWasiProcV3, readWasiProcV3Descriptor }] = await Promise.all([import('@chronolog/materializer/derivation'), import('@chronolog/materializer/wasi-proc-v3')])
  const run = async (spec: MigrationProgramSpec, input: string, value: JsonValue) => {
    const drv = await instantiateLocalMigrationDerivation(cas, { migrationProgram: spec, preMigrationStateRef: input, currentSchemaVersion: from, topicConfig: step.config as JsonValue, partition })
    const descriptorNodes = await cas.collectSubgraph([drv.drvHash], { allowedPartition: partition, maxNodes: 32768, maxBytes: 64 * 1024 * 1024 })
    await source.putManyVerified(descriptorNodes)
    if (spec.profile === 'wasi-proc-v3') {
      const descriptor = await readWasiProcV3Descriptor(cas, spec.pkgRef, partition)
      if (descriptor.queriesLog || descriptor.maxFuel > (spec.maxFuel ?? 10_000_000) ||
          descriptor.maxMemoryBytes > (spec.maxMemoryBytes ?? 64 * 1024 * 1024)) throw new Error('TRACK_MIGRATION_LIMITS')
      const result = await executeWasiProcV3({ cas, descriptor, partition, inputs: { state: value }, context: { from, to: spec.toSchemaVersion, topicConfig: step.config as JsonValue } })
      const output = result.output as { exitCode?: number; stdout?: string }
      if (output?.exitCode !== 0 || !output.stdout) throw new Error('TRACK_MIGRATION_FAILED')
      return JSON.parse(output.stdout) as Record<string, JsonValue>
    }
    const result = await evaluateDerivation({ cas, sandbox, partition, drvRefOrHash: drv.drvRef, skipMemo: true })
    const node = await cas.get(result.outputHash, partition)
    if (!node) throw new Error('TRACK_MIGRATION_OUTPUT_MISSING')
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)) as Record<string, JsonValue>
  }
  const output = await run(program, stateRef, before)
  if (output?.['passed'] !== true || !Object.hasOwn(output, 'state')) throw new Error('TRACK_MIGRATION_FAILED')
  const after = output['state']!
  const encoded = canonicalJson(after)
  if (program.testPkgRef) {
    const testInput = casRef(await cas.put(utf8(encoded), [], partition))
    const test = await run({ ...program, pkgRef: program.testPkgRef }, testInput, after)
    if (test?.['passed'] !== true) throw new Error('TRACK_MIGRATION_FAILED')
  }
  return after
}

/** Whether `engine` doesn't run `binding`'s program where it was bound. */
export function needsTrackedBindingSync(engine: DomainFoldEngine, binding: BindRegister): boolean {
  return !engine.hasProgram(binding.programHash) || binding.topics.some(t => engine.getBinding(t) !== binding.programHash)
}

/** The topics `bindings` name themselves: no template takes these along. */
export function exactNames(bindings: Iterable<BindRegister>): ReadonlySet<string> {
  return new Set([...bindings].flatMap(b => b.topics.filter(t => !isTemplate(t))))
}

/** Run `binding`'s program where it was bound: on its topics, and, for `account/*`, on every topic made by it that no binding names (`exact`). States are converted on the way. */
export async function syncTrackedBinding(
  engine: DomainFoldEngine,
  binding: BindRegister,
  programs: ModulePrograms,
  exact: Pick<ReadonlySet<string>, 'has'>,
): Promise<void> {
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
