/** Converting a topic's state for the program a binding goes over to (binding-sync.ts). Loaded with the first conversion. */
import { bytesToHex, CanonicalError, decodeUtf8, isTemplate, JSON_MAX_VALUES, JSON_VALUE_LIMITS, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainFoldEngine } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, parseCasRef, putBlobDag, putDerivationNode, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { LocalMigrationDerivation, MigrationProgramSpec } from './binding-sync.js'
import type { BindRegister } from './authority-registers.js'
import { interpreterOf, type ModulePrograms } from './log-programs.js'
import { PROGRAM_MAX_BYTES } from './program-bodies.js'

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
interface Conversion { readonly program: MigrationProgramSpec; readonly config: unknown; readonly from: string; readonly interpreterRef: string }

/** What was converted last: the final fold and the provisional one come to the same state, and so does one that runs again for a late entry. */
const converted = new WeakMap<ModulePrograms, Map<string, { readonly state: JsonValue } | string>>()
const CONVERTED_KEPT = 4

/** A converter answers `{ passed: true, state }`. A string says why the topic can't be converted, the same on every device; what this device lacks or fails at is thrown. */
async function convert(programs: ModulePrograms, engine: DomainFoldEngine, { program, config, from, interpreterRef }: Conversion, before: JsonValue): Promise<{ readonly state: JsonValue } | string> {
  const known = converted.get(programs) ?? new Map<string, { readonly state: JsonValue } | string>()
  const name = bytesToHex(sha256Sync(utf8([canonicalJson({ program, config: config ?? null, from, interpreterRef } as unknown as JsonValue), canonicalJson(before, STATE_LIMITS)].join('\n')))), held = known.get(name)
  if (held !== undefined) return held
  const { cas: source, sandbox } = programs.options
  const [{ DerivationRefusedError, evaluateDerivation }, { wasiProcV3Stdout }] = await Promise.all([import('@chronolog/materializer/derivation'), import('@chronolog/materializer/wasi-proc-v3')])
  // Only what the converter pins, and what it is given here, can reach its answer
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), partition = engine.label === 'public' ? 'public' : 'private'
  const closure = await source.collectSubgraph([program.pkgRef, ...program.testPkgRef === undefined ? [] : [program.testPkgRef]].map(parseCasRef), { allowedPartition: 'public', maxNodes: 32768, maxBytes: 64 * 1024 * 1024 })
  await cas.putManyVerified(closure.map(n => ({ ...n, partition })))
  // The one of the binding, as for its reducer
  const { interpreter } = interpreterOf({ interpreterRef })
  if (interpreter !== undefined && program.profile === 'quickjs-inline') await cas.putManyVerified((await source.collectSubgraph([parseCasRef(interpreter)], { allowedPartition: 'public', maxNodes: 1024, maxBytes: PROGRAM_MAX_BYTES })).map(n => ({ ...n, partition: 'public' as const })))
  const run = async (spec: MigrationProgramSpec, state: JsonValue): Promise<Record<string, JsonValue> | string> => {
    const input = casRef(await cas.put(utf8(canonicalJson(state, STATE_LIMITS)), [], partition))
    const drv = await instantiateLocalMigrationDerivation(cas, { migrationProgram: spec, preMigrationStateRef: input, currentSchemaVersion: from, topicConfig: config as JsonValue, partition })
    let output: JsonValue
    try { output = await readJson(cas, (await evaluateDerivation({ cas, sandbox, partition, ...(interpreter === undefined ? {} : { interpreter }), drvRefOrHash: drv.drvRef, skipMemo: true })).outputRef, partition) } catch (error) {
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

/** The state each topic of `topics` (those `account/*` made that no binding names too) goes on from, or a string that says why one can't. */
export async function convertStates(
  engine: DomainFoldEngine,
  { topics, config, program, from, interpreterRef }: Conversion & { readonly topics: BindRegister['topics'] },
  programs: ModulePrograms,
  exact: Pick<ReadonlySet<string>, 'has'>,
): Promise<ReadonlyMap<string, JsonValue> | string> {
  const states = new Map<string, JsonValue>()
  const held = topics.flatMap(name => (isTemplate(name) ? [...engine.topicsOf(name)].filter(topic => !exact.has(topic) && engine.getBinding(topic) === engine.getBinding(name)) : [name]))
  await engine.hydrateTopics(held)
  for (const topic of held) {
    const made = await convert(programs, engine, { program, config, from, interpreterRef }, engine.getTopicState(topic) as JsonValue)
    if (typeof made === 'string') return `${topic}: ${made}`
    states.set(topic, made.state)
  }
  return states
}

