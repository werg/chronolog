import { isTemplate, type PrincipalId } from '@chronolog/canonical'
import type { DomainFoldEngine } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import type { BindRegister } from './authority-registers.js'
import type { LogProgram, ModulePrograms } from './log-programs.js'
import { BATCH_INTERPRETER_REF } from './program-registry.js'
import type * as BindingMigration from './binding-migration.js'

/** Whose a binding is and how it came about, where no statement of the log made it: a topic's own program, or one that is only tried. */
export const NOT_SAID: Pick<BindRegister, 'owner' | 'made'> = { owner: '', made: { key: '' as PrincipalId, atMs: 0, by: [] } }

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

/** `binding-migration.ts`'s. */
export async function instantiateLocalMigrationDerivation(...args: Parameters<typeof BindingMigration.instantiateLocalMigrationDerivation>): Promise<LocalMigrationDerivation> {
  return (await import('./binding-migration.js')).instantiateLocalMigrationDerivation(...args)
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
async function formsFor(engine: DomainFoldEngine, { topics, takes, follows, config, interpreterRef }: BindRegister, form: string | null | undefined, programs: ModulePrograms, exact: Pick<ReadonlySet<string>, 'has'>): Promise<ReadonlyMap<string, JsonValue> | string> {
  const states = new Map<string, JsonValue>(), to = follows?.stateSchemaVersion, program = takes?.migrationProgram
  if (takes === undefined || form === undefined || form === to || takes.compatibleSchemaVersions.includes(form!)) return states
  if (program === null || program === undefined || !program.fromSchemaVersions.includes(form!)) return `no way from state ${form} to ${to}`
  return (await import('./binding-migration.js')).convertStates(engine, { topics, config, program, from: form!, interpreterRef }, programs, exact)
}

function bindModule(engine: DomainFoldEngine, binding: BindRegister, exact: Pick<ReadonlySet<string>, 'has'>): void {
  for (const name of binding.topics) {
    if (engine.getBinding(name) === binding.programHash) continue
    if (isTemplate(name)) engine.bindTemplate(name, binding.programHash, exact)
    else engine.rebind(name, binding.programHash, binding.beganWith !== undefined && Object.hasOwn(binding.beganWith, name) ? binding.beganWith[name] : binding.initialState)
  }
}
