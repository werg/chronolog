import type { DeriveHost } from './derive-bridge.js'
import type { ReducerInvocationInput } from './quickjs-sandbox.js'

/**
 * Starting a program without calling it: its module graph loaded, compiled and evaluated, and what
 * it imports loaded, so that its first call finds that done (`quickjs-images.ts`). A page starts
 * the programs of its first view while its log is still being asked for, and a worker that comes
 * up later those the page ran meanwhile. Nothing here loads the reducer runtime.
 */

/** What starting a program depends on: the same for every call of one binding on one label. */
export type ProgramStart = Pick<ReducerInvocationInput, 'imports' | 'builtins' | 'moduleSpecifier' | 'exportName' | 'cas' | 'casPartition' | 'maxMemoryBytes' | 'closedImports' | 'machine' | 'interpreter'> & {
  /** The binding may derive: its program imports `chronolog:derive`. */
  readonly derives?: boolean
}

/** The fuel a start may use: what the first call would charge for it. It charges nobody. */
const PROGRAM_START_FUEL = 10_000_000

/** Never asked, since a start calls nothing: there so that a program importing `chronolog:derive` loads. */
const NO_DERIVATIONS: DeriveHost = Object.freeze({ answer: () => undefined, resolve: () => Promise.reject(new Error('PROGRAM_START_ONLY')) })

/** What a call says about its program, without the call. */
export function programOf(input: ReducerInvocationInput): ProgramStart {
  const { imports, builtins, moduleSpecifier, exportName, cas, casPartition, maxMemoryBytes, closedImports, machine, derive, interpreter } = input
  return {
    imports, builtins, moduleSpecifier, exportName, cas, casPartition, maxMemoryBytes, derives: derive !== undefined,
    ...(closedImports === undefined ? {} : { closedImports }), ...(machine === undefined ? {} : { machine }), ...(interpreter === undefined ? {} : { interpreter }),
  }
}

/** The call that only starts `program` (`ReducerInvocationInput.startOnly`). */
export function programStart(program: ProgramStart): ReducerInvocationInput {
  const { derives, ...start } = program
  return {
    ...start, ...(derives === true ? { derive: NO_DERIVATIONS } : {}),
    startOnly: true, method: 'describe', logId: null, state: null, payload: null, topics: {},
    readOnly: true, maxFuel: PROGRAM_START_FUEL,
  }
}
