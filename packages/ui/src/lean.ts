/** The two checkers of a release for Node.js, and what else `lean-program` does for whoever makes an app. */
import { loadLeanProgramBytes, loadLeanSecondBytes } from '@chronolog/verify/lean-checkers'
import { run } from './check.js'
import type { Checkers } from './release.js'

export const checkers = async (): Promise<Checkers> => { const [checker, second] = await Promise.all([loadLeanProgramBytes(), loadLeanSecondBytes()]); return { checker, second } }
/** `spec` and `take`. They ask nothing of the app. */
export const leanProgram = async (args: readonly string[], exported: Uint8Array): Promise<Uint8Array> => run(await loadLeanProgramBytes(), ['lean-program', ...args], exported)
