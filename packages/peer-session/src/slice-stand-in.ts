/** For tests of whoever reads a run (docs/WASM_NATIVE_JOBS.md): the same run as if it were a slice of a job, proved and all, which somebody made from a state of their own. */
import { runJournal, sliceOutcome, stateRun } from '@chronolog/canonical'
import type { WasiProcessRun } from '../../materializer/src/wasi-process-proof.js'

/** Both have the code 0, like a run that ended well. */
export const SLICE_OUTCOMES = [sliceOutcome('exit'), sliceOutcome('suspended')] as const
export function asSlice(run: WasiProcessRun, salt: Uint8Array, outcome: Uint8Array): WasiProcessRun {
  const fields = { ...run.fields, outcome }, stated = stateRun(salt, fields)
  return { ...run, fields, stated, journal: runJournal(stated.run) }
}
