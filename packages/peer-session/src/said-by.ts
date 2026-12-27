import { bytesToHex, decodeUtf8, runArgs, runOutcome } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import type { OpenFields } from '../../materializer/src/wasi-process-proof.js'

/** What a run of a public program printed, from the fields that are open: if it was just this program, was asked just this, and ended well. */
export function saidBy(open: OpenFields, wants: { readonly program: readonly string[]; readonly args?: readonly string[] }, no: (why: 'HIDDEN' | 'PROGRAM' | 'ASKED' | 'REFUSED') => never): JsonValue {
  const { program, args, outcome, stdout } = open
  if (program === undefined || outcome === undefined || stdout === undefined || (wants.args !== undefined && args === undefined)) return no('HIDDEN')
  if (!wants.program.includes(`cas:sha256-${bytesToHex(program)}`)) return no('PROGRAM')
  if (wants.args !== undefined && bytesToHex(args!) !== bytesToHex(runArgs(wants.args))) return no('ASKED')
  if (bytesToHex(outcome) !== bytesToHex(runOutcome('exit'))) return no('REFUSED')
  return JSON.parse(decodeUtf8(stdout)) as JsonValue
}
