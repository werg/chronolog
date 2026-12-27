import { bytesToHex, decodeUtf8, PROCESS_RULES, runArgs, runOutcome, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import type { OpenFields } from '../../materializer/src/wasi-process-proof.js'

/** Whether a run went by the rules of today. By others the same program does something else. One that doesn't say by which counts for nothing. */
export const byTheRules = ({ rules }: OpenFields): boolean => rules !== undefined && bytesToHex(rules) === bytesToHex(utf8(PROCESS_RULES))

/** What a run of a public program printed, from the fields that are open: if it was just this program by today's rules, was asked just this, and ended well. */
export function saidBy(open: OpenFields, wants: { readonly program: readonly string[]; readonly args?: readonly string[] }, no: (why: 'HIDDEN' | 'RULES' | 'PROGRAM' | 'ASKED' | 'REFUSED') => never): JsonValue {
  const { program, args, outcome, stdout } = open
  if (program === undefined || outcome === undefined || stdout === undefined || (wants.args !== undefined && args === undefined)) return no('HIDDEN')
  if (!byTheRules(open)) return no('RULES')
  if (!wants.program.includes(`cas:sha256-${bytesToHex(program)}`)) return no('PROGRAM')
  if (wants.args !== undefined && bytesToHex(args!) !== bytesToHex(runArgs(wants.args))) return no('ASKED')
  if (bytesToHex(outcome) !== bytesToHex(runOutcome('exit'))) return no('REFUSED')
  return JSON.parse(decodeUtf8(stdout)) as JsonValue
}
