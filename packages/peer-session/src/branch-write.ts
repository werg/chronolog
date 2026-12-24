import type { LogBranch } from './log-branch.js'

/** `LogBranch.write` by its `submit`. */
export function branchWrite(submit: LogBranch['submit']): LogBranch['write'] {
  return (topic, command, input, options) => submit({
    updates: [{ topic, command, input }],
    ...(options?.attest !== undefined ? { attest: options.attest } : {}),
    ...(options?.authorTimeMs !== undefined ? { authorTimeMs: options.authorTimeMs } : {}),
  })
}
