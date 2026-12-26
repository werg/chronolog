import { execFileSync, type ExecFileSyncOptions, type ExecFileSyncOptionsWithStringEncoding } from 'node:child_process'
import { win32 } from 'node:path'
import process from 'node:process'

export interface NpmInvocation {
  readonly file: string
  readonly args: string[]
}

/** Windows .cmd launchers require a shell; invoke npm's JS entry with Node instead. */
export function npmInvocation(
  args: readonly string[],
  { platform = process.platform, execPath = process.execPath }: { platform?: NodeJS.Platform; execPath?: string } = {},
): NpmInvocation {
  return platform === 'win32'
    ? { file: execPath, args: [win32.join(win32.dirname(execPath), 'node_modules/npm/bin/npm-cli.js'), ...args] }
    : { file: 'npm', args: [...args] }
}

export function execNpmSync(args: readonly string[], options: ExecFileSyncOptionsWithStringEncoding): string
export function execNpmSync(args: readonly string[], options?: ExecFileSyncOptions): string | Buffer
export function execNpmSync(args: readonly string[], options: ExecFileSyncOptions = {}): string | Buffer {
  const invocation = npmInvocation(args)
  return execFileSync(invocation.file, invocation.args, { ...options, shell: false })
}
