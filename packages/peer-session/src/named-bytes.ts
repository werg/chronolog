/** The bytes behind three hashes that statements name: what a binding runs, what a branch has released, and what somebody proposed. Whoever checks a statement by itself reads them again. */
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import type { BindRegister, ReleaseRegister } from './datalog-authority.js'

export type BoundProgram = Pick<BindRegister, 'module' | 'exportName' | 'imports' | 'builtins' | 'config' | 'interpreterRef' | 'migrations'>
export type ReleasedFiles = Pick<ReleaseRegister, 'treeRoot' | 'entry' | 'files'>

const PROGRAM = 'chronolog/bind/v3', RELEASE = 'chronolog/release/v1', PROPOSAL = 'chronolog/proposal/v1'
const digest = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))

export function programBytes(b: BoundProgram): Uint8Array {
  const sorted = (r: Readonly<Record<string, string>>): [string, string][] => Object.entries(r).sort(([a], [b2]) => (a < b2 ? -1 : a > b2 ? 1 : 0))
  return encodeKernelCbor([PROGRAM, b.module, b.exportName, sorted(b.imports), sorted(b.builtins), b.interpreterRef, b.config ?? null, b.migrations ?? []])
}
/**
 * The program hash a binding names: equal bindings run the same program, under the same interpreter
 * build, with the same `ctx.config`. `interpreterRef` is the ref the binding's interpreter name
 * resolved to, so an interpreter change is a program change.
 */
export const bindingProgramHash = (b: BoundProgram): string => digest(programBytes(b))

/** Undefined: the branch has no release. */
export const releaseBytes = (release: ReleasedFiles | undefined): Uint8Array =>
  encodeKernelCbor([RELEASE, ...(release === undefined ? [] : [release.treeRoot, release.entry, release.files])])
/** What stands for a branch's release, or for having none, in a release that replaces it. */
export const releaseDigest = (release: ReleasedFiles | undefined): string => digest(releaseBytes(release))

/** What `programBytes` wrote. The caller checked them by their hash. */
export function readProgram(bytes: Uint8Array): BoundProgram | null {
  const [name, module, exportName, imports, builtins, interpreterRef, config, migrations] = decodeKernelCbor(bytes) as [string, string, string, [string, string][], [string, string][], string, unknown, BoundProgram['migrations']]
  return name !== PROGRAM ? null : { module, exportName, imports: Object.fromEntries(imports), builtins: Object.fromEntries(builtins), interpreterRef, config, ...(migrations === undefined || migrations.length === 0 ? {} : { migrations }) }
}

/** What `releaseBytes` wrote: `files` is null where there was no release. Null: something else. */
export function readRelease(bytes: Uint8Array): { readonly files: ReleasedFiles['files'] | null } | null {
  const [name, treeRoot, , files] = decodeKernelCbor(bytes) as [string, string?, string?, ReleasedFiles['files']?]
  return name !== RELEASE ? null : { files: treeRoot === undefined ? null : files! }
}

/** A statement as `writeStatement` gives it: its relation and its value. */
type WrittenStatement = readonly [string, unknown]
/** What a proposal's id is the hash of: the log, its nonce and its statements. */
export const proposalBytes = (logId: string, nonce: string, says: readonly WrittenStatement[]): Uint8Array => encodeKernelCbor([PROPOSAL, logId, nonce, says])
/** What `proposalBytes` wrote. Null: something else. */
export function readProposal(bytes: Uint8Array): { readonly log: string; readonly says: readonly WrittenStatement[] } | null {
  const [name, log, , says] = decodeKernelCbor(bytes) as [string, string?, string?, WrittenStatement[]?]
  return name !== PROPOSAL ? null : { log: log!, says: says! }
}
