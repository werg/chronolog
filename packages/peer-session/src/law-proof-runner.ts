/**
 * Runs the check of a proof that a program keeps a law (`law_show` with `by: 'proof'`), for the author, for every device that reads the entry, and for the service of a public log.
 *
 * The checker and its arguments are the law's (`LawChecker`), and what is checked is this program, never what a submitter says beside it. A verdict follows from content alone, so it is the
 * same everywhere. **What this device lacks is no verdict:** then it answers `pending`, and whoever asked waits. A fault of the device itself is thrown.
 */
import { bytesToHex, sha256Sync, throwHostFault, utf8 } from '@chronolog/canonical'
import { CasMissingNodeError, casRef, parseCasRef, putBlobDag, putTreeDag, readBlobDag, type ContentAddressedStore } from '@chronolog/records'
import { executeWasiProcV3, readWasiProcV3Descriptor } from '@chronolog/materializer/wasi-proc-v3'
import { isLaw, lawId, readLawChecker, type LawProofCheckInput, type LawProofCheckResult } from './laws.js'
import { readProgram } from './named-bytes.js'

export interface RunLawProofOptions {
  readonly cas: ContentAddressedStore
  /** Where the proof lies. The law and its checker are always public. */
  readonly partition?: 'public' | 'private'
  /** Gets content that this device lacks, if anybody has it. */
  readonly fetchMissing?: (hashes: readonly string[], isPublic: boolean) => Promise<void>
}

const MAX_PROGRAM_BYTES = 16 * 1024 * 1024
/** How many times a run may find something missing before the device gives up for now. */
const MAX_FETCHES = 256

/** What the error says is missing here, or null: it is about something else. */
function missingHashOf(error: unknown): string | null {
  if (error instanceof CasMissingNodeError) return error.hash
  if (error === null || typeof error !== 'object') return null
  const { code, hash, message } = error as { readonly code?: unknown; readonly hash?: unknown; readonly message?: unknown }
  if ((code === 'MISSING_DEPENDENCY' || code === 'CAS_MISSING_NODE') && typeof hash === 'string') return hash
  return typeof message === 'string' ? /MISSING_DEPENDENCY:cas\/([0-9a-f]{64})/u.exec(message)?.[1] ?? null : null
}

export async function runLawProofCheck(input: LawProofCheckInput, { cas, partition: said = 'public', fetchMissing }: RunLawProofOptions): Promise<LawProofCheckResult> {
  const no = (reason: string): LawProofCheckResult => ({ ok: false, reason })
  if (!isLaw(input.lawSpec) || lawId(input.lawSpec) !== input.law) return no('lawSpec does not match law id')

  const tried = new Set<string>()
  /** Whether what was missing may be here now. */
  const got = async (hash: string): Promise<boolean> => {
    if (fetchMissing === undefined || tried.has(hash) || tried.size >= MAX_FETCHES) return false
    tried.add(hash)
    await fetchMissing([hash], true).catch(() => undefined)
    if (await cas.getRaw(hash, 'any') === null) await fetchMissing([hash], false).catch(() => undefined)
    return true
  }
  /** What `read` gives, once all is here that it takes. `why`: the content is none that it can be read from, on any device. Null: this device lacks something. */
  const whole = async <T>(read: () => Promise<T>): Promise<{ readonly is: T } | { readonly why: string } | null> => {
    for (;;) {
      try { return { is: await read() } } catch (error) {
        const missing = missingHashOf(error)
        if (missing === null) { throwHostFault(error); return { why: error instanceof Error ? error.message : String(error) } }
        if (!await got(missing)) return null
      }
    }
  }
  const here = async (hash: string, partition: 'any' | 'public' = 'any'): Promise<boolean> =>
    await cas.getRaw(hash, partition) !== null || (await got(hash) && await cas.getRaw(hash, partition) !== null)
  const file = (hash: string) => whole(async () => {
    const bytes = await readBlobDag(cas, hash, 'any', { maxBytes: MAX_PROGRAM_BYTES })
    if (bytes === null) throw new CasMissingNodeError(hash, 'any')
    return bytes
  })

  if (!await here(input.lawSpec.checker, 'public')) return 'pending'
  const checker = await readLawChecker(cas, input.lawSpec.checker)
  if (checker === null) return no(`invalid law checker: ${input.lawSpec.checker}`)
  if (checker.binding === 'self' && input.program !== input.proof) return no('proof does not match program (self binding requires program === from)')
  if ((checker.binding === 'program') !== (input.bound !== undefined)) return no(`a checker of the kind '${checker.binding}' takes ${input.bound === undefined ? 'what the program is the hash of' : 'nothing beside the proof'}`)
  if (!await here(input.proof)) return 'pending'
  const partition = await cas.getRaw(input.proof, said) !== null ? said : said === 'public' ? 'private' : 'public'

  let packages: Record<string, string> | undefined, env: Record<string, string> = {}
  if (input.bound !== undefined) {
    const bound = await file(input.bound)
    if (bound === null) return 'pending'
    if ('why' in bound) return no(bound.why)
    if (bytesToHex(sha256Sync(bound.is)) !== input.program) return no('this is not what the program is the hash of')
    const program = readProgram(bound.is)
    if (program === null) return no('this is no program of a topic')
    const module = await file(parseCasRef(program.module)), files: Record<string, Uint8Array> = {}
    if (module === null) return 'pending'
    if ('why' in module) return no(module.why)
    for (const ref of new Set(Object.values(program.imports))) {
      const it = await file(parseCasRef(ref))
      if (it === null) return 'pending'
      if ('why' in it) return no(it.why)
      files[`files/${parseCasRef(ref)}`] = it.is
    }
    const { asks: [before, after], shell } = input.lawSpec
    const [ofProgram, ofLaw] = await Promise.all([
      putTreeDag(cas, { bound: bound.is, module: module.is, hash: utf8(input.program), ...files }, partition),
      putTreeDag(cas, { before: utf8(before), after: utf8(after), id: utf8(input.law), ...(shell === null ? {} : { shell: utf8(shell) }) }, partition),
    ])
    packages = { program: ofProgram.ref, law: ofLaw.ref }
    env = { CHRONOLOG_PROGRAM: input.program, CHRONOLOG_LAW: input.law, CHRONOLOG_PROOF: input.proof, ...(shell === null ? {} : { CHRONOLOG_SHELL: shell }) }
  }

  let output: string | null = null
  for (const [i, step] of checker.steps.entries()) {
    const ran = await whole(async () => (await executeWasiProcV3({
      cas, descriptor: await readWasiProcV3Descriptor(cas, step.descriptor, 'public'), context: null, partition,
      inputs: { args: [...step.args], env, stdinRef: casRef(input.proof), ...(packages === undefined ? {} : { packages }) },
    })).output as { readonly rejected?: string; readonly exitCode?: number; readonly stderr?: string; readonly stdout?: string; readonly stdoutRef?: string })
    if (ran === null) return 'pending'
    if ('why' in ran) return no(`checker failed: ${ran.why}`)
    const { rejected, exitCode, stderr = '', stdout = '', stdoutRef } = ran.is
    if (typeof rejected === 'string') return no(rejected)
    if (exitCode !== 0) return no(stderr.trim().slice(0, 300) || `checker exited ${String(exitCode)}`)
    if (i === 0) output = typeof stdoutRef === 'string' ? parseCasRef(stdoutRef) : stdout.length > 0 ? (await putBlobDag(cas, utf8(stdout), partition)).hash : null
  }
  return checker.binding === 'output' && output !== input.program ? no('checker output does not match program') : { ok: true, output }
}
