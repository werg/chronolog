/**
 * Deterministic WASI proof-checker execution for `law_show` (`by: 'proof'`).
 *
 * Reads the canonical `LawChecker` pinned by `lawSpec.checker` from CAS — NEVER takes checker
 * descriptors or arguments from the submitter — binds the proof (`from`) to `program` according
 * to `checker.binding` (`'self' | 'output' | 'program'`), and executes every pinned WASI step,
 * failing closed on missing blobs, non-zero exit codes, or binding mismatches.
 * Used by both `LogSession` (author + every syncing peer) and `LogService` (public logs).
 */
import { utf8 } from '@chronolog/canonical'
import { casRef, parseCasRef, putBlobDag, putTreeDag, readBlobDag, type ContentAddressedStore } from '@chronolog/records'
import { executeWasiProcV3, readWasiProcV3Descriptor } from '@chronolog/materializer/wasi-proc-v3'
import { isLaw, lawId, readLawChecker, type LawProofCheckInput, type LawProofCheckResult } from './laws.js'

export interface RunLawProofOptions {
  readonly cas: ContentAddressedStore
  readonly partition?: 'public' | 'private'
  /** Optional hook to fetch missing public/private CAS roots before running checkers. */
  readonly fetchMissing?: (hashes: readonly string[], isPublic: boolean) => Promise<void>
}

const MAX_PROGRAM_BYTES = 16 * 1024 * 1024

function missingHashOf(err: unknown): string | null {
  if (err === null || typeof err !== 'object') return null
  const rec = err as { readonly code?: unknown; readonly hash?: unknown; readonly message?: unknown }
  if ((rec.code === 'MISSING_DEPENDENCY' || rec.code === 'CAS_MISSING_NODE') && typeof rec.hash === 'string') return rec.hash
  if (typeof rec.message === 'string') {
    const m = /MISSING_DEPENDENCY:cas\/([0-9a-f]{64})/u.exec(rec.message)
    if (m !== null) return m[1]!
  }
  return null
}

/**
 * Verify a `law_show` (`by: 'proof'`) by loading `LawChecker` from `input.lawSpec.checker` and
 * running every pinned step with its law-fixed arguments. Never accepts caller-supplied args.
 */
export async function runLawProofCheck(
  input: LawProofCheckInput,
  options: RunLawProofOptions,
): Promise<Exclude<LawProofCheckResult, 'pending'>> {
  const { cas, fetchMissing } = options
  if (!isLaw(input.lawSpec) || lawId(input.lawSpec) !== input.law) {
    return { ok: false, reason: 'lawSpec does not match law id' }
  }

  // Load the law-pinned `LawChecker` (descriptors + fixed args + program binding) from public CAS
  if (fetchMissing !== undefined) {
    await fetchMissing([input.lawSpec.checker], true).catch(() => undefined)
  }
  const checker = await readLawChecker(cas, input.lawSpec.checker)
  if (checker === null) {
    return { ok: false, reason: `invalid or missing law checker: ${input.lawSpec.checker}` }
  }

  // Enforce `'self'` binding before running any WASI code: proof blob IS the program archive
  if (checker.binding === 'self' && input.program !== input.proof) {
    return { ok: false, reason: 'proof does not match program (self binding requires program === from)' }
  }

  // Ensure all step descriptor DAGs are fetched when fetchMissing is available
  const descriptorHashes = checker.steps.map(s => parseCasRef(s.descriptor))
  if (fetchMissing !== undefined) {
    await fetchMissing(descriptorHashes, true).catch(() => undefined)
  }

  // Locate proof blob in the requested partition (fallback between public & private)
  let partition: 'public' | 'private' = options.partition ?? 'public'
  if (fetchMissing !== undefined) {
    await fetchMissing([input.proof], partition === 'public').catch(() => undefined)
  }
  if (await cas.getRaw(input.proof, partition) === null) {
    const other: 'public' | 'private' = partition === 'public' ? 'private' : 'public'
    if (await cas.getRaw(input.proof, other) !== null) {
      partition = other
    } else if (fetchMissing !== undefined && partition === 'public') {
      await fetchMissing([input.proof], false).catch(() => undefined)
      if (await cas.getRaw(input.proof, 'private') !== null) partition = 'private'
    }
  }
  if (await cas.getRaw(input.proof, partition) === null) {
    return { ok: false, reason: `proof blob missing: ${input.proof}` }
  }

  // In `'program'` binding mode, mount the actual `program` bytes and `law` statement read-only
  // so the checker cryptographically verifies that `proof` holds for THIS `program` and `law`.
  let extraPackages: Record<string, string> | undefined
  let env: Record<string, string> = {}
  if (checker.binding === 'program') {
    if (fetchMissing !== undefined) {
      await fetchMissing([input.program], partition === 'public').catch(() => undefined)
      if (partition !== 'public') await fetchMissing([input.program], true).catch(() => undefined)
    }
    let programBytes: Uint8Array | null
    const triedProgram = new Set<string>()
    for (;;) {
      try {
        programBytes = await readBlobDag(cas, input.program, partition, { maxBytes: MAX_PROGRAM_BYTES })
          ?? (partition === 'private' ? await readBlobDag(cas, input.program, 'public', { maxBytes: MAX_PROGRAM_BYTES }) : null)
        break
      } catch (err) {
        const miss = missingHashOf(err)
        if (miss !== null && fetchMissing !== undefined && !triedProgram.has(miss) && triedProgram.size < 32) {
          triedProgram.add(miss)
          await fetchMissing([miss], partition === 'public').catch(() => undefined)
          if (partition !== 'public') await fetchMissing([miss], true).catch(() => undefined)
          continue
        }
        return { ok: false, reason: `failed to read program blob ${input.program}: ${err instanceof Error ? err.message : String(err)}` }
      }
    }
    if (programBytes === null) {
      return { ok: false, reason: `program blob missing: ${input.program}` }
    }
    const programPkg = await putTreeDag(cas, { module: programBytes, hash: utf8(input.program) }, partition)
    const lawFiles: Record<string, Uint8Array> = {
      before: utf8(input.lawSpec.asks[0]),
      after: utf8(input.lawSpec.asks[1]),
      id: utf8(input.law),
    }
    if (input.lawSpec.shell !== null) lawFiles['shell'] = utf8(input.lawSpec.shell)
    const lawPkg = await putTreeDag(cas, lawFiles, partition)
    extraPackages = { program: programPkg.ref, law: lawPkg.ref }
    env = {
      CHRONOLOG_PROGRAM: input.program,
      CHRONOLOG_LAW: input.law,
      CHRONOLOG_PROOF: input.proof,
      ...(input.lawSpec.shell === null ? {} : { CHRONOLOG_SHELL: input.lawSpec.shell }),
    }
  }

  let output: string | null = null
  for (let i = 0; i < checker.steps.length; i++) {
    const step = checker.steps[i]!
    const descHash = descriptorHashes[i]!
    // Arguments come EXCLUSIVELY from the law-pinned `LawChecker`, never from the submitter.
    const argv = [...step.args]
    const tried = new Set<string>()
    for (;;) {
      let descriptor
      try {
        descriptor = await readWasiProcV3Descriptor(cas, step.descriptor, 'public')
      } catch (err) {
        const miss = missingHashOf(err)
        if (miss !== null && fetchMissing !== undefined && !tried.has(miss) && tried.size < 32) {
          tried.add(miss)
          await fetchMissing([miss], true).catch(() => undefined)
          continue
        }
        return { ok: false, reason: `invalid checker descriptor ${descHash}: ${err instanceof Error ? err.message : String(err)}` }
      }
      try {
        const run = await executeWasiProcV3({
          cas,
          descriptor,
          inputs: {
            args: argv,
            env,
            stdinRef: casRef(input.proof),
            ...(extraPackages === undefined ? {} : { packages: extraPackages }),
          },
          context: null,
          partition,
        })
        const res = run.output as { readonly rejected?: string; readonly exitCode?: number; readonly stderr?: string; readonly stdout?: string; readonly stdoutRef?: string }
        if (typeof res.rejected === 'string') {
          return { ok: false, reason: res.rejected }
        }
        if (res.exitCode !== 0) {
          const detail = (res.stderr ?? '').trim().slice(0, 300)
          return { ok: false, reason: detail.length > 0 ? detail : `checker exited ${String(res.exitCode)}` }
        }
        if (i === 0) {
          if (typeof res.stdoutRef === 'string') {
            output = parseCasRef(res.stdoutRef)
          } else if (typeof res.stdout === 'string' && res.stdout.length > 0) {
            output = (await putBlobDag(cas, utf8(res.stdout), partition)).hash
          }
        }
        break
      } catch (err) {
        const miss = missingHashOf(err)
        if (miss !== null && fetchMissing !== undefined && !tried.has(miss) && tried.size < 32) {
          tried.add(miss)
          await fetchMissing([miss], partition === 'public').catch(() => undefined)
          if (partition !== 'public') await fetchMissing([miss], true).catch(() => undefined)
          continue
        }
        return { ok: false, reason: `checker failed: ${err instanceof Error ? err.message : String(err)}` }
      }
    }
  }

  // Enforce `'output'` binding: checker step 0 must emit the exact verified `program` bytes
  if (checker.binding === 'output' && (output === null || output !== input.program)) {
    return { ok: false, reason: 'checker output does not match program' }
  }
  if (input.output !== null && output !== input.output) {
    return { ok: false, reason: 'checker output hash does not match declared output' }
  }
  return { ok: true, output }
}
