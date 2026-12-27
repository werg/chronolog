/**
 * Program bodies a log names by content (docs/SOVEREIGN_DOMAINS.md §4): finality verifiers,
 * interpreters, proof verifiers, authority rule sets and hooks. There is one hash check
 * (`programRef`) and one store per session (`ProgramBodies`).
 *
 * - Anything the authority fold evaluates travels inline in its authority fact. Ingesting that
 *   fact stores the body, so `held()` answers synchronously and the authority fold never waits.
 * - Larger bodies (interpreters, verifiers) may be named by ref only. Their consumers fetch them
 *   with `ensure()` before running and interrupt as `missing-content` while one is missing.
 */
import { casRef, computeBlobDagHash } from '@chronolog/records'

/** The most bytes a program body may carry inline in a fact. */
export const PROGRAM_INLINE_MAX_BYTES = 256 * 1024

/** The most bytes of a program body (the profile of pinned programs caps their memory anyway). */
export const PROGRAM_MAX_BYTES = 16 << 20

/** The content address of a program body (`cas:sha256-<hex>` of its blob DAG). */
export function programRef(bytes: Uint8Array): string {
  return casRef(computeBlobDagHash(bytes))
}

/**
 * Check an inline body against the ref its fact names. Throws `PROGRAM_BODY_TOO_LARGE` or
 * `PROGRAM_BODY_MISMATCH`; a fold refuses the fact on either.
 */
export function checkInlineProgram(ref: string, bytes: Uint8Array, maxBytes = PROGRAM_INLINE_MAX_BYTES): void {
  if (!(bytes instanceof Uint8Array) || bytes.length > maxBytes) throw new Error('PROGRAM_BODY_TOO_LARGE')
  if (programRef(bytes) !== ref) throw new Error('PROGRAM_BODY_MISMATCH')
}

/** The program bodies a session holds, by ref. */
export class ProgramBodies {
  readonly #bodies = new Map<string, Uint8Array>()

  /** Keep a body and return its ref. */
  put(bytes: Uint8Array): string {
    const ref = programRef(bytes)
    if (!this.#bodies.has(ref)) this.#bodies.set(ref, bytes.slice())
    return ref
  }

  /** Keep an inline body after checking it against the ref its fact names. */
  putInline(ref: string, bytes: Uint8Array, maxBytes = PROGRAM_INLINE_MAX_BYTES): void {
    checkInlineProgram(ref, bytes, maxBytes)
    if (!this.#bodies.has(ref)) this.#bodies.set(ref, bytes.slice())
  }

  /** The body for `ref` if held (synchronous: what folds call). */
  held(ref: string): Uint8Array | undefined {
    return this.#bodies.get(ref)
  }

  /** Snapshot of every held inline body (for authority checkpoints). */
  snapshot(): Record<string, Uint8Array> {
    const out: Record<string, Uint8Array> = {}
    for (const [ref, bytes] of this.#bodies) out[ref] = bytes.slice()
    return out
  }

  /**
   * Fetch the bodies not yet held. Each fetched body is checked against its ref, and one that does
   * not match is dropped. Returns the refs still missing.
   */
  async ensure(refs: readonly string[], fetch: (missing: readonly string[]) => Promise<readonly (Uint8Array | null)[]>): Promise<readonly string[]> {
    const missing = [...new Set(refs)].filter(ref => !this.#bodies.has(ref))
    if (missing.length === 0) return []
    const fetched = await fetch(missing)
    missing.forEach((ref, i) => {
      const bytes = fetched[i]
      if (bytes instanceof Uint8Array && programRef(bytes) === ref) this.#bodies.set(ref, bytes.slice())
    })
    return missing.filter(ref => !this.#bodies.has(ref))
  }
}
