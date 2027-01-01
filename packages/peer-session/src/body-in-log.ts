/**
 * What runs a log's reducers as content of the log: the interpreter and the heavy builtins (`chronolog:sqlite`), of which each device comes with its own
 * (`interpreter-in-log.ts`, `builtin-in-log.ts`) and bindings may name others. Loaded when one is carried or looked for.
 */
import { CasContentInvalidError, CasMissingNodeError, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import type { ContentToSend } from './log-content-probe.js'
import { PROGRAM_MAX_BYTES, programRef } from './program-bodies.js'

/**
 * Whether the service has all of the body `ref`: it had it (`probe`), or got it now (`put`, a node before those that it links).
 * `own`: that body as this device has it, null where it can't be read here, as where the host only has it compiled. Another body than `ref` isn't given.
 */
export async function carryBody(
  ref: string,
  own: () => Promise<Uint8Array | null>,
  probe: (hashes: readonly string[]) => Promise<readonly string[]>,
  put: (cas: ContentToSend, hashes: readonly string[], root: string) => Promise<void>,
): Promise<boolean> {
  const root = parseCasRef(ref)
  if ((await probe([root])).includes(root)) return true
  const body = await own()
  if (body === null || programRef(body) !== ref) return false
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), nodes: string[] = []
  await putBlobDag({ put: async (...node) => { const hash = await cas.put(...node); nodes.unshift(hash); return hash } }, body, 'public')
  await put(cas, nodes, root)
  return true
}

/** Whether `cas` has all of the body `ref`. One that is here and can't be read as a body is for the sandbox to refuse. */
export async function bodyIsHere(cas: ContentAddressedStore, ref: string): Promise<boolean> {
  try { return await readBlobDag(cas, parseCasRef(ref), 'public', { maxBytes: PROGRAM_MAX_BYTES }) !== null } catch (err) {
    if (err instanceof CasMissingNodeError) return false
    if (err instanceof CasContentInvalidError || err instanceof Error && err.message === 'CAS_BLOB_READ_LIMIT_EXCEEDED') return true
    throw err
  }
}
