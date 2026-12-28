/** Interpreters of reducers as content of a log: the one that this device was built with (`LogSession.carryInterpreter`), and others that bindings name. Loaded when one is needed. */
import { ownInterpreterBody } from '@chronolog/materializer/quickjs-interpreter'
import { CasContentInvalidError, CasMissingNodeError, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import type { ContentToSend } from './log-content-probe.js'
import { PROGRAM_MAX_BYTES, programRef } from './program-bodies.js'
import { QUICKJS_INTERPRETER_REF } from './program-registry.js'

/** Its body, made anew from what the host serves anyway, so no device stores it for others. Null where the host only has it compiled, or serves another version by now. */
export async function ownBody(): Promise<Uint8Array | null> {
  const body = await ownInterpreterBody()
  return body !== null && programRef(body) === QUICKJS_INTERPRETER_REF ? body : null
}

/** Whether the service has all of the interpreter `ref`, which is this device's own: it had it (`probe`), or got it now (`put`, a node before those that it links). */
export async function carryInterpreter(ref: string, probe: (hashes: readonly string[]) => Promise<readonly string[]>, put: (cas: ContentToSend, hashes: readonly string[], root: string) => Promise<void>): Promise<boolean> {
  const root = parseCasRef(ref)
  if ((await probe([root])).includes(root)) return true
  const body = await ownBody()
  if (body === null) return false
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), nodes: string[] = []
  await putBlobDag({ put: async (...node) => { const hash = await cas.put(...node); nodes.unshift(hash); return hash } }, body, 'public')
  await put(cas, nodes, root)
  return true
}

/** Whether `cas` has all of the interpreter `ref`. One that is here and can't be read as a body is for the sandbox to refuse. */
export async function interpreterIsHere(cas: ContentAddressedStore, ref: string): Promise<boolean> {
  try { return await readBlobDag(cas, parseCasRef(ref), 'public', { maxBytes: PROGRAM_MAX_BYTES }) !== null } catch (err) {
    if (err instanceof CasMissingNodeError) return false
    if (err instanceof CasContentInvalidError || err instanceof Error && err.message === 'CAS_BLOB_READ_LIMIT_EXCEEDED') return true
    throw err
  }
}
