/** The interpreter that this device was built with, as content of a log (`LogSession.carryInterpreter`). Loaded once for each log, if at all. */
import { ownInterpreterBody } from '@chronolog/materializer/quickjs-interpreter'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag } from '@chronolog/records'
import type { ContentToSend } from './log-content-probe.js'
import { programRef } from './program-bodies.js'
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
