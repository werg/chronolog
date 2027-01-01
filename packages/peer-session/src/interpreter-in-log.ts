/** The interpreter of reducers that this device was built with, as its log has it (`LogSession.carryInterpreter`, `body-in-log.ts`). Loaded when it is needed. */
import { ownInterpreterBody } from '@chronolog/materializer/quickjs-interpreter'
import { programRef } from './program-bodies.js'
import { QUICKJS_INTERPRETER_REF } from './program-registry.js'

/** Its body, made anew from what the host serves anyway, so no device stores it for others. Null where the host only has it compiled, or serves another version by now. */
export async function ownBody(): Promise<Uint8Array | null> {
  const body = await ownInterpreterBody()
  return body !== null && programRef(body) === QUICKJS_INTERPRETER_REF ? body : null
}
