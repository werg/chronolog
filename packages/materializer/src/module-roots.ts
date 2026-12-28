/**
 * What our own proofs of WebAssembly know a module by (docs/WASM_NATIVE_PROOFS.md): the root of its lines and its first cells. A checker that has the root of each module of a run needs none of the modules.
 * The checker makes a root itself from a module that it has room to lower. The roots of larger ones are on a list that comes with whatever a device trusts anyway, such as the image of its OS.
 */
import { concatBytes, hexToBytes } from '@chronolog/canonical'
import { type ContentAddressedStore, parseCasRef } from '@chronolog/records'
import { readProofBlob } from './proof-blobs.js'
import type { FuelMeter } from './wasm-sandbox.js'
import { MODULE_ROOT_BYTES, processProofVerifier, type ProcessProofVerifier, type RunBeside, WASM_NATIVE_MAX_MODULE_BYTES } from './process-proof-verifier.js'

/** One module of a run. `exceptions`: of a library, that it is there for programs with exceptions. */
export interface RunModule { readonly module: string; readonly exceptions?: boolean }
/** Roots that are trusted like the checker: whoever writes such a list can have it say that any run is a module's. */
export type ModuleRoots = ReadonlyMap<string, Uint8Array>

const key = ({ module, exceptions = false }: RunModule, beside: number): string => `${parseCasRef(module)} ${exceptions ? 1 : 0} ${beside}`

/** The list as the example `roots` in proofs/wasm-native/checker writes it: in each line a module's hash, 1 for a library of programs with exceptions, and the root. */
export function parseModuleRoots(text: string): ModuleRoots {
  const all = new Map<string, Uint8Array>()
  for (const line of text.split('\n')) {
    if (line === '') continue
    const [, module, exceptions, hex] = /^([0-9a-f]{64}) ([01]) ([0-9a-f]+)$/.exec(line) ?? [], root = hex === undefined || hex.length !== 2 * MODULE_ROOT_BYTES ? undefined : hexToBytes(hex)
    if (module === undefined || root === undefined) throw new Error('MODULE_ROOTS_INVALID')
    const at = `${module} ${exceptions!} ${root[0]!}`
    if (all.has(at)) throw new Error('MODULE_ROOTS_INVALID')
    all.set(at, root)
  }
  return all
}

/** What the verifier made of modules on this device, with what each took: a check costs the same whether or not somebody else had the module checked before. */
const made = new Map<string, { readonly bytes: Uint8Array; readonly fuel: number }>()
const MOST_MADE = 4096
async function once(cas: ContentAddressedStore, at: string, ref: string, fuel: FuelMeter, make: (verifier: ProcessProofVerifier, module: Uint8Array) => Uint8Array): Promise<Uint8Array> {
  let mine = made.get(at)
  if (mine !== undefined) fuel.charge(mine.fuel)
  else {
    const before = fuel.remaining, module = await readProofBlob(cas, ref, WASM_NATIVE_MAX_MODULE_BYTES, fuel).catch((error: unknown) => {
      // Too large to be made here: whoever checks has to be given its root
      if (error instanceof Error && error.message === 'PROOF_BYTES_INVALID') throw new Error(`WASI_PROCESS_MODULE_NOT_LISTED:${ref}`, { cause: error })
      throw error
    })
    const bytes = make(await processProofVerifier(), module)
    mine = { bytes, fuel: before - fuel.remaining }
    if (made.size >= MOST_MADE) made.delete(made.keys().next().value!)
    made.set(at, mine)
  }
  return mine.bytes
}

/** What a module is known by in the list of a batch. */
export const moduleKnownBy = (cas: ContentAddressedStore, module: string, fuel: FuelMeter): Promise<Uint8Array> =>
  once(cas, `${parseCasRef(module)} known`, module, fuel, (verifier, bytes) => verifier.knownBy(bytes, fuel))

/** The roots of these modules, one after the other, as the checker takes them. */
export async function moduleRoots(cas: ContentAddressedStore, modules: readonly RunModule[], beside: RunBeside, { roots, fuel }: { readonly roots?: ModuleRoots; readonly fuel: FuelMeter }): Promise<Uint8Array> {
  const all: Uint8Array[] = []
  for (const one of modules) {
    const at = key(one, beside), listed = roots?.get(at)
    all.push(listed ?? await once(cas, at, one.module, fuel, (verifier, module) => verifier.root({ module, beside, exceptions: one.exceptions ?? false }, fuel)))
  }
  return concatBytes(...all)
}
