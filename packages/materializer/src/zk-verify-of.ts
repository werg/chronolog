/**
 * What `chronolog_proc.zk_verify_module` is given to check a proof by: the one module of a run, or, where a proof is of more than that, this form of everything that the check takes
 * (`zk` writes it, proofs/system/zk). No module begins as it does.
 *
 * ```text
 * "chronolog-zk-of/v1\0" | u32 length, the list of a batch (empty: none) | u32 n | n × (u8 exceptions | u32 length, module), the program first | if n is 0: 32 bytes that a hidden program is known by
 * ```
 *
 * Numbers are little-endian. Only a batch can be of a hidden program here: the proof of one run of one takes `zk_verify`.
 */
import { concatBytes, utf8 } from '@chronolog/canonical'
import { FuelMeter } from './wasm-sandbox.js'
import { batchLists, besideOfProof, type ProcessProofVerifier, type ProvedRun, WASM_NATIVE_MAX_MODULE_BYTES, ZK_VERIFY_BUDGET } from './process-proof-verifier.js'

const MAGIC = utf8('chronolog-zk-of/v1\0')
/** The most bytes that the form has in all, and the most modules in it: more than a folded proof has places for. */
export const MOST_ZK_OF_BYTES = 8 * 1024 * 1024
const MOST_ZK_OF_MODULES = 64
/** What the verifier may take to make the root of one module, or what it is known by: the largest takes some 10 million. */
const ZK_ROOT_BUDGET = 12_000_000

export interface ZkOf {
  readonly list?: Uint8Array
  readonly modules: readonly { readonly module: Uint8Array; readonly exceptions: boolean }[]
  readonly image?: Uint8Array
}

/** Undefined: not such a form, or a broken one. */
export function readZkOf(bytes: Uint8Array): ZkOf | undefined {
  let at = 0
  const take = (n: number): Uint8Array | undefined => at + n > bytes.length ? undefined : bytes.subarray(at, at += n)
  const number = (): number | undefined => {
    const four = take(4)
    return four === undefined ? undefined : new DataView(four.buffer, four.byteOffset, 4).getUint32(0, true)
  }
  if (!startsZkOf(bytes)) return undefined
  at = MAGIC.length
  const listLength = number(), list = listLength === undefined ? undefined : take(listLength), n = number()
  if (list === undefined || n === undefined || n > MOST_ZK_OF_MODULES) return undefined
  const modules: { module: Uint8Array; exceptions: boolean }[] = []
  for (let i = 0; i < n; i++) {
    const exceptions = take(1)?.[0], length = number(), module = length === undefined || length > WASM_NATIVE_MAX_MODULE_BYTES ? undefined : take(length)
    if (module === undefined || (exceptions !== 0 && exceptions !== 1)) return undefined
    modules.push({ module, exceptions: exceptions === 1 })
  }
  const image = n === 0 ? take(32) : undefined
  if (at !== bytes.length || (n === 0 && (image === undefined || list.length === 0))) return undefined
  return { ...(list.length === 0 ? {} : { list }), modules, ...(image === undefined ? {} : { image }) }
}
export const startsZkOf = (bytes: Uint8Array): boolean => bytes.length >= MAGIC.length && MAGIC.every((byte, i) => bytes[i] === byte)

/** How many times the verifier has to work through a module before it checks: each costs the caller as much as a check. */
export function zkOfRoots(proof: Uint8Array, of: ZkOf): number {
  if (of.list !== undefined) return of.modules.length
  return besideOfProof(proof) === undefined ? 0 : of.modules.length
}

/** Whether the proof holds, as `verifyWasiProcessProof` decides it from a certificate. A refusal throws. */
export function checkZkOf(verifier: ProcessProofVerifier, proof: Uint8Array, run: Uint8Array, of: ZkOf): void {
  const invalid = (): never => { throw new Error('WASI_PROCESS_PROOF_INVALID') }
  const [first, ...others] = of.modules
  if (of.list !== undefined) {
    // What a run with other modules is known by in a list, the verifier doesn't say yet
    if (others.length > 0) invalid()
    const knownBy = of.image ?? verifier.knownBy(first!.module, new FuelMeter(ZK_ROOT_BUDGET))
    if (!batchLists(of.list, run, knownBy)) invalid()
    verifier.verifyBatch(proof, of.list, new FuelMeter(ZK_VERIFY_BUDGET))
    return
  }
  const beside = besideOfProof(proof)
  let by: Pick<ProvedRun, 'module' | 'roots'>
  if (beside === undefined) {
    if (others.length > 0) invalid()
    by = { module: first!.module }
  } else {
    by = { roots: concatBytes(...of.modules.map(({ module, exceptions }) => verifier.root({ module, beside, exceptions }, new FuelMeter(ZK_ROOT_BUDGET)))) }
  }
  verifier.verify({ proof, run, ...by }, new FuelMeter(ZK_VERIFY_BUDGET))
}
