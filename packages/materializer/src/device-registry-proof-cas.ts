import { assertCanonicalCbor } from '@chronolog/canonical'
import { casRef, parseCasRef, putBlobDag, type ContentAddressedStore } from '@chronolog/records'
import { createDeviceRegistryProofVerifier, DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED, rejectDeviceRegistryProofProfile, type DeviceRegistryProjectionProof, type DeviceRegistryProjectionRequirement, type DeviceRegistryProofLimits, type DeviceRegistryProofVerifierOptions } from './device-registry-proof.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { FuelMeter, hostBytesFuel } from './wasm-sandbox.js'

export interface DeviceRegistryProofRefs {
  readonly receiptRef: string
  readonly journalRef: string
}

/** Public proof material uses ordinary chunked CAS blobs, never the source replay witness. */
export async function putDeviceRegistryProjectionProof(cas: ContentAddressedStore, proof: DeviceRegistryProjectionProof): Promise<DeviceRegistryProofRefs> {
  if (!DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED) return rejectDeviceRegistryProofProfile()
  if (proof.receipt.length === 0 || proof.receipt.length > 1024 * 1024 || proof.journal.length > 32768) throw new Error('DEVICE_PROOF_BYTES_INVALID')
  const receipt = await putBlobDag(cas, proof.receipt, 'public')
  const journal = await putBlobDag(cas, proof.journal, 'public')
  return { receiptRef: casRef(receipt.hash), journalRef: casRef(journal.hash) }
}

function proofBlobTree(bytes: Uint8Array, links: readonly string[]) {
  if (links.length === 0) return null
  if (links.length > 64) throw new Error('DEVICE_PROOF_DAG_INVALID')
  const value = assertCanonicalCbor(bytes, {
    maxBytes: 8192, maxDepth: 4, maxArrayItems: 64, maxMapItems: 3,
    maxTextBytes: 64, maxBlobBytes: 0, maxBignumBytes: 0,
  })
  if (!(value instanceof Map) || value.size !== 3 || value.get('format') !== 'chronolog-blob/v1') throw new Error('DEVICE_PROOF_DAG_INVALID')
  const size: unknown = value.get('bytes'), children: unknown = value.get('children')
  if (typeof size !== 'bigint' || size < 0n || size > 1048576n || !Array.isArray(children) || children.length === 0 || children.length > 64) throw new Error('DEVICE_PROOF_DAG_INVALID')
  const rows = children.map(child => {
    if (!Array.isArray(child) || child.length !== 2 || typeof child[0] !== 'string' || !/^[0-9a-f]{64}$/.test(child[0]) ||
        typeof child[1] !== 'bigint' || child[1] < 0n || child[1] > size) throw new Error('DEVICE_PROOF_DAG_INVALID')
    return { hash: child[0], bytes: Number(child[1]) }
  })
  const referenced = [...new Set(rows.map(child => child.hash))].sort()
  if (rows.reduce((sum, child) => sum + child.bytes, 0) !== Number(size) || referenced.length !== links.length || referenced.some((hash, i) => hash !== links[i])) throw new Error('DEVICE_PROOF_DAG_INVALID')
  return { bytes: Number(size), children: rows }
}

async function readBoundedBlob(cas: ContentAddressedStore, ref: string, maxBytes: number, fuel: FuelMeter): Promise<Uint8Array> {
  const root = parseCasRef(ref)
  const first = await cas.get(root, 'public')
  if (first === null) throw new MissingDependencyError(root, 'cas')
  if (first.bytes.length > maxBytes) throw new Error('DEVICE_PROOF_BYTES_INVALID')
  fuel.charge(hostBytesFuel(first.bytes.length))
  const firstTree = proofBlobTree(first.bytes, first.links)
  const size = firstTree?.bytes ?? first.bytes.length
  if (size > maxBytes) throw new Error('DEVICE_PROOF_BYTES_INVALID')
  const out = new Uint8Array(size), stack = [{ hash: root, bytes: size }]
  let offset = 0, visited = 0
  while (stack.length > 0) {
    if (++visited > 4096) throw new Error('DEVICE_PROOF_DAG_LIMIT')
    const { hash, bytes } = stack.pop()!
    const node = hash === root ? first : await cas.get(hash, 'public')
    if (node === null) throw new MissingDependencyError(hash, 'cas')
    if (node.bytes.length > maxBytes) throw new Error('DEVICE_PROOF_BYTES_INVALID')
    if (hash !== root) fuel.charge(hostBytesFuel(node.bytes.length))
    const tree = hash === root ? firstTree : proofBlobTree(node.bytes, node.links)
    // Every edge commits its child's byte length, not only the root total.
    if ((tree?.bytes ?? node.bytes.length) !== bytes) throw new Error('DEVICE_PROOF_DAG_SIZE')
    if (tree !== null) {
      if (tree.bytes > size || stack.length + tree.children.length > 4096) throw new Error('DEVICE_PROOF_DAG_LIMIT')
      for (let i = tree.children.length - 1; i >= 0; i--) stack.push(tree.children[i]!)
    } else {
      if (offset + node.bytes.length > size) throw new Error('DEVICE_PROOF_DAG_SIZE')
      out.set(node.bytes, offset)
      offset += node.bytes.length
    }
  }
  if (offset !== size) throw new Error('DEVICE_PROOF_DAG_SIZE')
  return out
}

/** Kernel-safe fixed backend, with shared deterministic fuel for CAS reads and proof verification. */
export async function createDeviceRegistryCasProofVerifier(options: DeviceRegistryProofVerifierOptions & {
  readonly cas: ContentAddressedStore
  readonly wasm?: Uint8Array
}) {
  if (!DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED) return rejectDeviceRegistryProofProfile()
  const verifier = await createDeviceRegistryProofVerifier(options.wasm, options)
  return {
    async verify(refs: DeviceRegistryProofRefs, requirement: DeviceRegistryProjectionRequirement, limits: DeviceRegistryProofLimits = {}) {
      const fuel = limits.fuel ?? new FuelMeter(2_000_000)
      const journal = await readBoundedBlob(options.cas, refs.journalRef, 32768, fuel)
      const receipt = await readBoundedBlob(options.cas, refs.receiptRef, 1024 * 1024, fuel)
      return verifier.verify({ receipt, journal }, requirement, { ...limits, fuel })
    },
  }
}
