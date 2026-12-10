import { isSigningPublicKeyHex, signClaim, verifyClaim, type SigningPrivateKey } from '@chronolog/protocol'
import { decodeCasNode, decodeDerivationNode, parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { normalizeVerifiedCasNode, type CasMirrorClient, type MirrorCasNode } from './cas-mirror.js'

export interface PureBuildPin {
  readonly pure: true
  readonly drvRef: string
  /** Expected by an independent lockfile or a previous local evaluation. */
  readonly outputRef: string
  readonly runtime: string
}

export interface PureBuildCacheOptions {
  readonly mirror: CasMirrorClient
  readonly trustedSigners: ReadonlySet<string>
  readonly threshold: number
}

const MAX_NODES = 16_384
const MAX_BYTES = 64 * 1024 * 1024
const LIMITS = { maxNodes: MAX_NODES, maxBytes: MAX_BYTES }
const CACHE = 'chronolog-pure-build/v1'

async function checkPublic(cas: ContentAddressedStore, pin: PureBuildPin) {
  if (pin.pure !== true || !pin.runtime) throw new Error('PURE_BUILD_REQUIRED')
  const node = await cas.get(parseCasRef(pin.drvRef), 'public')
  if (!node) throw new Error('PUBLIC_DERIVATION_REQUIRED')
  const drv = decodeDerivationNode(node.bytes, node.links)
  if (drv.inputs.some(input => 'salted' in input)) throw new Error('PRIVATE_INPUT_REFUSED')
  return parseCasRef(pin.outputRef)
}

// Walk only children linked from the pinned output, ignoring unrelated data in
// a remote bundle. A partial response is never a successful cache hit.
async function closure(root: string, fetchNodes: (hash: string) => Promise<readonly MirrorCasNode[]>) {
  const nodes = new Map<string, Uint8Array>()
  const required = new Set([root])
  let size = 0
  for (const hash of required) {
    if (!nodes.has(hash)) {
      const batch = await fetchNodes(hash)
      if (!batch.length || batch.length > MAX_NODES) throw new Error('BUILD_GRAPH_MISSING')
      for (const node of batch) {
        if (nodes.has(node.hash)) continue
        const bytes = normalizeVerifiedCasNode(node.hash, node.bytes)
        if (!bytes || nodes.size >= MAX_NODES || (size += bytes.length) > MAX_BYTES) throw new Error('BUILD_GRAPH_INVALID')
        nodes.set(node.hash, bytes)
      }
    }
    const encoded = nodes.get(hash)
    if (!encoded) throw new Error('BUILD_GRAPH_MISSING')
    for (const child of decodeCasNode(encoded).links) {
      required.add(child)
      if (required.size > MAX_NODES) throw new Error('BUILD_GRAPH_TOO_LARGE')
    }
  }
  return Array.from(required, hash => ({ hash, bytes: nodes.get(hash)!, partition: 'public' as const }))
}

/**
 * Share public, pinned build results across logs without placing external
 * claims into the execution memo. The pin supplies integrity and the distinct
 * ML-DSA signers supply provenance. Neither replaces local execution in a fold.
 */
export function createPureBuildCache({ mirror, trustedSigners, threshold }: PureBuildCacheOptions) {
  const signers = new Set(trustedSigners)
  if (!Number.isSafeInteger(threshold) || threshold < 1 || threshold > signers.size ||
      ![...signers].every(isSigningPublicKeyHex)) throw new Error('BUILD_QUORUM_INVALID')
  return {
    async publish(cas: ContentAddressedStore, pin: PureBuildPin, signer: string, key: SigningPrivateKey) {
      const snapshot = { ...pin }
      const hash = await checkPublic(cas, snapshot)
      if (!signers.has(signer)) throw new Error('BUILD_SIGNER_UNTRUSTED')
      // Inspect the entire closure before any upload, including private-only or missing children.
      const nodes = await closure(hash, root => cas.collectSubgraph([root], { ...LIMITS, allowedPartition: 'public' }))
      const claim = await signClaim({
        kind: 'build', drvRef: snapshot.drvRef, outputRef: snapshot.outputRef,
        runtime: snapshot.runtime, context: { format: CACHE, pure: true },
      }, signer, key)
      let batch: MirrorCasNode[] = [], size = 0
      const flush = async () => {
        if (!await mirror.pushSubgraph(batch[0]!.hash, batch)) throw new Error('BUILD_UPLOAD_REFUSED')
        batch = []
        size = 0
      }
      for (const node of nodes) {
        if (batch.length && (batch.length >= 1024 || size + node.bytes.length > 7 * 1024 * 1024)) await flush()
        batch.push(node)
        size += node.bytes.length
      }
      await flush()
      if (!await mirror.publishDerivationAttestation(claim)) throw new Error('BUILD_CLAIM_REFUSED')
      return claim
    },
    async restore(cas: ContentAddressedStore, pin: PureBuildPin): Promise<boolean> {
      const snapshot = { ...pin }
      const hash = await checkPublic(cas, snapshot)
      try {
        const { attestations } = await mirror.fetchDerivationAttestations(snapshot.drvRef)
        const matching = new Set<string>(), conflicting = new Set<string>()
        for (const claim of attestations) {
          if (!signers.has(claim.signer) || !verifyClaim(claim, 'build')) continue
          const { drvRef, outputRef, runtime, context } = claim.payload
          if (drvRef !== snapshot.drvRef || runtime !== snapshot.runtime ||
              !context || typeof context !== 'object' || Array.isArray(context) ||
              !('format' in context) || context.format !== CACHE || !('pure' in context) || context.pure !== true) continue
          if (outputRef === snapshot.outputRef) matching.add(claim.signer)
          else conflicting.add(claim.signer)
        }
        for (const signer of conflicting) matching.delete(signer)
        if (matching.size < threshold) return false
        const nodes = await closure(hash, root => mirror.fetchSubgraph(root, LIMITS))
        await cas.putManyVerified(nodes)
        return true
      } catch {
        // A failed mirror, corrupt bundle or missing link is a miss. The caller can rebuild.
        return false
      }
    },
  }
}
