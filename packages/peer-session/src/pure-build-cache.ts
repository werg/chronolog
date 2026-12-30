import { decodeCasNode, decodeDerivationNode, parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import type { CasMirrorClient } from './cas-mirror.js'
import { normalizeVerifiedCasNode, type MirrorCasNode } from './cas-node-normalize.js'

export interface PureBuildPin {
  readonly pure: true
  readonly drvRef: string
  /** What it gives: from a lockfile, a previous local evaluation, or a claim in a log that this device trusts. */
  readonly outputRef: string
}

const MAX_NODES = 16_384
const MAX_BYTES = 64 * 1024 * 1024
const LIMITS = { maxNodes: MAX_NODES, maxBytes: MAX_BYTES }

async function checkPublic(cas: ContentAddressedStore, pin: PureBuildPin) {
  if (pin.pure !== true) throw new Error('PURE_BUILD_REQUIRED')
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
 * Shares public build results across logs. The pin names the output, so the bytes are the ones it means or they aren't taken, whoever
 * serves them. It says nothing to a fold, which runs the build or goes by its log's claims.
 */
export function createPureBuildCache({ mirror }: { readonly mirror: CasMirrorClient }) {
  return {
    async publish(cas: ContentAddressedStore, pin: PureBuildPin): Promise<void> {
      const hash = await checkPublic(cas, { ...pin })
      // Inspect the entire closure before any upload, including private-only or missing children.
      const nodes = await closure(hash, root => cas.collectSubgraph([root], { ...LIMITS, allowedPartition: 'public' }))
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
    },
    async restore(cas: ContentAddressedStore, pin: PureBuildPin): Promise<boolean> {
      const hash = await checkPublic(cas, { ...pin })
      try {
        await cas.putManyVerified(await closure(hash, root => mirror.fetchSubgraph(root, LIMITS)))
        return true
      } catch {
        // A failed mirror, corrupt bundle or missing link is a miss. The caller can rebuild.
        return false
      }
    },
  }
}
