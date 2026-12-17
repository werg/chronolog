import { declaredContent } from './log-programs.js'
import type { SignedFact } from '@chronolog/kernel'
import { casNodeHashMatches, contentResourceHashes, decodeCasNode, encodeCasNode, type ContentAddressedStore } from '@chronolog/records'

// Live evidence only. Do not traverse checkpoint trees or fault pages into the sender.
export const RESULT_BYTES = 64 * 1024
export const RESULT_COUNT = 64
export interface ResultNode { readonly hash: string; readonly bytes: Uint8Array }

export function resultRoots(facts: readonly SignedFact[]): string[] {
  const roots = new Set<string>()
  for (const fact of facts) {
    if (fact.label !== 'public') continue
    for (const part of fact.parts) {
      if (part.kind !== 'assertion' || part.relation !== 'claim' || part.tuple[0] !== 'execution') continue
      for (const hash of contentResourceHashes([part.tuple[2], part.tuple[7]])) {
        roots.add(hash)
        if (roots.size === RESULT_COUNT) return [...roots]
      }
    }
  }
  return [...roots]
}

// The same declarations govern local reads, peer transfer and historical publication.
function publicRoots(facts: readonly SignedFact[]): string[] {
  const roots = new Set<string>()
  for (const fact of facts) {
    if (fact.label !== 'public') continue
    for (const hash of declaredContent(fact)) {
      roots.add(hash)
      if (roots.size === RESULT_COUNT) return [...roots]
    }
  }
  return [...roots]
}

export function packResults(cas: ContentAddressedStore, facts: readonly SignedFact[], budget: number): ResultNode[] {
  const roots = publicRoots(facts)
  const wanted = new Set(roots)
  const out: ResultNode[] = []
  let left = Math.min(RESULT_BYTES, budget)
  for (const hash of wanted) {
    if (left <= 0 || out.length === RESULT_COUNT) break
    const node = cas.getSyncView(hash, 'public')
    if (!node || node.bytes.length > left) continue
    const bytes = encodeCasNode(node.bytes, node.links)
    if (bytes.length > left) continue
    out.push({ hash, bytes })
    left -= bytes.length
    if (roots.includes(hash)) for (const child of node.links) {
      if (wanted.size >= RESULT_COUNT) break
      wanted.add(child)
    }
  }
  return out
}

// Only newly admitted facts authorize these hints. A bad or omitted hint cannot
// invalidate a signed fact, create a new root, or bypass the usual claim policy.
export async function takeResults(cas: ContentAddressedStore, facts: readonly SignedFact[], nodes: readonly ResultNode[]): Promise<void> {
  const roots = new Set(publicRoots(facts))
  const allowed = new Set(roots)
  const verified = []
  let left = RESULT_BYTES
  for (const { hash, bytes } of nodes.slice(0, RESULT_COUNT)) {
    left -= bytes.length
    if (left < 0) break
    if (!allowed.delete(hash) || !casNodeHashMatches(hash, bytes)) continue
    let node
    try { node = decodeCasNode(bytes) } catch { continue }
    if (node.bytes.length > cas.maxChunkBytes || node.links.some((v, i) => i > 0 && node.links[i - 1]! >= v)) continue
    if (roots.has(hash)) for (const child of node.links) allowed.add(child)
    if (!cas.getSyncView(hash, 'public')) verified.push({ hash, bytes, partition: 'public' as const })
  }
  if (verified.length) await cas.putManyVerified(verified)
}
