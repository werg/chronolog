import { isControlTopic } from '@chronolog/protocol'
import { decodeCasNode, hashCasNode, parseCasRef, tryParseCasRef, type ContentAddressedStore } from '@chronolog/records'

const HEX32 = /^[0-9a-f]{64}$/u

function collectCasStringsFromJson(value: unknown, out: Set<string>, depth = 0): void {
  if (depth > 24 || value === null || value === undefined) return
  if (typeof value === 'string') {
    const hash = tryParseCasRef(value)
    if (hash !== null) out.add(hash)
    return
  }
  if (Array.isArray(value)) {
    for (const item of value) collectCasStringsFromJson(item, out, depth + 1)
    return
  }
  if (typeof value === 'object') {
    const rec = value as Record<string, unknown>
    // Also retain explicit casRoots arrays (e.g. $mounts.<name>.casRoots)
    if (Array.isArray(rec.casRoots)) {
      for (const h of rec.casRoots) {
        if (typeof h === 'string' && HEX32.test(h)) out.add(h)
      }
    }
    for (const v of Object.values(rec)) collectCasStringsFromJson(v, out, depth + 1)
  }
}

/** Walk public control references and authenticated roots without opening a session. */
export async function collectControlReferencedCasHashes(options: {
  readonly genesis?: { readonly initialTopics: Readonly<Record<string, unknown>>; readonly executionState?: Readonly<Record<string, string>> }
  readonly executionState?: Readonly<Record<string, string>>
  readonly publicOps?: readonly { readonly updates: readonly { readonly topic: string; readonly input: unknown }[]
    readonly historyInclusion?: { readonly historyRef: string } }[]
  readonly verifiedEvidence?: readonly { readonly payload: unknown }[]
  readonly topics?: Readonly<Record<string, unknown>>
  readonly cas?: ContentAddressedStore
  readonly casNodes?: ReadonlyMap<string, Uint8Array>
  readonly roots?: readonly string[]
}): Promise<Set<string>> {
  const roots = new Set<string>()
  for (const ref of options.roots ?? []) roots.add(HEX32.test(ref) ? ref : parseCasRef(ref))
  for (const state of [options.genesis?.executionState, options.executionState]) {
    if (state?.public !== undefined) roots.add(parseCasRef(state.public))
  }
  for (const topics of [options.genesis?.initialTopics, options.topics]) {
    for (const [topic, value] of Object.entries(topics ?? {})) {
      if (isControlTopic(topic)) collectCasStringsFromJson(value, roots)
    }
  }
  for (const op of options.publicOps ?? []) {
    collectCasStringsFromJson(op.historyInclusion?.historyRef, roots)
    for (const update of op.updates) if (isControlTopic(update.topic)) collectCasStringsFromJson(update.input, roots)
  }
  for (const { payload } of options.verifiedEvidence ?? []) {
    const evidence = payload as { derivation?: { drvRef?: string; outputRef?: string }; coverageRef?: string } | null
    if (!evidence?.derivation) continue
    collectCasStringsFromJson(evidence.derivation.drvRef, roots)
    collectCasStringsFromJson(evidence.derivation.outputRef, roots)
    collectCasStringsFromJson(evidence.coverageRef, roots)
  }

  // BFS over explicit CasNode.links
  const visited = new Set<string>(roots)
  const queue = [...roots]
  for (let at = 0; at < queue.length; at++) {
    const hash = queue[at]!
    let links: readonly string[] = []
    if (options.cas !== undefined) {
      const node = await options.cas.get(hash, 'public')
      if (node !== null) links = node.links
    } else if (options.casNodes !== undefined) {
      const raw = options.casNodes.get(hash)
      if (raw !== undefined) {
        try {
          if (hashCasNode(raw) === hash) {
            links = decodeCasNode(raw).links
          }
        } catch { /* leaf or invalid */ }
      }
    }
    for (const link of links) {
      if (HEX32.test(link) && !visited.has(link)) {
        visited.add(link)
        queue.push(link)
      }
    }
  }
  return visited
}
