/**
 * Previews (docs/LAZY_REPLICAS.md, "Previews"): a small picture of what a write's author saw, such
 * as a thumbnail of a window. The author attaches it to a command it writes, as a signed reference
 * to at most `PREVIEW_MAX_BYTES` of public content. It is an observation, never state: no reducer
 * reads it, no derivation takes it, and it is in no state root, output or read set, so replicas
 * agree on everything whether or not they fetched it. Folding a fact fetches nothing of it; a
 * reader fetches the one node when it shows the preview (a visible summary), and never before.
 */
import type { ContentAddressedStore } from '@chronolog/records'
import type { FactPart, SignedFact } from '@chronolog/kernel'

/** The most bytes a preview may name: one CAS leaf. */
export const PREVIEW_MAX_BYTES = 16 * 1024
export const PREVIEW_RELATION = 'preview'
const PREVIEW_VERSION = 'v1'
const REF = /^cas:sha256-([0-9a-f]{64})$/u
const MEDIA_TYPE = /^[a-z]+\/[a-z0-9.+-]{1,64}$/u

/** What an author attaches to a write: the topic of one of its commands, and the stored content. */
export interface PreviewAttachment {
  readonly topic: string
  /** `cas:sha256-…` of a public leaf of at most `PREVIEW_MAX_BYTES`. */
  readonly ref: string
  readonly bytes: number
  /** Such as `image/webp`. */
  readonly mediaType: string
}

/** A preview a held fact carries. */
export interface LogPreview extends PreviewAttachment {
  readonly domain: string
  readonly factId: string
  readonly authorHex: string
  readonly authorTimeMs: number | null
}

/** The fact part carrying a preview (an evidence assertion: no part of what the write asks). */
export function previewPart(p: PreviewAttachment): FactPart {
  const why = previewProblem(p)
  if (why !== null) throw new Error(`PREVIEW_INVALID:${why}`)
  return { kind: 'assertion', relation: PREVIEW_RELATION, tuple: [PREVIEW_VERSION, p.topic, p.ref, p.bytes, p.mediaType] }
}

function previewProblem(p: PreviewAttachment): string | null {
  if (typeof p.topic !== 'string' || p.topic.length === 0 || p.topic.length > 256) return 'topic'
  if (typeof p.ref !== 'string' || !REF.test(p.ref)) return 'ref'
  if (!Number.isSafeInteger(p.bytes) || p.bytes < 1 || p.bytes > PREVIEW_MAX_BYTES) return 'bytes'
  if (typeof p.mediaType !== 'string' || !MEDIA_TYPE.test(p.mediaType)) return 'mediaType'
  return null
}

/**
 * The previews a fact carries: well formed, at most one per topic, each on a topic the fact writes
 * a command to. Anything else is ignored, as evidence a reader cannot use.
 */
export function previewsOf(fact: SignedFact): readonly PreviewAttachment[] {
  const written = new Set(fact.parts.flatMap(p => p.kind === 'command' ? [p.topic] : []))
  const out = new Map<string, PreviewAttachment>()
  for (const part of fact.parts) {
    if (part.kind !== 'assertion' || part.relation !== PREVIEW_RELATION) continue
    const [version, topic, ref, bytes, mediaType] = part.tuple
    if (version !== PREVIEW_VERSION) continue
    const p = { topic, ref, bytes, mediaType } as PreviewAttachment
    if (previewProblem(p) !== null || !written.has(p.topic) || out.has(p.topic)) continue
    out.set(p.topic, p)
  }
  return [...out.values()]
}

/**
 * Read a preview's bytes: its one node from this store, else fetched alone (`fetchNode`). Null when
 * the node is not a leaf of exactly the declared size (within the bound), or cannot be had.
 */
export async function readPreview(
  cas: ContentAddressedStore,
  preview: PreviewAttachment,
  fetchNode: (hash: string) => Promise<unknown>,
): Promise<Uint8Array | null> {
  if (previewProblem(preview) !== null) return null
  const hash = REF.exec(preview.ref)![1]!
  let node = await cas.get(hash, 'public')
  if (node === null) {
    await fetchNode(hash).catch(() => {})
    node = await cas.get(hash, 'public')
  }
  if (node === null || node.links.length !== 0 || node.bytes.byteLength !== preview.bytes || node.bytes.byteLength > PREVIEW_MAX_BYTES) return null
  return node.bytes
}
