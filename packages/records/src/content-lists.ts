import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { computeCasHash, type CasNode } from './cas.js'
import { CasContentInvalidError } from './cas-errors.js'
import { contentHash, contentResourceHashes } from './content-refs.js'

const HASH = /^[0-9a-f]{64}$/u
export const CONTENT_LIST_FORMAT = 'chronolog-content-list/v1'
/** A node with more links than this to what its text names puts them in groups, by the next digit of their hashes. */
export const CONTENT_LIST_LINKS = 64

/** A node of a content list, to be stored as it is. */
export interface ContentListNode extends CasNode { readonly hash: string }

export interface ContentList {
  /** The reference of the text, public or sealed. */
  readonly text: unknown
  /** Throw a `CasContentInvalidError` unless the list links each of `hashes`: those its reader takes from the text. */
  check(hashes: Iterable<string>): void
}

const invalid = (what: string): CasContentInvalidError => new CasContentInvalidError(`CONTENT_LIST_${what}`)

/**
 * A list of content: a text that names other content (a directory of a source tree, the file list of
 * a drive write), as a node that links the text and all it names. What stores or moves content
 * follows links and reads no text, so of a list everything goes along, and the service takes a fact
 * that names one only when it holds all of it.
 *
 * `text` is the reference of the text and `value` what the text says, whose references are linked
 * (`contentResourceHashes`): a file's content, or the node of a list in the list. The node is in
 * clear also where the text is sealed. Many links are in groups below the root, so that two lists
 * which differ in one name share all but the groups on the way to it. The root comes last.
 */
export function contentListNodes(text: unknown, value: unknown): { readonly root: string; readonly nodes: readonly ContentListNode[] } {
  const nodes: ContentListNode[] = []
  const put = (head: object, below: readonly string[], digit: number, own: readonly string[] = []): string => {
    let groups: string[] | undefined
    if (below.length > CONTENT_LIST_LINKS) {
      const byDigit = new Map<string, string[]>()
      for (const hash of below) {
        const group = byDigit.get(hash[digit]!)
        if (group === undefined) byDigit.set(hash[digit]!, [hash])
        else group.push(hash)
      }
      groups = [...byDigit.values()].map(group => put({ format: CONTENT_LIST_FORMAT }, group, digit + 1)).sort()
    }
    const bytes = utf8(JSON.stringify({ ...head, ...(groups === undefined ? {} : { groups }) }))
    const links = [...new Set([...own, ...groups ?? below])].sort(), hash = computeCasHash(bytes, links)
    nodes.push({ hash, bytes, links })
    return hash
  }
  return { root: put({ format: CONTENT_LIST_FORMAT, text }, contentResourceHashes([value]), 0, [textHash(text)]), nodes }
}

function textHash(text: unknown): string {
  const hash = contentHash(text)
  if (hash === null) throw invalid('TEXT_INVALID')
  return hash
}

function listNode({ bytes, links }: CasNode): { readonly text?: unknown; readonly groups: readonly string[] } {
  let value: unknown
  try { value = JSON.parse(decodeUtf8(bytes)) } catch { throw invalid('INVALID') }
  if (value === null || typeof value !== 'object' || (value as { format?: unknown }).format !== CONTENT_LIST_FORMAT) throw invalid('INVALID')
  const { text, groups = [] } = value as { text?: unknown; groups?: unknown }
  const linked = new Set(links)
  if (!Array.isArray(groups) || !groups.every((group): group is string => typeof group === 'string' && HASH.test(group) && linked.has(group))) throw invalid('INVALID')
  return { text, groups }
}

/** The reference of the text of the content list whose root node is `node`. */
export const contentListText = (node: CasNode): unknown => listNode(node).text

/**
 * The content list with the root node `root`. `load` gets nodes of the list, and throws when one is
 * not here. A node that is none, or a text the root does not link, is a `CasContentInvalidError`.
 */
export function openContentList(root: string, load: (hashes: readonly string[]) => readonly CasNode[]): ContentList {
  const [node] = load([root]), { text, groups } = listNode(node!)
  const linked = new Set(node!.links)
  if (!linked.has(textHash(text))) throw invalid('TEXT_INVALID')
  const seen = new Set<string>()
  for (let level = groups; level.length > 0;) {
    const next = level.filter(hash => !seen.has(hash) && seen.add(hash))
    level = load(next).flatMap(group => {
      for (const link of group.links) linked.add(link)
      return listNode(group).groups
    })
  }
  return { text, check: hashes => { for (const hash of hashes) if (!linked.has(hash)) throw invalid('NAME_MISSING') } }
}
