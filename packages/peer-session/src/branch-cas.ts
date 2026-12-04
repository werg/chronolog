import type { JsonValue } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'
import type { SessionCasNode } from './session-model.js'

const HASH = /^[0-9a-f]{64}$/u
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u

/** Data roots of a new origin, excluding source audit proofs that may contain omitted history. */
export function branchDataRoots(topics: Readonly<Record<string, JsonValue>>, extraRoots: Iterable<string> = []): ReadonlySet<string> {
  const roots = new Set<string>()
  for (const root of extraRoots) {
    if (HASH.test(root)) roots.add(root)
    else if (CAS_REF.test(root)) roots.add(root.slice(11))
    else throw new Error('BRANCH_CAS_ROOT_INVALID')
  }
  const visit = (value: JsonValue): void => {
    if (typeof value === 'string' && CAS_REF.test(value)) roots.add(value.slice(11))
    else if (Array.isArray(value)) for (const child of value as readonly JsonValue[]) visit(child)
    else if (value !== null && typeof value === 'object') {
      const object = value as Readonly<Record<string, JsonValue>>
      // SQLite commits expose their manifest as a bare hash; its CAS links cover every page.
      if (typeof object.dbRoot === 'string' && HASH.test(object.dbRoot)) roots.add(object.dbRoot)
      if (object.profile === 'authored-content-v1' && typeof object.id === 'string' && HASH.test(object.id)) roots.add(object.id)
      if (object.profile === 'chronolog-blob-v2' && typeof object.hash === 'string' && HASH.test(object.hash)) roots.add(object.hash)
      // Mounted subgraphs explicitly declare roots; other bare hashes are identities or data.
      if (Array.isArray(object.casRoots)) for (const root of object.casRoots) {
        if (typeof root === 'string' && HASH.test(root)) roots.add(root)
      }
      for (const child of Object.values(object)) visit(child)
    }
  }
  for (const [topic, value] of Object.entries(topics)) {
    if (topic === '$branches' && value !== null && typeof value === 'object' && !Array.isArray(value)) {
      for (const [key, child] of Object.entries(value)) if (!['origin', 'bootstrap'].includes(key)) visit(child)
    } else if (topic === '$reducers' && value !== null && typeof value === 'object' && !Array.isArray(value)) {
      // Permission to run a module later does not require publishing its bytes now.
      // Active reducers and static dependencies enter through imports/extraRoots.
      for (const [key, child] of Object.entries(value)) if (key !== 'unmetered') visit(child)
    } else visit(value)
  }
  return roots
}

/** Transfer only reachable state/code. An unavailable optional resource remains an exact hash hole. */
export async function branchDataNodes(cas: ContentAddressedStore, topics: Readonly<Record<string, JsonValue>>, extraRoots: Iterable<string> = []): Promise<readonly SessionCasNode[]> {
  const out: SessionCasNode[] = []
  for (const hash of await cas.reachable(branchDataRoots(topics, extraRoots))) {
    const publicBytes = await cas.getRaw(hash, 'public')
    const bytes = publicBytes ?? await cas.getRaw(hash, 'private')
    if (bytes !== null) out.push({ hash, bytes, partition: publicBytes === null ? 'private' : 'public' })
  }
  return out
}
