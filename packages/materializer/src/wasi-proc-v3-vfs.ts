import { bytesToHex, decodeUtf8, sha256Sync, utf8 } from '@chronolog/canonical'
import { getProllyEntrySync, rangeProllyEntriesSync } from '@chronolog/prolly'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { MerklePageFile, parseCasRef, type CasPartition, type ContentAddressedStore, type MerklePageSize } from '@chronolog/records'

const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u

export function wasiDriveRoot(context: JsonValue | undefined): string | null {
  const drive = context && typeof context === 'object' && 'drive' in context ? context.drive : null
  const root = drive && typeof drive === 'object' && 'treeRoot' in drive ? drive.treeRoot : null
  return typeof root === 'string' && CAS_REF_RE.test(root) ? parseCasRef(root) : null
}

export interface VfsEntry {
  readonly kind: 'file' | 'dir' | 'symlink'
  readonly ino?: number
  readonly path: string
  readonly mode?: number
  readonly version?: number
  readonly size?: number
  readonly pageRoot?: string
  readonly pageSize?: number
  readonly target?: string
  readonly updatedAtMs?: number
}

export function digestStr(s: string): string {
  return bytesToHex(sha256Sync(utf8(s)))
}

/**
 * The digest a read set records for a committed entry: every field a guest can observe through
 * `stat` (kind, inode, mode, size, target, modification time), with the defaults `stat` uses, and
 * the page root that binds the content.
 */
export function vfsEntryDigest(e: VfsEntry | null): string | null {
  if (e === null) return null
  return digestStr(canonicalJson({
    kind: e.kind,
    ino: e.ino ?? 10,
    version: e.version ?? 1,
    mode: e.mode ?? (e.kind === 'dir' ? 0o755 : 0o644),
    size: e.size ?? 0,
    pageRoot: e.pageRoot ?? null,
    target: e.target ?? null,
    updatedAtMs: e.updatedAtMs ?? 0,
  }))
}

function nextPrefixEnd(prefix: Uint8Array): Uint8Array | undefined {
  const out = prefix.slice()
  for (let i = out.length - 1; i >= 0; i--) {
    if (out[i]! < 0xff) {
      out[i] = out[i]! + 1
      return out.subarray(0, i + 1)
    }
  }
  return undefined
}

export function getCommittedVfsEntry(
  cas: ContentAddressedStore, treeRoot: string, vfsPath: string,
  partition: CasPartition | 'any', onMissingCas: (hash: string) => never,
): VfsEntry | null {
  const raw = getProllyEntrySync(cas, treeRoot, utf8(vfsPath), { partition, onMissingCas })
  return raw === null ? null : JSON.parse(decodeUtf8(raw)) as VfsEntry
}

export function getCommittedVfsChildren(
  cas: ContentAddressedStore, treeRoot: string, vfsDir: string,
  partition: CasPartition | 'any', onMissingCas: (hash: string) => never,
): string[] {
  const prefix = vfsDir === '/' ? '/' : `${vfsDir}/`
  const prefixBytes = utf8(prefix)
  const end = nextPrefixEnd(prefixBytes)
  const rows = rangeProllyEntriesSync(cas, treeRoot, {
    partition,
    start: prefixBytes,
    ...(end !== undefined ? { end } : {}),
    onMissingCas,
  })
  const names = new Set<string>()
  for (const row of rows) {
    const p = decodeUtf8(row.key)
    if (p === vfsDir || !p.startsWith(prefix)) continue
    const rest = p.slice(prefix.length)
    const slash = rest.indexOf('/')
    names.add(slash < 0 ? rest : rest.slice(0, slash))
  }
  return [...names].sort()
}

export function openCommittedVfsFile(
  cas: ContentAddressedStore, entry: VfsEntry | null,
  partition: CasPartition | 'any', onMissingCas: (hash: string) => never,
): MerklePageFile | undefined {
  if (entry?.kind !== 'file' || !entry.pageRoot || !entry.size) return undefined
  const file = new MerklePageFile({
    dbRoot: parseCasRef(entry.pageRoot),
    cas,
    partition: partition === 'any' ? 'public' : partition,
    allowedReadPartitions: partition === 'any' ? ['public', 'private'] : [partition],
    ...(entry.pageSize !== undefined ? { pageSize: entry.pageSize as MerklePageSize } : {}),
    onMissingCas,
  })
  if (file.byteLength !== entry.size) throw new Error('WASI_PROC_V3_PAGE_FILE_SIZE_MISMATCH')
  return file
}
