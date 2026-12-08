import { bytesToBase64, decodeUtf8, utf8 } from '@chronolog/canonical'
import { rangeProllyEntries } from '@chronolog/prolly'
import {
  computeGitCommitSha1,
  encodeGitCommitPayload,
  gitBlobHash,
  gitTreeHashFromFiles,
  MerklePageFile,
  putTreeDag,
  readBlobDag,
  tryParseCasRef,
  type CasPartition,
  type ContentAddressedStore,
  type GitCommitHashInput,
  type GitIdentity,
  type GitSpecialFileMode,
} from '@chronolog/records'
import type { LogApplicationSession } from './log-application.js'

export interface VfsEntryRecord {
  readonly kind: 'dir' | 'file' | 'symlink'
  readonly path: string
  readonly mode?: number
  readonly size?: number
  readonly pageRoot?: string | null
  readonly pageSize?: number
  readonly target?: string
  readonly version?: number
  /** Content held outside the pages (`writeFile` with `ref`, the `chronolog/fs` form). */
  readonly ref?: unknown
}

/** Bytes of a file whose content is a `ref`, or `null` when the resolver does not know the ref. */
export type VfsRefResolver = (ref: unknown, entry: VfsEntryRecord) => Promise<Uint8Array | null> | Uint8Array | null

const HEX32 = /^[0-9a-f]{64}$/u

/** The CAS blob a `ref` names: a `cas:sha256-` reference, a bare hash, or a `chronolog-blob-v2` descriptor. */
function refBlobHash(ref: unknown): string | null {
  if (typeof ref === 'string') {
    const hash = tryParseCasRef(ref) ?? ref
    return HEX32.test(hash) ? hash : null
  }
  if (ref !== null && typeof ref === 'object') {
    const record = ref as Record<string, unknown>
    if (record.profile === 'chronolog-blob-v2' && typeof record.hash === 'string' && HEX32.test(record.hash)) return record.hash
  }
  return null
}

export interface ExportedGitTreeFromVfs {
  readonly treeSha: string
  readonly casTreeRef: string
  readonly files: Readonly<Record<string, Uint8Array>>
  readonly fileModes: Readonly<Record<string, GitSpecialFileMode>>
  readonly blobShas: Readonly<Record<string, string>>
  readonly commit?: {
    readonly commitSha: string
    readonly payload: Uint8Array
  }
}

/**
 * Pure-JS, zero-Linux projection from a `chronolog/vfs` Prolly+MerklePage tree to a
 * canonical Git tree (and optional signed/unsigned Git commit) compatible with `chronolog/source`.
 *
 * Allows `git pull` / `git fetch` to read live VFS edits directly without booting Linux,
 * while sharing the exact same file state that Linux mounts over `virtio-9p`.
 */
export async function exportVfsToGitTree(
  cas: ContentAddressedStore,
  vfsTreeRoot: string,
  options: {
    readonly partition?: CasPartition
    readonly subpath?: string
    /**
     * Resolves `ref` content the CAS does not hold as a plain blob (an encrypted authored-content
     * reference, an external URL). Without it, or when it answers `null`, such a file fails the
     * export (`VFS_GIT_REF_UNRESOLVED`) rather than being exported empty.
     */
    readonly resolveRef?: VfsRefResolver
    readonly commit?: {
      readonly parents?: readonly string[]
      readonly author: GitIdentity
      readonly committer?: GitIdentity
      readonly message: string
    }
  } = {},
): Promise<ExportedGitTreeFromVfs> {
  const partition: CasPartition = options.partition ?? 'public'
  const rawSub = options.subpath?.replace(/^\/+|\/+$/gu, '') ?? ''
  const prefix = rawSub.length > 0 ? `/${rawSub}/` : '/'

  const treeRoot = tryParseCasRef(vfsTreeRoot) ?? vfsTreeRoot
  const entries = await rangeProllyEntries(cas, treeRoot, {
    partition,
    start: utf8(prefix),
  })

  const files: Record<string, Uint8Array> = {}
  const fileModes: Record<string, GitSpecialFileMode> = {}
  const blobShas: Record<string, string> = {}

  for (const item of entries) {
    const keyPath = decodeUtf8(item.key)
    if (!keyPath.startsWith(prefix)) break
    const meta = JSON.parse(decodeUtf8(item.value)) as VfsEntryRecord
    if (meta.kind === 'dir') continue

    const relPath = keyPath.slice(prefix.length)
    if (relPath.length === 0 || relPath.startsWith('.git/') || relPath === '.git') continue

    let bytes: Uint8Array
    if (meta.kind === 'symlink') {
      bytes = utf8(meta.target ?? '')
      fileModes[relPath] = '120000'
    } else if (typeof meta.pageRoot === 'string' && meta.pageRoot.length > 0) {
      const rootHash = tryParseCasRef(meta.pageRoot) ?? meta.pageRoot
      const pf = new MerklePageFile({
        dbRoot: rootHash,
        cas,
        partition,
        onMissingCas: h => { throw new Error(`VFS_GIT_MISSING_CAS:${h}`) },
      })
      bytes = pf.readRange(0, pf.byteLength)
    } else if (meta.ref !== undefined && meta.ref !== null) {
      const resolved = await resolveFileRef(cas, partition, meta, options.resolveRef)
      if (resolved === null) throw new Error(`VFS_GIT_REF_UNRESOLVED:${keyPath}`)
      bytes = resolved
    } else {
      bytes = new Uint8Array(0)
    }
    if (meta.kind === 'file' && ((meta.mode ?? 0o644) & 0o111) !== 0) {
      fileModes[relPath] = '100755'
    }

    files[relPath] = bytes
    blobShas[relPath] = gitBlobHash(bytes)
  }

  const treeSha = gitTreeHashFromFiles(files, fileModes)
  const casTree = await putTreeDag(cas, files, partition)

  let commitOut: { readonly commitSha: string; readonly payload: Uint8Array } | undefined
  if (options.commit !== undefined) {
    const commitInput: GitCommitHashInput = {
      treeSha,
      parents: options.commit.parents ?? [],
      author: options.commit.author,
      committer: options.commit.committer ?? options.commit.author,
      message: options.commit.message,
    }
    commitOut = {
      commitSha: computeGitCommitSha1(commitInput),
      payload: encodeGitCommitPayload(commitInput),
    }
  }

  return {
    treeSha,
    casTreeRef: casTree.ref,
    files,
    fileModes,
    blobShas,
    ...(commitOut !== undefined ? { commit: commitOut } : {}),
  }
}

async function resolveFileRef(cas: ContentAddressedStore, partition: CasPartition, meta: VfsEntryRecord, resolveRef: VfsRefResolver | undefined): Promise<Uint8Array | null> {
  const hash = refBlobHash(meta.ref)
  if (hash !== null) {
    const bytes = await readBlobDag(cas, hash, partition)
    if (bytes !== null) return bytes
  }
  return resolveRef === undefined ? null : await resolveRef(meta.ref, meta)
}

/**
 * Pure-JS, zero-Linux checkout of a Git file tree directly into a `chronolog/vfs` topic.
 *
 * Updates the exact Prolly+MerklePage VFS state that JS apps, Tendriller pages, and
 * running Linux guests (`virtio-9p` with `cache=none`) all observe immediately. Paths under the
 * mount prefix that the tree does not name are deleted first (directories the tree does not need
 * included, `.git` excepted), so the VFS afterwards exports to exactly the returned `treeSha`.
 */
export async function checkoutGitTreeToVfs(
  app: LogApplicationSession,
  params: {
    readonly vfsTopic?: string
    readonly mountPrefix?: string
    readonly files: Readonly<Record<string, Uint8Array | string>>
    readonly fileModes?: Readonly<Record<string, GitSpecialFileMode>>
  },
): Promise<{ readonly treeSha: string; readonly writtenCount: number; readonly deletedCount: number }> {
  const vfsTopic = params.vfsTopic ?? 'vfs'
  const mountPrefix = (params.mountPrefix ?? '').replace(/\/+$/gu, '')
  const sortedPaths = Object.keys(params.files).sort()
  const updates: { readonly topic: string; readonly input: { readonly command: string; readonly arguments: Record<string, unknown> } }[] = []

  // What the tree needs: its files and every directory above them.
  const wantedFiles = new Set<string>()
  const wantedDirs = new Set<string>()
  for (const relPath of sortedPaths) {
    const fullPath = `${mountPrefix}/${relPath.replace(/^\/+/u, '')}`
    wantedFiles.add(fullPath)
    for (let i = fullPath.lastIndexOf('/'); i > 0; i = fullPath.lastIndexOf('/', i - 1)) wantedDirs.add(fullPath.slice(0, i))
  }
  const existing = await app.query<{ readonly entries: readonly VfsEntryRecord[] }>(vfsTopic, { query: 'tree', arguments: {} })
  const prefix = `${mountPrefix}/`
  let removedDir: string | null = null
  for (const entry of [...existing.entries].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))) {
    const path = entry.path
    if (!path.startsWith(prefix) || path.length === prefix.length) continue
    if (removedDir !== null && path.startsWith(`${removedDir}/`)) continue
    const rel = path.slice(prefix.length)
    if (rel === '.git' || rel.startsWith('.git/')) continue
    const keep = entry.kind === 'dir' ? wantedDirs.has(path) : wantedFiles.has(path)
    if (keep) continue
    updates.push({ topic: vfsTopic, input: { command: 'delete', arguments: { path } } })
    if (entry.kind === 'dir') removedDir = path
  }

  for (const relPath of sortedPaths) {
    const cleanRel = relPath.replace(/^\/+/u, '')
    const fullPath = `${mountPrefix}/${cleanRel}`
    const mode = params.fileModes?.[cleanRel]
    const raw = params.files[relPath]!

    if (mode === '120000') {
      const target = typeof raw === 'string' ? raw : decodeUtf8(raw)
      updates.push({ topic: vfsTopic, input: { command: 'symlink', arguments: { path: fullPath, target } } })
    } else {
      const bytes = typeof raw === 'string' ? utf8(raw) : raw
      updates.push({
        topic: vfsTopic,
        input: {
          command: 'writeFile',
          arguments: {
            path: fullPath,
            base64: bytesToBase64(bytes),
            mode: mode === '100755' ? 0o755 : 0o644,
          },
        },
      })
    }
  }

  // Submit in bounded batches (respecting maxUpdatesPerOp = 64); deletions come first
  for (let i = 0; i < updates.length; i += 32) {
    const sub = await app.submit({ updates: updates.slice(i, i + 32) })
    await app.sync()
    const mat = await sub.finalized()
    if (mat.outcome !== 'accepted') {
      throw new Error(`VFS_GIT_CHECKOUT_REJECTED:${mat.rejectionCode ?? 'unknown'}`)
    }
  }

  return {
    treeSha: gitTreeHashFromFiles(params.files, params.fileModes),
    writtenCount: sortedPaths.length,
    deletedCount: updates.filter(update => update.input.command === 'delete').length,
  }
}
