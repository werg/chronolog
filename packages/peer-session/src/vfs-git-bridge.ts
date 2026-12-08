import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { rangeProllyEntries } from '@chronolog/prolly'
import {
  computeGitCommitSha1,
  encodeGitCommitPayload,
  gitBlobHash,
  gitTreeHashFromFiles,
  MerklePageFile,
  putTreeDag,
  tryParseCasRef,
  type CasPartition,
  type ContentAddressedStore,
  type GitCommitHashInput,
  type GitIdentity,
  type GitSpecialFileMode,
  type MerklePageSize,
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

  const entries = await rangeProllyEntries(cas, vfsTreeRoot, {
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
      const ps: MerklePageSize = meta.pageSize === 16384 ? 16384 : meta.pageSize === 65536 ? 65536 : 4096
      const pf = new MerklePageFile({
        dbRoot: rootHash,
        cas,
        partition,
        readPartition: partition === 'public' ? 'public' : 'any',
        pageSize: ps,
        onMissingCas: h => { throw new Error(`VFS_GIT_MISSING_CAS:${h}`) },
      })
      bytes = pf.readRange(0, pf.byteLength)
      if (((meta.mode ?? 0o644) & 0o111) !== 0) {
        fileModes[relPath] = '100755'
      }
    } else {
      bytes = new Uint8Array(0)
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

/**
 * Pure-JS, zero-Linux checkout of a Git file tree directly into a `chronolog/vfs` topic.
 *
 * Updates the exact Prolly+MerklePage VFS state that JS apps, Tendriller pages, and
 * running Linux guests (`virtio-9p` with `cache=none`) all observe immediately.
 */
export async function checkoutGitTreeToVfs(
  app: LogApplicationSession,
  params: {
    readonly vfsTopic?: string
    readonly mountPrefix?: string
    readonly files: Readonly<Record<string, Uint8Array | string>>
    readonly fileModes?: Readonly<Record<string, GitSpecialFileMode>>
  },
): Promise<{ readonly treeSha: string; readonly writtenCount: number }> {
  const vfsTopic = params.vfsTopic ?? 'vfs'
  const mountPrefix = (params.mountPrefix ?? '').replace(/\/+$/gu, '')
  const sortedPaths = Object.keys(params.files).sort()
  const updates = []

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
            bytes: Array.from(bytes),
            mode: mode === '100755' ? 0o755 : 0o644,
          },
        },
      })
    }
  }

  // Submit in bounded batches (respecting maxUpdatesPerOp = 64)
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
  }
}
