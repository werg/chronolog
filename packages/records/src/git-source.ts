import { utf8 } from '@chronolog/canonical'
import type { CasPartition, ContentAddressedStore } from './cas.js'
import {
  casRef,
  decodeTreeNode,
  parseCasRef,
  putBlobDag,
  putTreeDag,
  readBlobDag,
} from './cas-objects.js'

// ---------------------------------------------------------------------------
// Pure-JS RFC 3174 SHA-1 (zero node:* imports for Workers / browsers / QuickJS)
// ---------------------------------------------------------------------------

const HEX = '0123456789abcdef'

function toHex(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!
    out += HEX[b >>> 4]! + HEX[b & 0x0f]!
  }
  return out
}

export function sha1Bytes(input: Uint8Array): Uint8Array {
  const len = input.byteLength
  const bitLenHi = Math.floor((len * 8) / 0x100000000)
  const bitLenLo = (len * 8) >>> 0
  const paddedLen = (((len + 9 + 63) >>> 6) << 6)
  const padded = new Uint8Array(paddedLen)
  padded.set(input)
  padded[len] = 0x80
  const dv = new DataView(padded.buffer, padded.byteOffset, padded.byteLength)
  dv.setUint32(paddedLen - 8, bitLenHi, false)
  dv.setUint32(paddedLen - 4, bitLenLo, false)

  let h0 = 0x67452301
  let h1 = 0xefcdab89
  let h2 = 0x98badcfe
  let h3 = 0x10325476
  let h4 = 0xc3d2e1f0

  const w = new Uint32Array(80)
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false)
    for (let i = 16; i < 80; i++) {
      const v = w[i - 3]! ^ w[i - 8]! ^ w[i - 14]! ^ w[i - 16]!
      w[i] = ((v << 1) | (v >>> 31)) >>> 0
    }
    let a = h0
    let b = h1
    let c = h2
    let d = h3
    let e = h4
    for (let i = 0; i < 80; i++) {
      let f: number
      let k: number
      if (i < 20) {
        f = (b & c) | (~b & d)
        k = 0x5a827999
      } else if (i < 40) {
        f = b ^ c ^ d
        k = 0x6ed9eba1
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d)
        k = 0x8f1bbcdc
      } else {
        f = b ^ c ^ d
        k = 0xca62c1d6
      }
      const temp = ((((a << 5) | (a >>> 27)) >>> 0) + (f >>> 0) + e + k + w[i]!) >>> 0
      e = d
      d = c
      c = ((b << 30) | (b >>> 2)) >>> 0
      b = a
      a = temp
    }
    h0 = (h0 + a) >>> 0
    h1 = (h1 + b) >>> 0
    h2 = (h2 + c) >>> 0
    h3 = (h3 + d) >>> 0
    h4 = (h4 + e) >>> 0
  }

  const out = new Uint8Array(20)
  const outDv = new DataView(out.buffer)
  outDv.setUint32(0, h0, false)
  outDv.setUint32(4, h1, false)
  outDv.setUint32(8, h2, false)
  outDv.setUint32(12, h3, false)
  outDv.setUint32(16, h4, false)
  return out
}

export function sha1Hex(input: Uint8Array): string {
  return toHex(sha1Bytes(input))
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0
  for (const p of parts) total += p.byteLength
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.byteLength
  }
  return out
}

// ---------------------------------------------------------------------------
// Canonical Git Object Types & Lossless Commit/Tree Hashing
// ---------------------------------------------------------------------------

export type GitFileMode = '100644' | '100755' | '120000'
export type GitSpecialFileMode = '100755' | '120000'

export interface GitIdentity {
  readonly name: string
  readonly email: string
  readonly timestampSec: number
  readonly tzOffset: string
}

export interface SourceFileEntry {
  readonly casRef: string
  readonly bytes: number
  readonly mode?: GitSpecialFileMode
  readonly contentRef?: Readonly<Record<string, unknown>>
}

export interface SourceCommitRecord {
  readonly gitSha: string
  readonly treeSha: string
  readonly treeRef: string
  readonly fileModes?: Readonly<Record<string, GitSpecialFileMode>>
  readonly files?: Readonly<Record<string, SourceFileEntry>>
  readonly parents: readonly string[]
  readonly author: GitIdentity
  readonly committer: GitIdentity
  readonly message: string
  readonly encoding?: string
  readonly gpgsig?: string
  readonly extraHeaders?: readonly (readonly [string, string])[]
}

export interface SourcePublishedProvenance {
  readonly commitSha: string
  readonly publicationRevision?: number
  readonly publicationTreeRef?: string
  readonly reducerRefs?: Readonly<Record<string, string>>
  readonly derivationRef?: string
}

export interface SourceMirrorConfig {
  readonly upstreamGitUrl?: string
  readonly lastMirroredSha?: string
}

export interface SourceTopicState {
  readonly format: 'chronolog-source/v1'
  readonly defaultBranch: string
  readonly hashAlgorithm: 'sha1' | 'sha256'
  readonly refs: Readonly<Record<string, string>>
  readonly commits: Readonly<Record<string, SourceCommitRecord>>
  readonly inlineBlobs?: Readonly<Record<string, string>>
  readonly published?: SourcePublishedProvenance
  readonly mirror?: SourceMirrorConfig
}

export interface GitCommitHashInput {
  readonly treeSha: string
  readonly parents: readonly string[]
  readonly author: GitIdentity
  readonly committer: GitIdentity
  readonly message: string
  readonly encoding?: string
  readonly gpgsig?: string
  readonly extraHeaders?: readonly (readonly [string, string])[]
}

function hashGitObjectBytes(type: 'blob' | 'tree' | 'commit', body: Uint8Array): Uint8Array {
  const header = utf8(`${type} ${body.byteLength}\0`)
  return sha1Bytes(concatBytes([header, body]))
}

export function gitBlobHashBytes(bytes: Uint8Array): Uint8Array {
  return hashGitObjectBytes('blob', bytes)
}

export function gitBlobHash(bytes: Uint8Array): string {
  return toHex(gitBlobHashBytes(bytes))
}

interface TreeDirNode {
  readonly dirs: Map<string, TreeDirNode>
  readonly files: Map<string, { readonly mode: GitFileMode; readonly shaBytes: Uint8Array }>
}

function newDirNode(): TreeDirNode {
  return { dirs: new Map(), files: new Map() }
}

function compareGitTreeKeys(aKey: string, aIsDir: boolean, bKey: string, bIsDir: boolean): number {
  const aBytes = utf8(aIsDir ? `${aKey}/` : aKey)
  const bBytes = utf8(bIsDir ? `${bKey}/` : bKey)
  const n = Math.min(aBytes.byteLength, bBytes.byteLength)
  for (let i = 0; i < n; i++) {
    if (aBytes[i]! !== bBytes[i]!) return aBytes[i]! - bBytes[i]!
  }
  return aBytes.byteLength - bBytes.byteLength
}

function hashGitTreeDir(dir: TreeDirNode): Uint8Array {
  const entries: { readonly name: string; readonly isDir: boolean; readonly modeText: string; readonly sha: Uint8Array }[] = []
  for (const [name, file] of dir.files) {
    entries.push({ name, isDir: false, modeText: file.mode, sha: file.shaBytes })
  }
  for (const [name, sub] of dir.dirs) {
    entries.push({ name, isDir: true, modeText: '40000', sha: hashGitTreeDir(sub) })
  }
  entries.sort((a, b) => compareGitTreeKeys(a.name, a.isDir, b.name, b.isDir))
  const parts: Uint8Array[] = []
  for (const entry of entries) {
    parts.push(utf8(`${entry.modeText} ${entry.name}\0`))
    parts.push(entry.sha)
  }
  return hashGitObjectBytes('tree', concatBytes(parts))
}

function normalizeSourcePath(raw: string): string {
  const cleaned = raw.replace(/^\/+/u, '')
  if (!cleaned || cleaned.includes('\\') || cleaned.includes('\0')) {
    throw new Error(`INVALID_SOURCE_PATH:${raw}`)
  }
  const segs = cleaned.split('/')
  if (segs.some(s => s === '' || s === '.' || s === '..' || s.toLowerCase() === '.git' || s === '__proto__')) {
    throw new Error(`INVALID_SOURCE_PATH:${raw}`)
  }
  return cleaned
}

/**
 * Deterministically compute the exact Git tree SHA-1 for a flat POSIX path -> bytes map.
 * Matches `git mktree` / `git write-tree` byte-for-byte, including Git's directory sort rule.
 */
export function gitTreeHashFromFiles(
  files: Readonly<Record<string, Uint8Array | string>>,
  fileModes?: Readonly<Record<string, GitSpecialFileMode>>,
): string {
  const root = newDirNode()
  for (const [rawPath, content] of Object.entries(files)) {
    const path = normalizeSourcePath(rawPath)
    const bytes = typeof content === 'string' ? utf8(content) : content
    const mode: GitFileMode = fileModes?.[path] ?? '100644'
    const parts = path.split('/')
    let cur = root
    for (let i = 0; i < parts.length - 1; i++) {
      const seg = parts[i]!
      if (cur.files.has(seg)) throw new Error(`SOURCE_PATH_CONFLICT:${path}`)
      let next = cur.dirs.get(seg)
      if (!next) {
        next = newDirNode()
        cur.dirs.set(seg, next)
      }
      cur = next
    }
    const leaf = parts[parts.length - 1]!
    if (cur.files.has(leaf) || cur.dirs.has(leaf)) throw new Error(`SOURCE_PATH_CONFLICT:${path}`)
    cur.files.set(leaf, { mode, shaBytes: gitBlobHashBytes(bytes) })
  }
  return toHex(hashGitTreeDir(root))
}

function formatMultilineHeader(name: string, value: string): string {
  const lines = value.split('\n')
  return `${name} ${lines[0] ?? ''}\n${lines.slice(1).map(line => ` ${line}\n`).join('')}`
}

/** Encode the canonical Git commit body bytes (without the `"commit <len>\0"` object header). */
export function encodeGitCommitPayload(commit: GitCommitHashInput): Uint8Array {
  let text = `tree ${commit.treeSha}\n`
  for (const parent of commit.parents) {
    text += `parent ${parent}\n`
  }
  text += `author ${commit.author.name} <${commit.author.email}> ${commit.author.timestampSec} ${commit.author.tzOffset}\n`
  text += `committer ${commit.committer.name} <${commit.committer.email}> ${commit.committer.timestampSec} ${commit.committer.tzOffset}\n`
  if (commit.encoding !== undefined) {
    text += `encoding ${commit.encoding}\n`
  }
  if (commit.extraHeaders !== undefined) {
    for (const [key, val] of commit.extraHeaders) {
      text += val.includes('\n') ? formatMultilineHeader(key, val) : `${key} ${val}\n`
    }
  }
  if (commit.gpgsig !== undefined) {
    text += formatMultilineHeader('gpgsig', commit.gpgsig)
  }
  text += `\n${commit.message}`
  return utf8(text)
}

/** Compute the exact Git SHA-1 commit hash matching `git commit-tree`. */
export function computeGitCommitSha1(commit: GitCommitHashInput): string {
  return toHex(hashGitObjectBytes('commit', encodeGitCommitPayload(commit)))
}

/**
 * Store a source tree into Chronolog CAS (`chronolog-tree/v1` + `chronolog-blob/v1` leaves)
 * and compute its exact Git tree SHA-1 and per-file metadata.
 */
export async function putSourceTreeToCas(
  cas: ContentAddressedStore,
  files: Readonly<Record<string, string | Uint8Array>>,
  partition: CasPartition = 'public',
  fileModes?: Readonly<Record<string, GitSpecialFileMode>>,
): Promise<{
  readonly treeRef: string
  readonly treeHash: string
  readonly treeSha: string
  readonly fileEntries: Readonly<Record<string, SourceFileEntry>>
  readonly normalizedFiles: Readonly<Record<string, Uint8Array>>
}> {
  const normalizedFiles: Record<string, Uint8Array> = {}
  const fileEntries: Record<string, SourceFileEntry> = {}
  const sortedPaths = Object.keys(files).map(normalizeSourcePath).sort((a, b) => a.localeCompare(b))
  for (const path of sortedPaths) {
    const raw = files[path] ?? files[`/${path}`]
    const bytes = typeof raw === 'string' ? utf8(raw) : new Uint8Array(raw!)
    normalizedFiles[path] = bytes
    const stored = await putBlobDag(cas, bytes, partition)
    const mode = fileModes?.[path]
    fileEntries[path] = {
      casRef: casRef(stored.hash),
      bytes: bytes.byteLength,
      ...(mode ? { mode } : {}),
    }
  }
  const tree = await putTreeDag(cas, normalizedFiles, partition)
  const treeSha = gitTreeHashFromFiles(normalizedFiles, fileModes)
  return {
    treeRef: tree.ref,
    treeHash: tree.hash,
    treeSha,
    fileEntries,
    normalizedFiles,
  }
}

/**
 * Read a `chronolog-tree/v1` source tree back from CAS and verify its Git tree SHA-1.
 */
export async function readSourceTreeFromCas(
  cas: ContentAddressedStore,
  treeRef: string,
  partition: CasPartition | 'any' = 'any',
  fileModes?: Readonly<Record<string, GitSpecialFileMode>>,
): Promise<{
  readonly treeSha: string
  readonly files: Readonly<Record<string, Uint8Array>>
}> {
  const hash = parseCasRef(treeRef)
  const node = await cas.get(hash, partition)
  if (node === null) throw new Error(`SOURCE_TREE_MISSING:${treeRef}`)
  const decoded = decodeTreeNode(node.bytes)
  const files: Record<string, Uint8Array> = {}
  for (const [path, entryRef] of Object.entries(decoded.entries)) {
    const blob = await readBlobDag(cas, parseCasRef(entryRef), partition)
    if (blob === null) throw new Error(`SOURCE_BLOB_MISSING:${path}:${entryRef}`)
    files[path] = blob
  }
  const treeSha = gitTreeHashFromFiles(files, fileModes)
  return { treeSha, files }
}
