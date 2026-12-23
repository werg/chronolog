// SPDX-License-Identifier: MIT
// Unified Chronolog POSIX / Plan 9 virtual filesystem for wasi-proc-v3 (one-shot and resident).
//
// Mounts Chronolog's native content-addressed primitives directly into the Unix namespace with
// zero byte duplication and 100% deterministic read-set parity across executing & trusting replicas:
//
//   /src   — Live Git source repository (`chronolog/source`), read-write! Reads resolve lazily from
//            CAS (`chronolog-source-tree/v1`); writes stage a deterministic Git commit (`source.push`)
//            reusing unchanged CAS blob refs. `/src/.branches/<name>/...` exposes every branch.
//   /db    — Live SQLite databases (`chronolog/sql` / `chronolog-db`), read-write!
//            `/db/<topic>.sqlite` (and `/db/main.sqlite`) mounts `state.dbRoot` directly as a
//            zero-copy demand-paged `MerklePageFile` readable by standard `sqlite3` & Python `sqlite3`.
//            `/db/<topic>/schema.sql`, `/db/<topic>/tables/<table>.{jsonl,csv}`, `audit.jsonl`,
//            `conflicts.json`, and writable Plan 9 SQL control file `/db/<topic>/exec` (`/db/exec`).
//   /www   — Live published UI bundle (`$publications` `chronolog-tree/v1`), read-only zero-copy CAS
//            mount, plus `/www/.branches/<name>/...` and `/www/.meta.json`.
//   /proc  — Live Chronolog process table (`proc-tree` / `proc-tree/*`): `/proc/<pid>/status.json`,
//            `/proc/<pid>/cmdline`, `/proc/<pid>/stdout`, and `/proc/self/info.json`.
//   /sys   — Plan 9 topic & CAS introspection/control:
//            `/sys/log/topics.json`, `/sys/topics/<topic>/state.json`, writable
//            `/sys/topics/<topic>/ctl` (stages `topic_write`), `/sys/topics/<name>.json` shorthand,
//            and `/sys/cas/<sha256>` (admitted CAS blobs only).

import { base64ToBytes, bytesToBase64, bytesToHex, CanonicalError, decodeUtf8, utf8 } from '@chronolog/canonical'
import { canonicalJson, ProtocolError, type JsonValue } from '@chronolog/protocol'
import {
  computeBlobDagHash, decodeTreeNode, MerklePageFile, openBlobDagSync, parseCasRef, readBlobDagSync,
  type CasPartition, type ContentAddressedStore,
} from '@chronolog/records'
import type { StagedContent, StoredFile } from './paged-file.js'
import { digestStr, missingInTree } from './wasi-proc-v3-vfs.js'

const ERRNO_SUCCESS = 0
const ERRNO_ACCES = 2
const ERRNO_EXIST = 20
const ERRNO_INVAL = 28
const ERRNO_ISDIR = 31
const ERRNO_NOENT = 44
const ERRNO_NOTDIR = 54
const ERRNO_NOTEMPTY = 55
const ERRNO_ROFS = 69

const SOURCE_TREE_FORMAT = 'chronolog-source-tree/v1'
const SOURCE_TREE_MEDIA_TYPE = 'application/vnd.chronolog.source-tree+json'
const HEX64_RE = /^[0-9a-f]{64}$/u
const SHA1_RE = /^[0-9a-f]{40}$/u
const CAS_REF_RE = /^cas:sha256-([0-9a-f]{64})$/u

/** Synchronous SHA-1 (used for Git blob/tree/commit hashes in `/src`). */
function sha1Bytes(input: Uint8Array): Uint8Array {
  const len = input.byteLength
  const bitLen = BigInt(len) * 8n
  const padLen = ((56 - ((len + 1) % 64)) + 64) % 64
  const buf = new Uint8Array(len + 1 + padLen + 8)
  buf.set(input)
  buf[len] = 0x80
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  dv.setBigUint64(buf.byteLength - 8, bitLen, false)

  let h0 = 0x67452301 | 0
  let h1 = 0xefcdab89 | 0
  let h2 = 0x98badcfe | 0
  let h3 = 0x10325476 | 0
  let h4 = 0xc3d2e1f0 | 0
  const w = new Int32Array(80)
  const rotl = (v: number, n: number) => (v << n) | (v >>> (32 - n))

  for (let off = 0; off < buf.byteLength; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getInt32(off + i * 4, false)
    for (let i = 16; i < 80; i++) w[i] = rotl(w[i - 3]! ^ w[i - 8]! ^ w[i - 14]! ^ w[i - 16]!, 1)
    let a = h0, b = h1, c = h2, d = h3, e = h4
    for (let i = 0; i < 80; i++) {
      let f: number, k: number
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999 }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1 }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc | 0 }
      else { f = b ^ c ^ d; k = 0xca62c1d6 | 0 }
      const temp = (rotl(a, 5) + f + e + k + w[i]!) | 0
      e = d; d = c; c = rotl(b, 30); b = a; a = temp
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0
  }
  const out = new Uint8Array(20)
  const odv = new DataView(out.buffer)
  odv.setInt32(0, h0, false); odv.setInt32(4, h1, false); odv.setInt32(8, h2, false)
  odv.setInt32(12, h3, false); odv.setInt32(16, h4, false)
  return out
}

function gitObjectSha(kind: 'blob' | 'tree' | 'commit', body: Uint8Array): string {
  const header = utf8(`${kind} ${body.byteLength}\0`)
  const full = new Uint8Array(header.byteLength + body.byteLength)
  full.set(header)
  full.set(body, header.byteLength)
  return bytesToHex(sha1Bytes(full))
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}

/** Git tree canonical sort order: directories sort as if suffixed with `/`. */
function gitTreeSortKey(name: string, mode: string): string {
  return mode === '40000' || mode === '040000' ? `${name}/` : name
}

function encodeGitTree(entries: readonly { readonly name: string; readonly mode: string; readonly sha: string }[]): Uint8Array {
  const sorted = [...entries].sort((a, b) => {
    const ka = gitTreeSortKey(a.name, a.mode), kb = gitTreeSortKey(b.name, b.mode)
    return ka < kb ? -1 : ka > kb ? 1 : 0
  })
  const parts: Uint8Array[] = []
  let total = 0
  for (const e of sorted) {
    const normMode = e.mode === '040000' ? '40000' : e.mode
    const head = utf8(`${normMode} ${e.name}\0`)
    const shaBytes = hexToBytes(e.sha)
    parts.push(head, shaBytes)
    total += head.byteLength + shaBytes.byteLength
  }
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) { out.set(p, off); off += p.byteLength }
  return out
}

function isRecord(v: unknown): v is Record<string, JsonValue> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

function extractCasHash(ref: unknown): string | null {
  if (typeof ref === 'string') {
    const m = CAS_REF_RE.exec(ref)
    if (m) return m[1]!
    if (HEX64_RE.test(ref)) return ref
    return null
  }
  if (isRecord(ref) && typeof ref.hash === 'string' && HEX64_RE.test(ref.hash)) {
    return ref.hash
  }
  return null
}

function stableIno(path: string): number {
  return 2 ** 47 + Number.parseInt(digestStr('chronolog-fs:' + path).slice(0, 12), 16)
}

function csvCell(v: JsonValue): string {
  if (v === null || v === undefined) return ''
  const s = typeof v === 'string' ? v : JSON.stringify(v)
  return /[",\r\n]/u.test(s) ? `"${s.replaceAll('"', '""')}"` : s
}

function splitSqlStatements(text: string): string[] {
  const out: string[] = []
  let cur = ''
  let quote: string | null = null
  let lineComment = false
  let blockComment = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!, next = text[i + 1] ?? ''
    if (lineComment) {
      cur += ch
      if (ch === '\n') lineComment = false
      continue
    }
    if (blockComment) {
      cur += ch
      if (ch === '*' && next === '/') { cur += '/'; i++; blockComment = false }
      continue
    }
    if (quote !== null) {
      cur += ch
      if (ch === quote) {
        if (next === quote) { cur += next; i++ }
        else quote = null
      }
      continue
    }
    if (ch === '-' && next === '-') { cur += '--'; i++; lineComment = true; continue }
    if (ch === '/' && next === '*') { cur += '/*'; i++; blockComment = true; continue }
    if (ch === '\'' || ch === '"' || ch === '`') { cur += ch; quote = ch; continue }
    if (ch === ';') {
      const trimmed = cur.trim()
      if (trimmed) out.push(trimmed)
      cur = ''
      continue
    }
    cur += ch
  }
  const tail = cur.trim()
  if (tail) out.push(tail)
  return out
}

export type ChronologFsNamespace = 'src' | 'db' | 'www' | 'proc' | 'sys'

export const CHRONOLOG_FS_ROOTS: readonly ChronologFsNamespace[] = ['db', 'proc', 'src', 'sys', 'www']

/** What a Plan 9 control file (`/db/.../exec`, `/sys/topics/.../ctl`) commands. */
export interface ControlFile {
  readonly kind: 'db_exec' | 'topic_ctl'
  readonly topic: string
}

export interface ChronologFsStat {
  readonly kind: 'file' | 'dir'
  readonly ino: number
  readonly size: number
  readonly mode: number
  readonly updatedAtMs: number
  readonly readOnly: boolean
  /** Lazy demand-paged CAS reader (`BlobDagReader` or `MerklePageFile`) when backed by CAS. */
  readonly reader?: StoredFile
  /** Materialized bytes for synthetic virtual files (JSON/CSV/SQL/meta). */
  readonly bytes?: Uint8Array
  /** Control file target: writes stage topic commands rather than storing file content. */
  readonly control?: ControlFile
}

export interface ChronologFsDirEntry {
  readonly name: string
  readonly kind: 'file' | 'dir'
  readonly ino: number
}

/** A command a program sends to a topic, whose `applyFrom` applies it in the fact of the run. */
export interface TopicWrite {
  readonly command: string
  readonly arguments: JsonValue
}

/** What a command's text may hold; how much of it a run sends is the host's to say. */
const COMMAND_LIMITS = { maxBytes: Number.MAX_SAFE_INTEGER, maxNodes: Number.MAX_SAFE_INTEGER, maxDepth: 27 }

export interface ChronologFsHost {
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition | 'any'
  /** True when executing in a private/encrypted domain (`partition !== 'public'`). */
  readonly isPrivate?: boolean | undefined
  readonly timeMs: number
  readonly queriesLog: boolean
  readonly askTopic: (topic: string, query: JsonValue) => { readonly value?: JsonValue; readonly error?: string }
  readonly canWrite: (topic: string) => boolean
  /**
   * Take all of `writes`, or none and say why: NOSPC when a later step has room, FBIG when none has.
   * With `ended` the program is gone and cannot be told: they are taken whatever their size.
   */
  readonly stageWrites: (topic: string, writes: readonly TopicWrite[], ended: boolean) => number
  readonly isAdmittedCas: (hash: string) => boolean
  readonly sourceTopic?: string | undefined
  readonly dbTopic?: string | undefined
  readonly wwwRoot?: string | undefined
  readonly osTopic?: string | undefined
}

interface SourceTreeEntry {
  readonly name: string
  readonly mode: string
  readonly sha: string
  readonly hash: string
  readonly bytes: number
  readonly ref: JsonValue
}

function isPrivateContentRef(ref: unknown): ref is Record<string, JsonValue> & { readonly id: string } {
  return isRecord(ref) && typeof ref.id === 'string' && HEX64_RE.test(ref.id)
}

function refCacheKey(ref: JsonValue | null): string | null {
  if (ref === null) return null
  if (isPrivateContentRef(ref)) return `id:${ref.id}`
  const h = extractCasHash(ref)
  return h !== null ? `h:${h}` : null
}

function bytesReader(bytes: Uint8Array): StoredFile {
  return {
    byteLength: bytes.byteLength,
    readInto(offset: number, target: Uint8Array): number {
      const start = Math.max(0, Math.min(offset, bytes.byteLength))
      const count = Math.min(target.byteLength, bytes.byteLength - start)
      if (count > 0) target.set(bytes.subarray(start, start + count), 0)
      return count
    },
  }
}

interface SrcOverlayFile {
  /** What was written, or the committed file a rename put there. */
  content: Uint8Array | SourceTreeEntry
  mode: number
  updatedAtMs: number
}

export class ChronologFs {
  readonly #host: ChronologFsHost
  #topicsCache: string[] | null = null
  #sourceTopicCache: string | null | undefined = undefined
  #sourceTreeCache = new Map<string, SourceTreeEntry[]>() // tree cas hash -> entries
  #wwwIndexCache = new Map<string, { files: Map<string, string>; dirs: Set<string> }>()
  #dbTopicsCache: string[] | null = null
  #dbSchemaCache = new Map<string, Record<string, JsonValue> | null>()
  /** Topics that took SQL in this step: they answer nothing until the next one. */
  readonly #dbWritten = new Set<string>()

  // Writable overlay for `/src` (default branch) — flushed into a deterministic `source.push`.
  readonly #srcOverlay = new Map<string, SrcOverlayFile>()
  readonly #srcDirs = new Set<string>()
  readonly #srcDeleted = new Set<string>()
  #srcBaseCommit: {
    readonly topic: string
    readonly branch: string
    readonly head: string | null
    readonly treeRef: JsonValue | null
    readonly treeHash: string | null
  } | null = null

  constructor(host: ChronologFsHost) {
    this.#host = host
  }

  /** Split a normalized absolute path into a Chronolog virtual namespace, or null if not one. */
  static split(p: string): { readonly ns: ChronologFsNamespace; readonly sub: string } | null {
    for (const ns of CHRONOLOG_FS_ROOTS) {
      if (p === `/${ns}`) return { ns, sub: '/' }
      if (p.startsWith(`/${ns}/`)) return { ns, sub: p.slice(ns.length + 1) }
    }
    return null
  }

  /** Root entries exposed in `/` for this namespace engine. */
  rootEntries(): ChronologFsDirEntry[] {
    return CHRONOLOG_FS_ROOTS.map(name => ({ name, kind: 'dir' as const, ino: stableIno('/' + name) }))
  }

  #listTopics(): string[] {
    if (this.#topicsCache !== null) return this.#topicsCache
    if (!this.#host.queriesLog) return (this.#topicsCache = [])
    const ans = this.#host.askTopic('$topics', null)
    if (Array.isArray(ans.value)) {
      this.#topicsCache = ans.value.filter((t): t is string => typeof t === 'string').sort()
    } else {
      this.#topicsCache = []
    }
    return this.#topicsCache
  }

  #askValue(topic: string, query: JsonValue): JsonValue | null {
    if (!this.#host.queriesLog) return null
    const ans = this.#host.askTopic(topic, query)
    return ans.error === undefined ? (ans.value ?? null) : null
  }

  // ---- /src (chronolog/source) ------------------------------------------------------------------

  #resolveSourceTopic(): string | null {
    if (this.#sourceTopicCache !== undefined) return this.#sourceTopicCache
    if (this.#host.sourceTopic) return (this.#sourceTopicCache = this.#host.sourceTopic)
    const topics = this.#listTopics()
    if (topics.includes('source')) return (this.#sourceTopicCache = 'source')
    const scoped = topics.find(t => t.startsWith('source/'))
    if (scoped) return (this.#sourceTopicCache = scoped)
    // Fallback probe for hosts that don't enumerate $topics
    if (this.#host.queriesLog) {
      const summary = this.#askValue('source', { kind: 'summary' })
      if (isRecord(summary) && typeof summary.defaultBranch === 'string') return (this.#sourceTopicCache = 'source')
    }
    return (this.#sourceTopicCache = null)
  }

  #sourceSummary(topic: string): Record<string, JsonValue> | null {
    const val = this.#askValue(topic, { kind: 'summary' })
    return isRecord(val) ? val : null
  }

  #commitTreeRef(topic: string, commitSha: string | null): { readonly treeRef: JsonValue | null; readonly treeHash: string | null } {
    if (!commitSha || !SHA1_RE.test(commitSha)) return { treeRef: null, treeHash: null }
    const ans = this.#askValue(topic, { kind: 'commits', shas: [commitSha] })
    if (!isRecord(ans) || !Array.isArray(ans.commits) || ans.commits.length === 0) return { treeRef: null, treeHash: null }
    const commits = ans.commits as unknown[]
    const commit: unknown = commits[0]
    if (!isRecord(commit)) return { treeRef: null, treeHash: null }
    const treeRef: JsonValue = commit.treeRef ?? commit.treeHash ?? null
    const treeHash = isPrivateContentRef(treeRef) ? treeRef.id : (extractCasHash(commit.treeRef) ?? extractCasHash(commit.treeHash))
    return { treeRef, treeHash }
  }

  #readSourceBytes(ref: JsonValue): Uint8Array | null {
    if (isPrivateContentRef(ref)) {
      const b64 = this.#askValue('$content', { action: 'get', ref })
      if (typeof b64 !== 'string') return null
      return base64ToBytes(b64)
    }
    const hash = extractCasHash(ref)
    if (!hash) return null
    const part: CasPartition | 'any' = isRecord(ref) && ref.visibility === 'private' ? 'private' : this.#host.partition
    return readBlobDagSync(this.#host.cas, hash, part, missingInTree(hash))
  }

  #openSourceReader(ref: JsonValue): StoredFile | null {
    if (isPrivateContentRef(ref)) {
      const bytes = this.#readSourceBytes(ref)
      return bytes !== null ? bytesReader(bytes) : null
    }
    const hash = extractCasHash(ref)
    if (!hash) return null
    const part: CasPartition | 'any' = isRecord(ref) && ref.visibility === 'private' ? 'private' : this.#host.partition
    return openBlobDagSync(this.#host.cas, hash, part, missingInTree(hash))
  }

  #readSourceTreeNode(treeRef: JsonValue): SourceTreeEntry[] {
    const cacheKey = refCacheKey(treeRef)
    if (cacheKey === null) return []
    const cached = this.#sourceTreeCache.get(cacheKey)
    if (cached !== undefined) return cached
    const raw = this.#readSourceBytes(treeRef)
    if (raw === null) return []
    let parsed: unknown
    try { parsed = JSON.parse(decodeUtf8(raw)) } catch { return [] }
    if (!isRecord(parsed) || parsed.format !== SOURCE_TREE_FORMAT || !Array.isArray(parsed.entries)) return []
    const out: SourceTreeEntry[] = []
    for (const item of parsed.entries as unknown[]) {
      if (!Array.isArray(item) || item.length < 4) continue
      const [name, mode, sha, ref] = item as unknown[]
      if (typeof name !== 'string' || typeof mode !== 'string' || typeof sha !== 'string') continue
      const hash = isPrivateContentRef(ref) ? ref.id : extractCasHash(ref)
      if (!hash) continue
      const bytes = isRecord(ref) && typeof ref.bytes === 'number' ? ref.bytes : 0
      out.push({ name, mode, sha, hash, bytes, ref: ref as JsonValue })
    }
    this.#sourceTreeCache.set(cacheKey, out)
    return out
  }

  #lookupInSourceTree(rootTreeRef: JsonValue | null, relPath: string): { kind: 'dir'; treeRef: JsonValue | null } | { kind: 'file'; entry: SourceTreeEntry } | null {
    if (relPath === '/') return { kind: 'dir', treeRef: rootTreeRef }
    if (rootTreeRef === null) return null
    const parts = relPath.slice(1).split('/')
    let curTree: JsonValue = rootTreeRef
    for (let i = 0; i < parts.length; i++) {
      const seg = parts[i]!
      const entries = this.#readSourceTreeNode(curTree)
      const hit = entries.find(e => e.name === seg)
      if (!hit) return null
      const isDir = hit.mode === '40000' || hit.mode === '040000'
      if (i === parts.length - 1) {
        return isDir ? { kind: 'dir', treeRef: hit.ref } : { kind: 'file', entry: hit }
      }
      if (!isDir) return null
      curTree = hit.ref
    }
    return null
  }

  #srcDeletedAnc(sub: string): boolean {
    if (this.#srcDeleted.has(sub)) return true
    let cur = sub
    while (cur !== '/') {
      const idx = cur.lastIndexOf('/')
      cur = idx <= 0 ? '/' : cur.slice(0, idx)
      if (cur !== '/' && this.#srcDeleted.has(cur) && !this.#srcDirs.has(cur)) return true
    }
    return false
  }

  #ensureSrcBase(): { readonly topic: string; readonly branch: string; readonly head: string | null; readonly treeRef: JsonValue | null; readonly treeHash: string | null } | null {
    if (this.#srcBaseCommit !== null) return this.#srcBaseCommit
    const topic = this.#resolveSourceTopic()
    if (topic === null) return null
    const summary = this.#sourceSummary(topic)
    const branch = summary && typeof summary.defaultBranch === 'string' ? summary.defaultBranch : 'main'
    const head = summary && typeof summary.head === 'string' && SHA1_RE.test(summary.head) ? summary.head : null
    const { treeRef, treeHash } = this.#commitTreeRef(topic, head)
    this.#srcBaseCommit = { topic, branch, head, treeRef, treeHash }
    return this.#srcBaseCommit
  }

  #statSrc(sub: string): ChronologFsStat | null {
    const base = this.#ensureSrcBase()
    if (sub === '/') {
      return { kind: 'dir', ino: stableIno('/src'), size: 0, mode: 0o755, updatedAtMs: this.#host.timeMs, readOnly: base === null || !this.#host.canWrite(base.topic) }
    }
    if (base === null) return null
    if (sub === '/.meta.json') {
      const summary = this.#sourceSummary(base.topic) ?? {}
      const bytes = utf8(JSON.stringify({ topic: base.topic, ...summary }, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/src/.meta.json'), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (sub === '/.branches' || sub.startsWith('/.branches/')) {
      return this.#statSrcBranches(base.topic, sub.slice('/.branches'.length) || '/')
    }
    // Check overlay first
    const ov = this.#srcOverlay.get(sub)
    if (ov !== undefined) {
      const { content } = ov, reader = content instanceof Uint8Array ? null : this.#openSourceReader(content.ref)
      const held = content instanceof Uint8Array ? { size: content.byteLength, bytes: content } : reader === null ? null : { size: reader.byteLength, reader }
      return held && { kind: 'file', ino: stableIno('/src' + sub), mode: ov.mode, updatedAtMs: ov.updatedAtMs, readOnly: false, ...held }
    }
    if (this.#srcDirs.has(sub)) {
      return { kind: 'dir', ino: stableIno('/src' + sub), size: 0, mode: 0o755, updatedAtMs: this.#host.timeMs, readOnly: false }
    }
    // Implicit parent directory of an overlay file
    const dirPrefix = sub + '/'
    for (const p of this.#srcOverlay.keys()) {
      if (p.startsWith(dirPrefix)) {
        return { kind: 'dir', ino: stableIno('/src' + sub), size: 0, mode: 0o755, updatedAtMs: this.#host.timeMs, readOnly: false }
      }
    }
    if (this.#srcDeletedAnc(sub)) return null
    const hit = this.#lookupInSourceTree(base.treeRef, sub)
    if (hit === null) return null
    const ro = !this.#host.canWrite(base.topic)
    if (hit.kind === 'dir') {
      return { kind: 'dir', ino: stableIno('/src' + sub), size: 0, mode: ro ? 0o555 : 0o755, updatedAtMs: this.#host.timeMs, readOnly: ro }
    }
    const reader = this.#openSourceReader(hit.entry.ref)
    if (reader === null) return null
    const mode = hit.entry.mode === '100755' ? 0o755 : 0o644
    return { kind: 'file', ino: stableIno('/src' + sub), size: reader.byteLength, mode, updatedAtMs: this.#host.timeMs, readOnly: ro, reader }
  }

  #statSrcBranches(topic: string, rest: string): ChronologFsStat | null {
    if (rest === '/') return { kind: 'dir', ino: stableIno('/src/.branches'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    const refsRes = this.#askValue(topic, { kind: 'refs', prefix: 'refs/heads/' })
    const refs: unknown[] = isRecord(refsRes) && Array.isArray(refsRes.refs) ? (refsRes.refs as unknown[]) : []
    const parts = rest.slice(1).split('/')
    const branchName = parts[0]!
    const refObj: unknown = refs.find(r => isRecord(r) && r.name === `refs/heads/${branchName}`)
    if (!isRecord(refObj) || typeof refObj.sha !== 'string') return null
    const { treeRef } = this.#commitTreeRef(topic, refObj.sha)
    const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
    const hit = this.#lookupInSourceTree(treeRef, rel)
    if (hit === null) return null
    if (hit.kind === 'dir') return { kind: 'dir', ino: stableIno('/src/.branches' + rest), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    const reader = this.#openSourceReader(hit.entry.ref)
    if (reader === null) return null
    return { kind: 'file', ino: stableIno('/src/.branches' + rest), size: reader.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, reader }
  }

  #readdirSrc(sub: string): ChronologFsDirEntry[] | null {
    const base = this.#ensureSrcBase()
    if (base === null) return sub === '/' ? [] : null
    if (sub === '/.branches' || sub.startsWith('/.branches/')) {
      return this.#readdirSrcBranches(base.topic, sub.slice('/.branches'.length) || '/')
    }
    const st = this.#statSrc(sub)
    if (st === null || st.kind !== 'dir') return null
    const map = new Map<string, 'file' | 'dir'>()
    if (sub === '/') {
      map.set('.branches', 'dir')
      map.set('.meta.json', 'file')
    }
    if (!this.#srcDeletedAnc(sub)) {
      const hit = this.#lookupInSourceTree(base.treeRef, sub)
      if (hit?.kind === 'dir' && hit.treeRef !== null) {
        for (const e of this.#readSourceTreeNode(hit.treeRef)) {
          const child = sub === '/' ? `/${e.name}` : `${sub}/${e.name}`
          if (this.#srcDeleted.has(child) && !this.#srcOverlay.has(child) && !this.#srcDirs.has(child)) continue
          map.set(e.name, e.mode === '40000' || e.mode === '040000' ? 'dir' : 'file')
        }
      }
    }
    const prefix = sub === '/' ? '/' : `${sub}/`
    for (const p of this.#srcDirs) {
      if (p.startsWith(prefix)) {
        const rest = p.slice(prefix.length)
        const seg = rest.includes('/') ? rest.slice(0, rest.indexOf('/')) : rest
        if (seg) map.set(seg, 'dir')
      }
    }
    for (const p of this.#srcOverlay.keys()) {
      if (p.startsWith(prefix)) {
        const rest = p.slice(prefix.length)
        const slash = rest.indexOf('/')
        if (slash < 0) map.set(rest, 'file')
        else map.set(rest.slice(0, slash), 'dir')
      }
    }
    return [...map.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([name, kind]) => ({ name, kind, ino: stableIno('/src' + (sub === '/' ? `/${name}` : `${sub}/${name}`)) }))
  }

  #readdirSrcBranches(topic: string, rest: string): ChronologFsDirEntry[] | null {
    const refsRes = this.#askValue(topic, { kind: 'refs', prefix: 'refs/heads/' })
    const refs: unknown[] = isRecord(refsRes) && Array.isArray(refsRes.refs) ? (refsRes.refs as unknown[]) : []
    if (rest === '/') {
      return refs
        .filter((r): r is Record<string, JsonValue> => isRecord(r) && typeof r.name === 'string' && r.name.startsWith('refs/heads/'))
        .map(r => (r.name as string).slice('refs/heads/'.length))
        .sort()
        .map(name => ({ name, kind: 'dir' as const, ino: stableIno('/src/.branches/' + name) }))
    }
    const parts = rest.slice(1).split('/')
    const branchName = parts[0]!
    const refObj: unknown = refs.find(r => isRecord(r) && r.name === `refs/heads/${branchName}`)
    if (!isRecord(refObj) || typeof refObj.sha !== 'string') return null
    const { treeRef } = this.#commitTreeRef(topic, refObj.sha)
    const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
    const hit = this.#lookupInSourceTree(treeRef, rel)
    if (!hit || hit.kind !== 'dir') return null
    if (hit.treeRef === null) return []
    return this.#readSourceTreeNode(hit.treeRef)
      .map((e): ChronologFsDirEntry => ({
        name: e.name,
        kind: e.mode === '40000' || e.mode === '040000' ? 'dir' : 'file',
        ino: stableIno('/src/.branches' + `${rest}/${e.name}`),
      }))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  }

  // ---- /db (chronolog/sql / chronolog-db) -------------------------------------------------------

  #listDbTopics(): string[] {
    if (this.#dbTopicsCache !== null) return this.#dbTopicsCache
    const topics = this.#listTopics()
    const candidates = new Set<string>()
    if (this.#host.dbTopic) candidates.add(this.#host.dbTopic)
    for (const t of topics) {
      if (t === 'db' || t === 'sql' || t.startsWith('db/') || t.startsWith('sql/')) candidates.add(t)
    }
    if (candidates.size === 0 && this.#host.queriesLog) {
      for (const fallback of ['db', 'sql']) {
        if (this.#dbSchema(fallback) !== null) candidates.add(fallback)
      }
    }
    const confirmed: string[] = []
    for (const t of [...candidates].sort()) {
      if (this.#dbSchema(t) !== null) confirmed.push(t)
    }
    this.#dbTopicsCache = confirmed
    return confirmed
  }

  #defaultDbTopic(): string | null {
    if (this.#host.dbTopic && (this.#dbWritten.has(this.#host.dbTopic) || this.#dbSchema(this.#host.dbTopic) !== null)) return this.#host.dbTopic
    const list = this.#listDbTopics()
    if (list.includes('db')) return 'db'
    if (list.includes('sql')) return 'sql'
    return list[0] ?? null
  }

  #dbSchema(topic: string): Record<string, JsonValue> | null {
    if (this.#dbSchemaCache.has(topic)) return this.#dbSchemaCache.get(topic) ?? null
    const val = this.#askValue(topic, { query: 'schema', arguments: {} })
    let out: Record<string, JsonValue> | null = isRecord(val) && ('dbRoot' in val || 'schemaVersion' in val) ? val : null
    // A newly bound SQL topic before its first table may return null raw state; still expose an
    // empty schema so `/db/exec` and `/db/main.sqlite` are available to initialize the database!
    if (out === null && (topic === 'db' || topic === 'sql' || topic.startsWith('db/') || topic.startsWith('sql/'))) {
      const topics = this.#listTopics()
      if (topics.includes(topic) || this.#host.canWrite(topic)) {
        out = { dbRoot: null, schemaVersion: 0, policies: {}, tables: [], objects: [] }
      }
    }
    this.#dbSchemaCache.set(topic, out)
    return out
  }

  #openDbPageFile(dbRoot: string): MerklePageFile {
    const hash = parseCasRef(dbRoot)
    return new MerklePageFile({
      dbRoot: hash,
      cas: this.#host.cas,
      partition: this.#host.partition === 'any' ? 'public' : this.#host.partition,
      allowedReadPartitions: this.#host.partition === 'any' ? ['public', 'private'] : [this.#host.partition],
      onMissingCas: missingInTree(hash),
    })
  }

  #statDb(sub: string): ChronologFsStat | null {
    if (sub === '/') return { kind: 'dir', ino: stableIno('/db'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub === '/exec') {
      const def = this.#defaultDbTopic()
      if (def === null) return null
      return { kind: 'file', ino: stableIno('/db/exec'), size: 0, mode: 0o222, updatedAtMs: this.#host.timeMs, readOnly: !this.#host.canWrite(def), bytes: new Uint8Array(0), control: { kind: 'db_exec', topic: def } }
    }
    if (sub === '/main.sqlite') {
      const def = this.#defaultDbTopic()
      if (def === null) return null
      return this.#statDbSqlite(def, '/db/main.sqlite')
    }
    const segs = sub.slice(1).split('/')
    const first = segs[0]!
    if (segs.length === 1 && first.endsWith('.sqlite')) {
      const topic = first.slice(0, -'.sqlite'.length)
      return this.#statDbSqlite(topic, '/db' + sub)
    }
    const topic = first
    const rest = segs.length === 1 ? '/' : '/' + segs.slice(1).join('/')
    const schema = this.#dbWritten.has(topic) && (rest === '/' || rest === '/exec') ? {} : this.#dbSchema(topic)
    if (schema === null) return null
    if (rest === '/') return { kind: 'dir', ino: stableIno('/db/' + topic), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (rest === '/exec') {
      return { kind: 'file', ino: stableIno('/db' + sub), size: 0, mode: 0o222, updatedAtMs: this.#host.timeMs, readOnly: !this.#host.canWrite(topic), bytes: new Uint8Array(0), control: { kind: 'db_exec', topic } }
    }
    if (rest === '/schema.json') {
      const bytes = utf8(JSON.stringify(schema, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/db' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (rest === '/schema.sql') {
      const objs: unknown[] = Array.isArray(schema.objects) ? (schema.objects as unknown[]) : []
      const lines = objs
        .filter((o): o is Record<string, JsonValue> => isRecord(o) && typeof o.sql === 'string' && !(typeof o.name === 'string' && o.name.startsWith('_rls_')))
        .map(o => {
          const s = (o.sql as string).trim()
          return s.endsWith(';') ? s : `${s};`
        })
      const bytes = utf8(lines.length > 0 ? lines.join('\n\n') + '\n' : '')
      return { kind: 'file', ino: stableIno('/db' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (rest === '/audit.jsonl') {
      const val = this.#askValue(topic, { query: 'audit', arguments: { limit: 200 } })
      const entries = isRecord(val) && Array.isArray(val.audit) ? val.audit : (isRecord(val) && Array.isArray(val.entries) ? val.entries : [])
      const bytes = utf8(entries.map(e => JSON.stringify(e)).join('\n') + (entries.length ? '\n' : ''))
      return { kind: 'file', ino: stableIno('/db' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (rest === '/conflicts.json') {
      const val = this.#askValue(topic, { query: 'conflicts', arguments: { unresolvedOnly: true } })
      const bytes = utf8(JSON.stringify(val ?? { conflicts: [] }, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/db' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (rest === '/tables') {
      return { kind: 'dir', ino: stableIno('/db' + sub), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    }
    if (rest.startsWith('/tables/')) {
      const file = rest.slice('/tables/'.length)
      if (file.includes('/')) return null
      const isJsonl = file.endsWith('.jsonl')
      const isCsv = file.endsWith('.csv')
      if (!isJsonl && !isCsv) return null
      const tableName = file.slice(0, isJsonl ? -'.jsonl'.length : -'.csv'.length)
      const tables = Array.isArray(schema.tables) ? schema.tables : []
      if (!tables.some(t => isRecord(t) && t.name === tableName)) return null
      const quoted = '"' + tableName.replaceAll('"', '""') + '"'
      const res = this.#askValue(topic, { query: 'sql', arguments: { sql: `SELECT * FROM ${quoted} LIMIT 10000`, params: [] } })
      const cols = isRecord(res) && Array.isArray(res.columns) ? res.columns.map(String) : []
      const rows = isRecord(res) && Array.isArray(res.rows) ? res.rows : []
      let text: string
      if (isJsonl) {
        const lines: string[] = []
        for (const r of rows) {
          if (!Array.isArray(r)) continue
          const obj: Record<string, JsonValue> = {}
          for (let i = 0; i < cols.length; i++) obj[cols[i]!] = (r[i] ?? null) as JsonValue
          lines.push(JSON.stringify(obj))
        }
        text = lines.length ? lines.join('\n') + '\n' : ''
      } else {
        const lines: string[] = [cols.map(c => csvCell(c)).join(',')]
        for (const r of rows) {
          if (!Array.isArray(r)) continue
          lines.push(r.map(v => csvCell((v ?? null) as JsonValue)).join(','))
        }
        text = lines.join('\n') + '\n'
      }
      const bytes = utf8(text)
      return { kind: 'file', ino: stableIno('/db' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    return null
  }

  #statDbSqlite(topic: string, fullPath: string): ChronologFsStat | null {
    const schema = this.#dbSchema(topic)
    if (schema === null) return null
    const dbRoot = typeof schema.dbRoot === 'string' && CAS_REF_RE.test(schema.dbRoot) ? schema.dbRoot : null
    if (dbRoot === null) {
      return { kind: 'file', ino: stableIno(fullPath), size: 0, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes: new Uint8Array(0) }
    }
    const reader = this.#openDbPageFile(dbRoot)
    return { kind: 'file', ino: stableIno(fullPath), size: reader.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, reader }
  }

  #readdirDb(sub: string): ChronologFsDirEntry[] | null {
    if (sub === '/') {
      const topics = this.#listDbTopics()
      const entries: ChronologFsDirEntry[] = []
      if (topics.length > 0) {
        entries.push({ name: 'exec', kind: 'file', ino: stableIno('/db/exec') })
        entries.push({ name: 'main.sqlite', kind: 'file', ino: stableIno('/db/main.sqlite') })
      }
      for (const t of topics) {
        if (t.includes('/')) continue
        entries.push({ name: t, kind: 'dir', ino: stableIno('/db/' + t) })
        entries.push({ name: `${t}.sqlite`, kind: 'file', ino: stableIno(`/db/${t}.sqlite`) })
      }
      return entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    }
    const segs = sub.slice(1).split('/')
    const topic = segs[0]!
    const schema = this.#dbSchema(topic)
    if (schema === null) return null
    if (segs.length === 1) {
      return [
        { name: 'audit.jsonl', kind: 'file', ino: stableIno(`/db/${topic}/audit.jsonl`) },
        { name: 'conflicts.json', kind: 'file', ino: stableIno(`/db/${topic}/conflicts.json`) },
        { name: 'exec', kind: 'file', ino: stableIno(`/db/${topic}/exec`) },
        { name: 'schema.json', kind: 'file', ino: stableIno(`/db/${topic}/schema.json`) },
        { name: 'schema.sql', kind: 'file', ino: stableIno(`/db/${topic}/schema.sql`) },
        { name: 'tables', kind: 'dir', ino: stableIno(`/db/${topic}/tables`) },
      ]
    }
    if (segs.length === 2 && segs[1] === 'tables') {
      const tables = Array.isArray(schema.tables) ? schema.tables : []
      const out: ChronologFsDirEntry[] = []
      for (const t of tables) {
        if (!isRecord(t) || typeof t.name !== 'string') continue
        out.push({ name: `${t.name}.csv`, kind: 'file', ino: stableIno(`/db/${topic}/tables/${t.name}.csv`) })
        out.push({ name: `${t.name}.jsonl`, kind: 'file', ino: stableIno(`/db/${topic}/tables/${t.name}.jsonl`) })
      }
      return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    }
    return null
  }

  // ---- /www ($publications) ---------------------------------------------------------------------

  #wwwBranches(): Record<string, JsonValue> | null {
    const val = this.#askValue('$publications', { kind: 'branches' })
    return isRecord(val) ? val : null
  }

  #wwwTreeIndex(treeRoot: string): { files: Map<string, string>; dirs: Set<string> } {
    const hash = parseCasRef(treeRoot)
    const cached = this.#wwwIndexCache.get(hash)
    if (cached !== undefined) return cached
    const node = this.#host.cas.getSyncView(hash, this.#host.partition)
    if (node === null) return missingInTree(hash)(hash)
    const decoded = decodeTreeNode(node.bytes, node.links)
    const files = new Map<string, string>()
    const dirs = new Set<string>(['/'])
    for (const [path, ref] of Object.entries(decoded.entries)) {
      const norm = path.startsWith('/') ? path : '/' + path
      const fh = extractCasHash(ref)
      if (!fh) continue
      files.set(norm, fh)
      for (let idx = norm.lastIndexOf('/'); idx > 0; idx = norm.lastIndexOf('/', idx - 1)) {
        dirs.add(norm.slice(0, idx))
      }
    }
    const out = { files, dirs }
    this.#wwwIndexCache.set(hash, out)
    return out
  }

  #wwwDefaultTreeRoot(): string | null {
    const pub = this.#wwwBranches()
    if (pub && Array.isArray(pub.branches)) {
      const branches = pub.branches as unknown[]
      const defName = typeof pub.defaultBranch === 'string' ? pub.defaultBranch : 'main'
      const b: unknown = branches.find(x => isRecord(x) && x.name === defName) ?? branches[0]
      if (isRecord(b) && isRecord(b.current) && typeof b.current.treeRoot === 'string') return b.current.treeRoot
    }
    return typeof this.#host.wwwRoot === 'string' && CAS_REF_RE.test(this.#host.wwwRoot) ? this.#host.wwwRoot : null
  }

  #statWwwTree(treeRoot: string | null, rel: string, fullPrefix: string): ChronologFsStat | null {
    if (rel === '/') return { kind: 'dir', ino: stableIno(fullPrefix), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (treeRoot === null) return null
    const idx = this.#wwwTreeIndex(treeRoot)
    if (idx.dirs.has(rel)) return { kind: 'dir', ino: stableIno(fullPrefix + rel), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    const fh = idx.files.get(rel)
    if (fh === undefined) return null
    const reader = openBlobDagSync(this.#host.cas, fh, this.#host.partition, missingInTree(fh))
    return { kind: 'file', ino: stableIno(fullPrefix + rel), size: reader.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, reader }
  }

  #readdirWwwTree(treeRoot: string | null, rel: string, fullPrefix: string, extra: ChronologFsDirEntry[] = []): ChronologFsDirEntry[] | null {
    if (treeRoot === null) return rel === '/' ? extra : null
    const idx = this.#wwwTreeIndex(treeRoot)
    if (!idx.dirs.has(rel)) return null
    const prefix = rel === '/' ? '/' : `${rel}/`
    const map = new Map<string, 'file' | 'dir'>()
    for (const e of extra) map.set(e.name, e.kind)
    for (const d of idx.dirs) {
      if (d !== rel && d.startsWith(prefix) && !d.slice(prefix.length).includes('/')) map.set(d.slice(prefix.length), 'dir')
    }
    for (const f of idx.files.keys()) {
      if (f.startsWith(prefix) && !f.slice(prefix.length).includes('/')) map.set(f.slice(prefix.length), 'file')
    }
    return [...map.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([name, kind]) => ({ name, kind, ino: stableIno(fullPrefix + (rel === '/' ? `/${name}` : `${rel}/${name}`)) }))
  }

  #statWww(sub: string): ChronologFsStat | null {
    if (sub === '/.meta.json') {
      const pub = this.#wwwBranches()
      const bytes = utf8(JSON.stringify(pub ?? { treeRoot: this.#host.wwwRoot ?? null }, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/www/.meta.json'), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (sub === '/.branches' || sub.startsWith('/.branches/')) {
      const rest = sub.slice('/.branches'.length) || '/'
      if (rest === '/') return { kind: 'dir', ino: stableIno('/www/.branches'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
      const pub = this.#wwwBranches()
      const branches: unknown[] = pub && Array.isArray(pub.branches) ? (pub.branches as unknown[]) : []
      const parts = rest.slice(1).split('/')
      const b: unknown = branches.find(x => isRecord(x) && x.name === parts[0])
      if (!isRecord(b) || !isRecord(b.current) || typeof b.current.treeRoot !== 'string') return null
      const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
      return this.#statWwwTree(b.current.treeRoot, rel, `/www/.branches/${parts[0]}`)
    }
    return this.#statWwwTree(this.#wwwDefaultTreeRoot(), sub, '/www')
  }

  #readdirWww(sub: string): ChronologFsDirEntry[] | null {
    if (sub === '/.branches' || sub.startsWith('/.branches/')) {
      const rest = sub.slice('/.branches'.length) || '/'
      const pub = this.#wwwBranches()
      const branches: unknown[] = pub && Array.isArray(pub.branches) ? (pub.branches as unknown[]) : []
      if (rest === '/') {
        return branches
          .filter((b): b is Record<string, JsonValue> => isRecord(b) && typeof b.name === 'string')
          .map(b => ({ name: b.name as string, kind: 'dir' as const, ino: stableIno('/www/.branches/' + (b.name as string)) }))
          .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
      }
      const parts = rest.slice(1).split('/')
      const b: unknown = branches.find(x => isRecord(x) && x.name === parts[0])
      if (!isRecord(b) || !isRecord(b.current) || typeof b.current.treeRoot !== 'string') return null
      const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
      return this.#readdirWwwTree(b.current.treeRoot, rel, `/www/.branches/${parts[0]}`)
    }
    const extra: ChronologFsDirEntry[] = sub === '/'
      ? [{ name: '.branches', kind: 'dir', ino: stableIno('/www/.branches') }, { name: '.meta.json', kind: 'file', ino: stableIno('/www/.meta.json') }]
      : []
    return this.#readdirWwwTree(this.#wwwDefaultTreeRoot(), sub, '/www', extra)
  }

  // ---- /proc (proc-tree & OS processes) ---------------------------------------------------------

  #allProcs(): Map<string, { topic: string; proc: Record<string, JsonValue> }> {
    const out = new Map<string, { topic: string; proc: Record<string, JsonValue> }>()
    const topics = this.#listTopics().filter(t => t === 'proc-tree' || t === 'procs' || t.startsWith('proc-tree/'))
    for (const topic of topics) {
      const state = this.#askValue(topic, null)
      const procs = isRecord(state) && isRecord(state.procs) ? state.procs : null
      if (!procs) continue
      for (const [pid, val] of Object.entries(procs)) {
        if (isRecord(val)) out.set(pid, { topic, proc: val })
      }
    }
    return out
  }

  #statProc(sub: string): ChronologFsStat | null {
    if (sub === '/') return { kind: 'dir', ino: stableIno('/proc'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub === '/self') return { kind: 'dir', ino: stableIno('/proc/self'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub === '/self/info.json') {
      const info = { osTopic: this.#host.osTopic ?? null, sourceTopic: this.#resolveSourceTopic(), dbTopics: this.#listDbTopics(), timeMs: this.#host.timeMs }
      const bytes = utf8(JSON.stringify(info, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/proc/self/info.json'), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    const segs = sub.slice(1).split('/')
    const pid = segs[0]!
    const entry = this.#allProcs().get(pid)
    if (!entry) return null
    if (segs.length === 1) return { kind: 'dir', ino: stableIno('/proc/' + pid), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (segs.length !== 2) return null
    const file = segs[1]!
    if (file === 'status.json') {
      const bytes = utf8(JSON.stringify({ topic: entry.topic, ...entry.proc }, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/proc' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (file === 'cmdline') {
      const args = Array.isArray(entry.proc.args)
        ? entry.proc.args.map(String).join(' ')
        : (typeof entry.proc.command === 'string' ? entry.proc.command : '')
      const bytes = utf8(args + '\n')
      return { kind: 'file', ino: stableIno('/proc' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (file === 'stdout') {
      const stdout = typeof entry.proc.stdout === 'string' ? entry.proc.stdout : ''
      const bytes = utf8(stdout)
      return { kind: 'file', ino: stableIno('/proc' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    return null
  }

  #readdirProc(sub: string): ChronologFsDirEntry[] | null {
    if (sub === '/') {
      const entries: ChronologFsDirEntry[] = [{ name: 'self', kind: 'dir', ino: stableIno('/proc/self') }]
      for (const pid of [...this.#allProcs().keys()].sort()) {
        entries.push({ name: pid, kind: 'dir', ino: stableIno('/proc/' + pid) })
      }
      return entries
    }
    if (sub === '/self') return [{ name: 'info.json', kind: 'file', ino: stableIno('/proc/self/info.json') }]
    const segs = sub.slice(1).split('/')
    if (segs.length === 1 && this.#allProcs().has(segs[0]!)) {
      const pid = segs[0]!
      return [
        { name: 'cmdline', kind: 'file', ino: stableIno(`/proc/${pid}/cmdline`) },
        { name: 'status.json', kind: 'file', ino: stableIno(`/proc/${pid}/status.json`) },
        { name: 'stdout', kind: 'file', ino: stableIno(`/proc/${pid}/stdout`) },
      ]
    }
    return null
  }

  // ---- /sys (Plan 9 topic & CAS introspection + control) ----------------------------------------

  #statSys(sub: string): ChronologFsStat | null {
    if (sub === '/') return { kind: 'dir', ino: stableIno('/sys'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub === '/log') return { kind: 'dir', ino: stableIno('/sys/log'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub === '/log/topics.json') {
      const bytes = utf8(JSON.stringify(this.#listTopics(), null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/sys/log/topics.json'), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (sub === '/cas') return { kind: 'dir', ino: stableIno('/sys/cas'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub.startsWith('/cas/')) {
      const raw = sub.slice('/cas/'.length)
      if (raw.includes('/')) return null
      const hash = raw.startsWith('sha256-') ? raw.slice('sha256-'.length) : raw
      if (!HEX64_RE.test(hash) || !this.#host.isAdmittedCas(hash)) return null
      const reader = openBlobDagSync(this.#host.cas, hash, this.#host.partition, missingInTree(hash))
      return { kind: 'file', ino: stableIno('/sys/cas/' + hash), size: reader.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, reader }
    }
    if (sub === '/topics') return { kind: 'dir', ino: stableIno('/sys/topics'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub.startsWith('/topics/')) {
      return this.#statSysTopic(sub.slice('/topics/'.length))
    }
    return null
  }

  #statSysTopic(rest: string): ChronologFsStat | null {
    const topics = this.#listTopics()
    // Shorthand: `/sys/topics/<topic>.json` for top-level or nested topic
    if (rest.endsWith('.json') && !rest.endsWith('/state.json')) {
      const topic = rest.slice(0, -'.json'.length)
      if (topics.includes(topic) || (this.#host.queriesLog && topics.length === 0)) {
        const val = this.#askValue(topic, null)
        if (val !== null || topics.includes(topic)) {
          const bytes = utf8(JSON.stringify(val, null, 2) + '\n')
          return { kind: 'file', ino: stableIno('/sys/topics/' + rest), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
        }
      }
    }
    if (rest.endsWith('/state.json')) {
      const topic = rest.slice(0, -'/state.json'.length)
      if (topics.includes(topic) || (this.#host.queriesLog && topics.length === 0)) {
        const val = this.#askValue(topic, null)
        if (val !== null || topics.includes(topic)) {
          const bytes = utf8(JSON.stringify(val, null, 2) + '\n')
          return { kind: 'file', ino: stableIno('/sys/topics/' + rest), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
        }
      }
      return null
    }
    if (rest.endsWith('/ctl')) {
      const topic = rest.slice(0, -'/ctl'.length)
      if (!topic) return null
      if (topics.includes(topic) || this.#host.canWrite(topic)) {
        return { kind: 'file', ino: stableIno('/sys/topics/' + rest), size: 0, mode: 0o222, updatedAtMs: this.#host.timeMs, readOnly: !this.#host.canWrite(topic), bytes: new Uint8Array(0), control: { kind: 'topic_ctl', topic } }
      }
      return null
    }
    // Directory for an exact topic or prefix of nested topics (e.g. `os` for `os/desktop`)
    if (topics.includes(rest) || topics.some(t => t.startsWith(rest + '/'))) {
      return { kind: 'dir', ino: stableIno('/sys/topics/' + rest), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    }
    return null
  }

  #readdirSys(sub: string): ChronologFsDirEntry[] | null {
    if (sub === '/') {
      return [
        { name: 'cas', kind: 'dir', ino: stableIno('/sys/cas') },
        { name: 'log', kind: 'dir', ino: stableIno('/sys/log') },
        { name: 'topics', kind: 'dir', ino: stableIno('/sys/topics') },
      ]
    }
    if (sub === '/log') return [{ name: 'topics.json', kind: 'file', ino: stableIno('/sys/log/topics.json') }]
    if (sub === '/cas') return []
    if (sub === '/topics' || sub.startsWith('/topics/')) {
      const prefix = sub === '/topics' ? '' : sub.slice('/topics/'.length)
      const topics = this.#listTopics()
      const map = new Map<string, 'file' | 'dir'>()
      if (prefix !== '' && topics.includes(prefix)) {
        map.set('ctl', 'file')
        map.set('state.json', 'file')
      }
      const matchPrefix = prefix === '' ? '' : prefix + '/'
      for (const t of topics) {
        if (!t.startsWith(matchPrefix)) continue
        const tail = t.slice(matchPrefix.length)
        if (!tail) continue
        const slash = tail.indexOf('/')
        if (slash < 0) {
          map.set(tail, 'dir')
          map.set(`${tail}.json`, 'file')
        } else {
          map.set(tail.slice(0, slash), 'dir')
        }
      }
      if (map.size === 0 && prefix !== '') return null
      return [...map.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([name, kind]) => ({ name, kind, ino: stableIno(sub + '/' + name) }))
    }
    return null
  }

  // ---- Unified Public Operations ----------------------------------------------------------------

  stat(rawPath: string): ChronologFsStat | null {
    const s = ChronologFs.split(rawPath)
    if (s === null) return null
    switch (s.ns) {
      case 'src': return this.#statSrc(s.sub)
      case 'db': return this.#statDb(s.sub)
      case 'www': return this.#statWww(s.sub)
      case 'proc': return this.#statProc(s.sub)
      case 'sys': return this.#statSys(s.sub)
    }
  }

  readdir(rawPath: string): ChronologFsDirEntry[] | null {
    const s = ChronologFs.split(rawPath)
    if (s === null) return null
    switch (s.ns) {
      case 'src': return this.#readdirSrc(s.sub)
      case 'db': return this.#readdirDb(s.sub)
      case 'www': return this.#readdirWww(s.sub)
      case 'proc': return this.#readdirProc(s.sub)
      case 'sys': return this.#readdirSys(s.sub)
    }
  }

  /** Write to a writable Chronolog virtual file (`/src/...`, `/db/.../exec`, `/sys/topics/.../ctl`). */
  writeFile(rawPath: string, bytes: Uint8Array, mode = 0o644): number {
    const s = ChronologFs.split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns === 'db' || s.ns === 'sys') {
      const control = this.stat(rawPath)?.control
      return control === undefined ? ERRNO_ROFS : this.sendControl(control, bytes)
    }
    return s.ns === 'src' ? this.#putSrc(s.sub, bytes.slice(), mode) : ERRNO_ROFS
  }

  #putSrc(sub: string, content: SrcOverlayFile['content'], mode: number): number {
    const base = this.#ensureSrcBase()
    if (base === null) return ERRNO_ROFS
    if (!this.#host.canWrite(base.topic)) return ERRNO_ACCES
    if (sub === '/' || sub === '/.meta.json' || sub === '/.branches' || sub.startsWith('/.branches/')) return ERRNO_ROFS
    const parentIdx = sub.lastIndexOf('/')
    const parentSub = parentIdx <= 0 ? '/' : sub.slice(0, parentIdx)
    const pst = this.#statSrc(parentSub)
    if (pst === null) return ERRNO_NOENT
    if (pst.kind !== 'dir') return ERRNO_NOTDIR
    const existing = this.#statSrc(sub)
    if (existing?.kind === 'dir') return ERRNO_ISDIR
    this.#srcDeleted.delete(sub)
    this.#srcOverlay.set(sub, { content, mode: mode & 0o111 ? 0o755 : 0o644, updatedAtMs: this.#host.timeMs })
    return ERRNO_SUCCESS
  }

  /** Stage the commands `bytes` holds, which are text: all of them, or none. */
  sendControl(control: ControlFile, bytes: Uint8Array, ended = false): number {
    if (!this.#host.canWrite(control.topic)) return ERRNO_ACCES
    let text: string
    try { text = decodeUtf8(bytes).trim() } catch (error) {
      if (error instanceof CanonicalError) return ERRNO_INVAL
      throw error
    }
    if (!text) return ERRNO_SUCCESS
    if (control.kind === 'db_exec') {
      let statements: JsonValue[]
      if (text.startsWith('{')) {
        let parsed: unknown
        try { parsed = JSON.parse(text) } catch { return ERRNO_INVAL }
        if (!isRecord(parsed)) return ERRNO_INVAL
        if (Array.isArray(parsed.statements)) statements = parsed.statements as JsonValue[]
        else if (typeof parsed.sql === 'string') statements = [{ sql: parsed.sql, params: Array.isArray(parsed.params) ? (parsed.params as JsonValue[]) : [] }]
        else return ERRNO_INVAL
      } else {
        statements = splitSqlStatements(text).map(sql => ({ sql, params: [] }))
      }
      if (statements.length === 0) return ERRNO_SUCCESS
      return this.#send(control, [{ command: 'exec', arguments: { statements } }], ended)
    }
    // topic_ctl: newline-delimited JSON `{ "command": "...", "arguments": ... }`
    const commands: TopicWrite[] = []
    for (const line of text.split('\n')) {
      const trimmed = line.trim()
      if (!trimmed) continue
      let parsed: unknown
      try { parsed = JSON.parse(trimmed) } catch { return ERRNO_INVAL }
      if (!isRecord(parsed) || typeof parsed.command !== 'string' || !parsed.command) return ERRNO_INVAL
      commands.push({ command: parsed.command, arguments: parsed.arguments ?? {} })
    }
    return this.#send(control, commands, ended)
  }

  #send(control: ControlFile, commands: readonly TopicWrite[], ended: boolean): number {
    // A command no log can record is none
    try { canonicalJson(commands as unknown as JsonValue, COMMAND_LIMITS) } catch (error) {
      if (error instanceof ProtocolError) return ERRNO_INVAL
      throw error
    }
    const rc = this.#host.stageWrites(control.topic, commands, ended)
    if (rc === ERRNO_SUCCESS && control.kind === 'db_exec') this.#dbWritten.add(control.topic)
    return rc
  }

  mkdir(rawPath: string): number {
    const s = ChronologFs.split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns !== 'src') return ERRNO_ROFS
    const base = this.#ensureSrcBase()
    if (base === null) return ERRNO_ROFS
    if (!this.#host.canWrite(base.topic)) return ERRNO_ACCES
    if (s.sub === '/' || s.sub === '/.meta.json' || s.sub === '/.branches' || s.sub.startsWith('/.branches/')) return ERRNO_ROFS
    if (this.#statSrc(s.sub) !== null) return ERRNO_EXIST
    const parentIdx = s.sub.lastIndexOf('/')
    const parentSub = parentIdx <= 0 ? '/' : s.sub.slice(0, parentIdx)
    const pst = this.#statSrc(parentSub)
    if (pst === null) return ERRNO_NOENT
    if (pst.kind !== 'dir') return ERRNO_NOTDIR
    this.#srcDeleted.delete(s.sub)
    this.#srcDirs.add(s.sub)
    return ERRNO_SUCCESS
  }

  unlink(rawPath: string): number {
    const s = ChronologFs.split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns !== 'src') return ERRNO_ROFS
    const base = this.#ensureSrcBase()
    if (base === null) return ERRNO_ROFS
    if (!this.#host.canWrite(base.topic)) return ERRNO_ACCES
    if (s.sub === '/' || s.sub === '/.meta.json' || s.sub === '/.branches' || s.sub.startsWith('/.branches/')) return ERRNO_ROFS
    const st = this.#statSrc(s.sub)
    if (st === null) return ERRNO_NOENT
    if (st.kind === 'dir') return ERRNO_ISDIR
    this.#srcOverlay.delete(s.sub)
    this.#srcDeleted.add(s.sub)
    return ERRNO_SUCCESS
  }

  rmdir(rawPath: string): number {
    const s = ChronologFs.split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns !== 'src') return ERRNO_ROFS
    const base = this.#ensureSrcBase()
    if (base === null) return ERRNO_ROFS
    if (!this.#host.canWrite(base.topic)) return ERRNO_ACCES
    if (s.sub === '/' || s.sub === '/.branches' || s.sub.startsWith('/.branches/')) return ERRNO_ROFS
    const st = this.#statSrc(s.sub)
    if (st === null) return ERRNO_NOENT
    if (st.kind !== 'dir') return ERRNO_NOTDIR
    const kids = this.#readdirSrc(s.sub)
    if (kids !== null && kids.length > 0) return ERRNO_NOTEMPTY
    this.#srcDirs.delete(s.sub)
    this.#srcDeleted.add(s.sub)
    return ERRNO_SUCCESS
  }

  rename(rawFrom: string, rawTo: string): number {
    const a = ChronologFs.split(rawFrom), b = ChronologFs.split(rawTo)
    if (a === null || b === null || a.ns !== 'src' || b.ns !== 'src') return ERRNO_ROFS
    const st = this.#statSrc(a.sub)
    if (st === null) return ERRNO_NOENT
    if (a.sub === b.sub) return ERRNO_SUCCESS
    if (st.kind !== 'file') return ERRNO_ISDIR
    // A committed file moves by reference
    const written = this.#srcOverlay.get(a.sub), hit = written === undefined ? this.#lookupInSourceTree(this.#ensureSrcBase()!.treeRef, a.sub) : null
    const content = written?.content ?? (hit?.kind === 'file' ? hit.entry : undefined)
    if (content === undefined) return ERRNO_ROFS
    const rc = this.#putSrc(b.sub, content, st.mode)
    if (rc !== ERRNO_SUCCESS) return rc
    return this.unlink(rawFrom)
  }

  /**
   * Flush any `/src` edits into a deterministic Git commit + `chronolog-source-tree/v1` tree
   * staged as `source.push`, appending newly written blobs & tree nodes to `blobs` for CAS storage.
   * Unchanged files reuse their existing CAS refs & Git SHA-1s with zero re-hashing or copying!
   */
  flushWrites(blobs: StagedContent[]): void {
    if (this.#srcOverlay.size === 0 && this.#srcDeleted.size === 0) return
    const base = this.#ensureSrcBase()
    if (base === null || !this.#host.canWrite(base.topic)) return

    // Build merged file map (relative path without leading `/`) -> { mode, sha, ref, bytes }
    type FileRec = { mode: string; sha: string; ref: JsonValue; bytes: number }
    const merged = new Map<string, FileRec>()

    const walkBase = (treeRef: JsonValue | null, prefix: string): void => {
      if (treeRef === null) return
      for (const e of this.#readSourceTreeNode(treeRef)) {
        const sub = prefix ? `${prefix}/${e.name}` : `/${e.name}`
        if (this.#srcDeleted.has(sub) && !this.#srcOverlay.has(sub) && !this.#srcDirs.has(sub)) continue
        if (e.mode === '40000' || e.mode === '040000') {
          walkBase(e.ref, sub)
        } else {
          merged.set(sub.slice(1), { mode: e.mode, sha: e.sha, ref: e.ref, bytes: e.bytes })
        }
      }
    }
    walkBase(base.treeRef, '')

    const isPrivate = this.#host.isPrivate === true || this.#host.partition !== 'public'
    const pendingBlobs: Uint8Array[] = []
    const storeBlob = (bytes: Uint8Array, mediaType: string): { ref: JsonValue; hash: string } => {
      if (isPrivate) {
        const sealed = this.#askValue('$content', { action: 'seal', base64: bytesToBase64(bytes), mediaType })
        if (isPrivateContentRef(sealed)) {
          return { ref: sealed, hash: sealed.id }
        }
        const hash = computeBlobDagHash(bytes)
        pendingBlobs.push(bytes)
        return {
          hash,
          ref: {
            profile: 'chronolog-blob-v2',
            visibility: 'private',
            hash,
            bytes: bytes.byteLength,
            mediaType,
          },
        }
      }
      const hash = computeBlobDagHash(bytes)
      pendingBlobs.push(bytes)
      return {
        hash,
        ref: {
          profile: 'chronolog-blob-v2',
          visibility: 'public',
          hash,
          bytes: bytes.byteLength,
          mediaType,
        },
      }
    }

    for (const [sub, ov] of this.#srcOverlay) {
      const mode = (ov.mode & 0o111) ? '100755' : '100644'
      const { content } = ov
      merged.set(sub.slice(1), content instanceof Uint8Array
        ? { mode, sha: gitObjectSha('blob', content), ref: storeBlob(content, 'application/octet-stream').ref, bytes: content.byteLength }
        : { mode, sha: content.sha, ref: content.ref, bytes: content.bytes })
    }

    // Build nested directory tree structure bottom-up
    interface DirNode {
      files: Map<string, FileRec>
      dirs: Map<string, DirNode>
    }
    const root: DirNode = { files: new Map(), dirs: new Map() }
    for (const [rel, rec] of merged) {
      const parts = rel.split('/')
      let cur = root
      for (let i = 0; i < parts.length - 1; i++) {
        const seg = parts[i]!
        let next = cur.dirs.get(seg)
        if (!next) { next = { files: new Map(), dirs: new Map() }; cur.dirs.set(seg, next) }
        cur = next
      }
      cur.files.set(parts[parts.length - 1]!, rec)
    }

    let totalFiles = 0
    let totalBytes = 0
    const buildTree = (node: DirNode): { sha: string; hash: string; bytes: number; ref: JsonValue } => {
      const rawEntries: { name: string; mode: string; sha: string; ref: JsonValue }[] = []
      for (const [name, rec] of node.files) {
        totalFiles++
        totalBytes += rec.bytes
        rawEntries.push({ name, mode: rec.mode, sha: rec.sha, ref: rec.ref })
      }
      for (const [name, sub] of node.dirs) {
        const child = buildTree(sub)
        rawEntries.push({ name, mode: '040000', sha: child.sha, ref: child.ref })
      }
      rawEntries.sort((a, b) => {
        const ka = gitTreeSortKey(a.name, a.mode), kb = gitTreeSortKey(b.name, b.mode)
        return ka < kb ? -1 : ka > kb ? 1 : 0
      })
      const treeSha = gitObjectSha('tree', encodeGitTree(rawEntries))
      const treeJson = utf8(JSON.stringify({
        format: SOURCE_TREE_FORMAT,
        entries: rawEntries.map(e => [e.name, e.mode, e.sha, e.ref]),
      }))
      const stored = storeBlob(treeJson, SOURCE_TREE_MEDIA_TYPE)
      return { sha: treeSha, hash: stored.hash, bytes: treeJson.byteLength, ref: stored.ref }
    }

    const built = buildTree(root)
    if (base.treeHash !== null && built.hash === base.treeHash) {
      this.#srcOverlay.clear()
      this.#srcDirs.clear()
      this.#srcDeleted.clear()
      return
    }
    blobs.push(...pendingBlobs)
    const sec = Math.max(0, Math.floor(this.#host.timeMs / 1000))
    const lines = [`tree ${built.sha}`]
    if (base.head !== null) lines.push(`parent ${base.head}`)
    lines.push(`author Chronolog OS <os@chronolog.local> ${sec} +0000`)
    lines.push(`committer Chronolog OS <os@chronolog.local> ${sec} +0000`)
    lines.push('')
    lines.push('Update /src')
    const commitRaw = utf8(lines.join('\n') + '\n')
    const commitSha = gitObjectSha('commit', commitRaw)

    this.#host.stageWrites(base.topic, [{ command: 'push', arguments: {
      ref: `refs/heads/${base.branch}`,
      expectedOldSha: base.head,
      newSha: commitSha,
      commits: [{
        sha: commitSha,
        raw: bytesToBase64(commitRaw),
        treeRef: built.ref,
        treeHash: built.hash,
        files: totalFiles,
        bytes: totalBytes,
      }],
    } }], true)
    this.#srcOverlay.clear()
    this.#srcDirs.clear()
    this.#srcDeleted.clear()
  }
}
