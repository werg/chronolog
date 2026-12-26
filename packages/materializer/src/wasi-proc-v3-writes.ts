/** What a run's staged drive commands leave at a path, by content: the counterpart of `describeWasiProcV3Reads`. */
import { base64ToBytes, decodeUtf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import {
  casRef, contentListText, MerklePageFile, openBlobDagSync, parseCasRef, readBlobDag, type CasPartition, type ContentAddressedStore, type MerklePageSize,
} from '@chronolog/records'
import type { DeriveReadEntry } from './derive-bridge.js'
import { MissingContentNodesError, MissingDependencyError } from './sandbox-errors.js'
import { deriveReadEntry, type WasiProcV3Output } from './wasi-proc-v3.js'
import { DRIVE_FILE_LIST_FORMAT, DRIVE_PATH_LIST_FORMAT, getCommittedVfsEntry, loadWasiFault, movedPath, wasiDriveRoot, type VfsEntry } from './wasi-proc-v3-vfs.js'

type Commands = WasiProcV3Output['commands']
type FileRow = readonly [path: string, ref: string, size: number, ...rest: unknown[]]
/** One command with its lists read: what stands at `path` once it applied, or `path` itself where that is what stood at another path before. */
type Step = (path: string) => Standing | { readonly base64: string } | { readonly from: string } | null

type Standing = { readonly entry: DeriveReadEntry | null }
const GONE: Standing = { entry: null }
const DIR = { entry: { kind: 'dir', contentRef: null, size: 0 } as const }
const fileOf = (contentRef: string, size: number): Standing => ({ entry: { kind: 'file', contentRef, size } })
const below = (path: string, dir: string): boolean => path === dir || path.startsWith(dir === '/' ? '/' : dir + '/')
const invalid = (what: string): Error => Object.assign(new Error(`WASI_PROC_V3_WRITES_INVALID:${what}`), { code: 'WASI_PROC_V3_WRITES_INVALID' })

/**
 * What stands at each of `paths` (as the drive names them, without `/mnt`) once the drive of `context`
 * has taken the commands of `output`, as a later run's read set reports it. Null: nothing. A path that
 * the run left alone is as it was. The commands are taken as applied: whether a drive refuses them
 * (a lock, a conflict) is for its fold to say.
 */
export async function describeWasiProcV3Writes(
  cas: ContentAddressedStore, partition: CasPartition | 'any', context: JsonValue, output: Pick<WasiProcV3Output, 'commands'>, paths: Iterable<string>,
): Promise<Readonly<Record<string, DeriveReadEntry | null>>> {
  const treeRoot = wasiDriveRoot(context), hydrated = new Set<string>()
  const onMissing = (hash: string): never => { throw new MissingDependencyError(hash, 'cas') }
  const blob = async (hash: string): Promise<Uint8Array> => {
    const bytes = await readBlobDag(cas, hash, partition)
    if (bytes === null) throw new MissingContentNodesError(hash)
    return bytes
  }
  /** `read()`, with what it misses loaded until it misses nothing. */
  const loading = async <T>(read: () => T): Promise<T> => {
    for (;;) {
      try { return read() } catch (error) {
        if (!(error instanceof MissingDependencyError)) throw error
        if (!await loadWasiFault(cas, error, partition, hydrated)) throw new MissingContentNodesError(error.hash)
      }
    }
  }
  const committed = (path: string): Promise<VfsEntry | null> =>
    treeRoot === null ? Promise.resolve(null) : loading(() => getCommittedVfsEntry(cas, treeRoot, path, partition, onMissing))
  const pages = (dbRoot: string | null, store: ContentAddressedStore, pageSize?: MerklePageSize) =>
    new MerklePageFile({ dbRoot, cas: store, partition: 'public', allowedReadPartitions: ['public', 'private'], onMissingCas: onMissing, ...(pageSize === undefined ? {} : { pageSize }) })

  const steps: Step[] = []
  for (const command of output.commands) steps.push(await stepOf(command, blob, async hash => {
    const node = await cas.get(hash, partition)
    if (node === null) throw new MissingContentNodesError(hash)
    return node
  }, (hash, paged) => loading(() => (paged ? pages(hash, cas) : openBlobDagSync(cas, hash, partition, onMissing)).byteLength)))

  /** What stood at `path` before the step `count`: the last step before it that says something decides. */
  const at = async (path: string, count: number): Promise<Standing & { readonly pageSize?: number | undefined }> => {
    for (let i = count - 1; i >= 0; i--) {
      const said = steps[i]!(path)
      if (said === null) continue
      if ('from' in said) { path = said.from; continue }
      if ('entry' in said) return said
      // Written bytes go into pages of the size the file had
      const { pageSize = 4096 } = await at(path, i)
      const bytes = base64ToBytes(said.base64), file = pages(null, cas.createOverlay({ readThrough: true }), pageSize as MerklePageSize)
      if (bytes.length > 0) file.writeFrom(0, bytes)
      const root = file.commit()
      return { entry: { kind: 'file', contentRef: casRef(root), size: bytes.length }, pageSize }
    }
    const entry = await committed(path)
    return { entry: entry === null && path === '/' ? DIR.entry : deriveReadEntry(entry), pageSize: entry?.pageSize }
  }
  const found: Record<string, DeriveReadEntry | null> = {}
  for (const path of paths) found[path] = (await at(path, steps.length)).entry
  return found
}

async function stepOf(
  { command, arguments: args }: Commands[number], blob: (hash: string) => Promise<Uint8Array>,
  node: (hash: string) => Promise<{ readonly bytes: Uint8Array; readonly links: readonly string[] }>, sizeOf: (hash: string, paged: boolean) => Promise<number>,
): Promise<Step> {
  const text = (value: JsonValue | undefined, what: string): string => { if (typeof value !== 'string') throw invalid(`${command} ${what}`); return value }
  const list = async (ref: string, format: string, name: string): Promise<unknown[]> => {
    const value = JSON.parse(decodeUtf8(await blob(parseCasRef(ref)))) as Record<string, unknown>
    if (value.format !== format || !Array.isArray(value[name])) throw invalid(format)
    return value[name] as unknown[]
  }
  switch (command) {
    case 'writeFile': {
      const to = text(args.path, 'path')
      let made: ReturnType<Step>
      if (typeof args.base64 === 'string') made = { base64: args.base64 }
      else if (typeof args.pageRoot === 'string') made = fileOf(args.pageRoot, await sizeOf(parseCasRef(args.pageRoot), true))
      else {
        const ref = text(args.casRef, 'casRef')
        made = fileOf(ref, await sizeOf(parseCasRef(ref), false))
      }
      return path => path === to ? made : below(to, path) ? DIR : null
    }
    case 'writeTree': {
      const dir = text(args.path, 'path'), base = dir === '/' ? '/' : dir + '/'
      const rows = await list(text(contentListText(await node(parseCasRef(text(args.tree, 'tree')))) as JsonValue, 'tree'), DRIVE_FILE_LIST_FORMAT, 'files') as FileRow[]
      const files = new Map(rows.map(([path, ref, size]) => [base + path, fileOf(ref, size)])), dirs = new Set<string>()
      for (const path of files.keys()) for (let end = path.lastIndexOf('/'); end > 0 && !dirs.has(path.slice(0, end)); end = path.lastIndexOf('/', end - 1)) dirs.add(path.slice(0, end))
      return path => files.get(path) ?? (path === '/' || dirs.has(path) ? DIR : null)
    }
    case 'mkdir': {
      const to = text(args.path, 'path')
      return path => below(to, path) ? DIR : null
    }
    case 'symlink': {
      const to = text(args.path, 'path'), link: Standing = { entry: { kind: 'symlink', contentRef: null, size: 0, target: text(args.target, 'target') } }
      return path => path === to ? link : below(to, path) ? DIR : null
    }
    case 'delete': {
      const dir = text(args.path, 'path')
      if (args.paths === undefined) return path => below(path, dir) ? GONE : null
      const gone = (await list(text(args.paths, 'paths'), DRIVE_PATH_LIST_FORMAT, 'paths')).map(path => `${dir === '/' ? '' : dir}/${String(path)}`)
      return path => gone.some(top => below(path, top)) ? GONE : null
    }
    case 'move': {
      const from = text(args.from, 'from'), to = text(args.to, 'to')
      return path => {
        const before = movedPath(path, to, from)
        return before !== null ? { from: before } : below(to, path) ? DIR : below(path, from) ? GONE : null
      }
    }
    // Modes and times are no part of what a read set reports
    case 'chmod':
    case 'utimes': return () => null
    default: throw invalid(command)
  }
}
