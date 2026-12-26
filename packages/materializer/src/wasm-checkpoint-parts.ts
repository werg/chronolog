/** What a device needs to go on from a process's checkpoint, for whoever fetches it ahead (docs/LAZY_MEMORY.md). */
import { decodeUtf8 } from '@chronolog/canonical'
import { tryParseCasRef } from '@chronolog/records'
import { replayBase } from './wasm-replay-checkpoint.js'

export const WASM_MERKLE_CHECKPOINT_FORMAT = 'chronolog-wasm-merkle-checkpoint/v6' as const
/** A process of a job, saved by itself: the job's checkpoint links it. */
export const WASM_PROCESS_FORMAT = 'chronolog-wasm-process/v2' as const

interface Node { readonly bytes: Uint8Array; readonly links: readonly string[] }
export interface CheckpointParts {
  /** What is read whole: the frames of its processes, their libraries, the host's state, and `/tmp`. */
  readonly whole: readonly string[]
  /** The programs that its processes run, but for the job's own and those that the device has or makes (`StoredProcess.of`). */
  readonly programs: readonly string[]
  /** The memory of each process, which is read a page at a time; the largest first. */
  readonly memories: readonly { readonly root: string; readonly bytes: number }[]
}
/** A header is no larger (`putCheckpoint` moves the host's state out of it before), nor is what names a process's image. */
const MOST_HEADER_BYTES = 1024 * 1024

function parsed(node: Node | null): Readonly<Record<string, unknown>> {
  if (node === null || node.bytes[0] !== 0x7b || node.bytes.byteLength > MOST_HEADER_BYTES) return {}
  try { return JSON.parse(decodeUtf8(node.bytes)) as Record<string, unknown> } catch { return {} }
}

/** The parts of the checkpoint `root`. `read` gives nodes by their hashes, those that the device lacks fetched in one go. */
export async function wasmCheckpointParts(root: string, read: (hashes: readonly string[]) => Promise<readonly (Node | null)[]>): Promise<CheckpointParts> {
  let [node = null] = await read([root])
  // One that saved no memory: what is read is in the saved one it names
  const saved = node === null ? undefined : replayBase(node)
  if (saved !== undefined) [node = null] = await read([saved])
  const header = parsed(node), hashOf = (ref: unknown): readonly string[] => { const hash = typeof ref === 'string' ? tryParseCasRef(ref) : null; return hash === null ? [] : [hash] }
  if (node === null || header.format !== WASM_MERKLE_CHECKPOINT_FORMAT) return { whole: [], programs: [], memories: [] }
  const whole = [header.wasiStateRoot, header.tmpRoot].flatMap(hashOf)
  const images = header.memoryRoot !== undefined ? [header]
    : (await read(node.links.filter(link => !whole.includes(link)))).map(parsed).filter(({ format }) => format === WASM_PROCESS_FORMAT)
  return {
    whole: [...new Set([...images.flatMap(image => [image.stackRoot, image.linkRoot, ...(Array.isArray(image.threads) ? image.threads as { readonly stackRoot?: unknown }[] : []).map(thread => thread.stackRoot)].flatMap(hashOf)), ...whole])],
    programs: [...new Set(images.flatMap(image => image.of === undefined ? hashOf(image.program) : []))],
    memories: [...new Map(images.flatMap(({ memoryRoot, memoryBytes: bytes }) => typeof bytes !== 'number' || !Number.isSafeInteger(bytes) || bytes < 0 ? []
      : hashOf(memoryRoot).map(root => [root, { root, bytes }] as const))).values()].sort((a, b) => b.bytes - a.bytes),
  }
}
