/** Fetching ahead what a process of `wasi-proc-v3` needs for its first step (docs/LAZY_MEMORY.md#idle-prefetch). Loaded with the first process. */
import { continuationProgramRest, prefetchVfsDrive, readWasiProcV3Descriptor, replayBase, warmMerkleMemoryFromStream, warmWasiContinuationProgram, warmWasiContinuationProgramFromStream, wasiProcV3Packages } from '@chronolog/materializer/derivation-table'
import type { ContentAddressedStore } from '@chronolog/records'
import type { IdleFetch } from './idle-prefetch.js'
import type { LogServiceApi } from './log-service-runtime.js'

const CAS_REF_HEX = /^cas:sha256-([0-9a-f]{64})$/u

/** What a blob is asked for with, but for the log. */
export type BlobAsked = [hash: string, options?: Parameters<NonNullable<LogServiceApi['fetchBlob']>>[2]]

export interface ProcessPrefetchAccess {
  readonly host: LogServiceApi | null
  /** `host.fetchBlob`, for what may be asked for by name (`LogSession.#blobOf`). */
  blob(host: LogServiceApi, ...asked: BlobAsked): Promise<Response | null>
  readonly closed: boolean
  readonly sandbox: unknown
  readonly hostHolds: (hashes: readonly string[]) => void
  /** A program names this image (`DerivationTableOptions.imageNamed`). */
  readonly imageNamed: (hash: string) => Promise<void>
}

export class ProcessPrefetch {
  readonly #at: ProcessPrefetchAccess
  readonly #warmed = new Set<string>()

  constructor(access: ProcessPrefetchAccess) { this.#at = access }

  /** The descriptor, the program, the roots of its packages, and of a checkpoint, its memory and a drive what is named, all by their hashes. */
  async process(cas: ContentAddressedStore, { descriptor: h, checkpoint: ckptHash, ram: ramHash, drive: driveHash, driveDirs }: { readonly descriptor: string; readonly checkpoint: string | null; readonly ram: string | null; readonly drive: string | null; readonly driveDirs: readonly string[] }, fetch: IdleFetch): Promise<void> {
    if (await cas.get(h, 'public') === null) await fetch([h], { links: false })
    const desc = await readWasiProcV3Descriptor(cas, `cas:sha256-${h}`, 'public')
    const tasks: Promise<unknown>[] = []
    const progHash = CAS_REF_HEX.exec(desc.program)?.[1]
    if (progHash !== undefined) {
      tasks.push((async () => {
        if (await cas.get(progHash, 'public') === null) await fetch([progHash], { links: false })
        const host = this.#at.host
        const progNode = await cas.get(progHash, 'public')
        let streamed = false
        if (host?.fetchBlob !== undefined && progNode !== null && progNode.bytes[0] === 0x7b) {
          try {
            const rest = continuationProgramRest(progNode.bytes)
            if (rest !== undefined) {
              const wanted: string[] = []
              for (const hash of rest) if (await cas.get(hash, 'public') === null) wanted.push(hash)
              const restFetch = wanted.length > 0 ? fetch(wanted) : Promise.resolve()
              const [warm] = await Promise.all([
                warmWasiContinuationProgramFromStream(
                  cas,
                  desc.program,
                  (rootHash, opts) => this.#at.blob(host, rootHash, opts),
                  'public',
                ),
                restFetch,
              ])
              if (warm !== null) {
                streamed = true
                this.#warmed.add(desc.program)
                if (!this.#at.closed) {
                  const sb = this.#at.sandbox as { readonly useWasmContinuation?: (moduleHash: string, module: WebAssembly.Module) => void } | undefined
                  sb?.useWasmContinuation?.(warm.moduleHash, warm.module)
                }
              }
            }
          } catch {
            // Fall back to chunked CAS closure fetch below if streaming fails or is unavailable.
          }
        }
        if (!streamed) {
          await fetch([progHash])
          // Once the program binary is in CAS, pre-verify its SHA-256 and compile its
          // WebAssembly.Module on the reducer worker at background priority so the first
          // interactive quantum pays 0 ms cold-compile latency.
          if (!this.#at.closed) void this.#warm(cas, desc.program)
        }
      })())
    }
    if (desc.image !== undefined || desc.packages !== undefined) {
      tasks.push((async () => {
        const imgHash = desc.image === undefined ? undefined : CAS_REF_HEX.exec(desc.image)?.[1]
        if (imgHash !== undefined) await this.#at.imageNamed(imgHash)
        if (imgHash !== undefined && await cas.get(imgHash, 'public') === null) {
          await fetch([imgHash], { links: false })
        }
        const pkgs = await wasiProcV3Packages(cas, desc, 'public')
        const pkgRoots: string[] = []
        for (const ref of new Set(Object.values(pkgs))) {
          const ph = typeof ref === 'string' ? CAS_REF_HEX.exec(ref)?.[1] : undefined
          if (ph !== undefined && await cas.get(ph, 'public') === null) pkgRoots.push(ph)
        }
        if (pkgRoots.length > 0) await fetch(pkgRoots, { links: false })
      })())
    }
    if (ckptHash !== null) {
      tasks.push((async () => {
        let ckptNode = await cas.get(ckptHash, 'public')
        if (ckptNode === null) {
          await fetch([ckptHash], { links: false })
          ckptNode = await cas.get(ckptHash, 'public')
        }
        // One that saved no memory: what is read is in the saved one it names
        const saved = ckptNode === null ? undefined : replayBase(ckptNode)
        if (saved !== undefined) {
          if (await cas.get(saved, 'public') === null) await fetch([saved], { links: false })
          ckptNode = await cas.get(saved, 'public')
        }
        if (ckptNode === null || ckptNode.bytes.byteLength > 256 * 1024) return
        let parsed: {
          readonly memoryRoot?: unknown
          readonly memoryBytes?: unknown
          readonly stackRoot?: unknown
          readonly wasiStateRoot?: unknown
          readonly tmpRoot?: unknown
          readonly linkRoot?: unknown
        }
        try { parsed = JSON.parse(new TextDecoder().decode(ckptNode.bytes)) as typeof parsed }
        catch { return }
        const metaHashes: string[] = []
        for (const ref of [parsed.stackRoot, parsed.wasiStateRoot, parsed.tmpRoot, parsed.linkRoot]) {
          const mh = typeof ref === 'string' ? CAS_REF_HEX.exec(ref)?.[1] : undefined
          if (mh !== undefined && await cas.get(mh, 'public') === null) metaHashes.push(mh)
        }
        const memHash = typeof parsed.memoryRoot === 'string' ? CAS_REF_HEX.exec(parsed.memoryRoot)?.[1] : undefined
        const memBytes = typeof parsed.memoryBytes === 'number' && Number.isSafeInteger(parsed.memoryBytes) ? parsed.memoryBytes : 0
        const sub: Promise<unknown>[] = []
        if (metaHashes.length > 0) sub.push(fetch(metaHashes))
        if (memHash !== undefined && memBytes > 0 && memBytes <= 128 * 1024 * 1024 && await cas.get(memHash, 'public') === null) {
          sub.push((async () => {
            if (await this.streamMemory(cas, memHash, memBytes)) return
            await fetch([memHash], { closure: 'adaptive' })
          })())
        }
        if (sub.length > 0) await Promise.all(sub)
      })())
    } else if (ramHash !== null) {
      tasks.push((async () => {
        if (await cas.get(ramHash, 'public') === null) {
          if (await this.streamMemory(cas, ramHash)) return
          await fetch([ramHash], { closure: 'adaptive' })
        }
      })())
    }
    if (driveHash !== null) {
      tasks.push(prefetchVfsDrive(cas, driveHash, driveDirs, (hashes, opts) => fetch(hashes, opts), 'public'))
    }
    await Promise.all(tasks)
  }

  /** A process's memory in one stream, handed to the sandbox as it is. False if that isn't to be had. */
  async streamMemory(cas: ContentAddressedStore, rootHash: string, expectedBytes?: number): Promise<boolean> {
    const host = this.#at.host
    if (host?.fetchBlob === undefined) return false
    try {
      const warm = await warmMerkleMemoryFromStream(
        cas,
        rootHash,
        expectedBytes,
        (hash, opts) => this.#at.blob(host, hash, opts),
        'public',
        { onHostHolds: this.#at.hostHolds },
      )
      if (warm === null) return false
      if (!this.#at.closed) {
        const sb = this.#at.sandbox as {
          readonly useMerkleMemory?: (rootHash: string, bytes: Uint8Array, leafPages?: readonly (readonly [string, number])[]) => void
        } | undefined
        sb?.useMerkleMemory?.(warm.rootHash, warm.bytes, warm.leafPages)
      }
      return true
    } catch {
      return false
    }
  }

  /**
   * Best-effort off-thread verification (WebCrypto SHA-256) + `WebAssembly.compile` for a WASI
   * continuation program already in CAS, then broadcast the compiled `WebAssembly.Module` to
   * every reducer worker in the pool so no worker ever pays cold compile latency.
   */
  async #warm(cas: ContentAddressedStore, programRef: string): Promise<void> {
    if (this.#at.closed || this.#warmed.has(programRef)) return
    this.#warmed.add(programRef)
    try {
      const compiled = await warmWasiContinuationProgram(cas, programRef, 'public')
      if (compiled !== null && !this.#at.closed) {
        const sb = this.#at.sandbox as { readonly useWasmContinuation?: (moduleHash: string, module: WebAssembly.Module) => void } | undefined
        sb?.useWasmContinuation?.(compiled.moduleHash, compiled.module)
      }
    } catch {
      // Best-effort execution-cache warm; allow a later retry if aborted or still downloading.
      this.#warmed.delete(programRef)
    }
  }
}
