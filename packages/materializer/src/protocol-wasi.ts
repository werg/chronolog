import { compileWasm, instantiateWasmAsync } from '@chronolog/canonical'
import { immutableProtocolEngineManifest, protocolEngineId, qualifyProtocolEngineArtifact, decodeProtocolStep, encodeProtocolStep, PROTOCOL_ENGINE_MAX_BYTES,
  type ProtocolStepEngine, type ProtocolStepInput, type ProtocolStepOutput, type ProtocolEngineFactory, type ProtocolEngineManifest, type ProtocolEngineProfile } from './protocol-engine.js'

export const PROTOCOL_WASI_TARGET = 'wasm32-wasip1-step'
interface StepExports extends WebAssembly.Exports {
  readonly memory: WebAssembly.Memory
  readonly chronolog_init: (profile: number) => number
  readonly chronolog_input: (length: number) => number
  readonly chronolog_step: () => number
  readonly chronolog_output: () => number
  readonly chronolog_output_len: () => number
}
const MAX_MEMORY = 256 * 1024 * 1024

/** Synchronous reactor: no stdin, worker blocking, saved JS stack or asynchronous WASM imports. */
class WasiProtocolStep implements ProtocolStepEngine {
  #exports!: StepExports
  #closed = false
  #stderr = ''
  private constructor() {}
  static async open(module: WebAssembly.Module, profile: ProtocolEngineProfile): Promise<WasiProtocolStep> {
    const host = new WasiProtocolStep()
    const wasi = {
      environ_sizes_get: (count: number, bytes: number) => { host.#u32(count, 0); host.#u32(bytes, 0); return 0 },
      environ_get: () => 0,
      random_get: (pointer: number, length: number) => {
        const view = host.#bytes(pointer, length)
        for (let offset = 0; offset < length; offset += 65_536) globalThis.crypto.getRandomValues(view.subarray(offset, Math.min(length, offset + 65_536)))
        return 0
      },
      fd_write: (fd: number, iov: number, count: number, result: number) => {
        if (fd !== 2 || count < 0 || count > 1024) return 8
        let total = 0
        for (let index = 0; index < count; index++) {
          const pointer = host.#u32(iov + index * 8), length = host.#u32(iov + index * 8 + 4)
          if (length + total > PROTOCOL_ENGINE_MAX_BYTES) throw new Error('PROTOCOL_WASI_OUTPUT_LIMIT')
          host.#stderr = (host.#stderr + new TextDecoder().decode(host.#bytes(pointer, length))).slice(-4096); total += length
        }
        host.#u32(result, total); return 0
      },
      proc_exit: (code: number) => { throw new Error('PROTOCOL_WASI_EXIT:' + code + ':' + host.#stderr) },
    }
    const allowed = new Set(Object.keys(wasi))
    for (const entry of WebAssembly.Module.imports(module)) if (entry.module !== 'wasi_snapshot_preview1' || entry.kind !== 'function' || !allowed.has(entry.name)) throw new Error('PROTOCOL_WASI_IMPORT')
    const instance = await instantiateWasmAsync(module, { wasi_snapshot_preview1: wasi })
    host.#exports = instance.exports as StepExports
    for (const key of ['chronolog_init', 'chronolog_input', 'chronolog_step', 'chronolog_output', 'chronolog_output_len']) {
      if (typeof host.#exports[key] !== 'function') throw new Error('PROTOCOL_WASI_ABI')
    }
    if (!(host.#exports.memory instanceof WebAssembly.Memory) || host.#exports.chronolog_init(profile === 'raft-cft' ? 0 : 1) !== 1) throw new Error('PROTOCOL_WASI_ABI')
    return host
  }
  #bytes(pointer: number, length: number): Uint8Array<ArrayBuffer> {
    const memory = this.#exports.memory.buffer
    if (memory.byteLength > MAX_MEMORY || !Number.isInteger(pointer) || !Number.isInteger(length) || pointer < 0 || length < 0 || pointer + length > memory.byteLength) throw new Error('PROTOCOL_WASI_MEMORY')
    return new Uint8Array(memory, pointer, length)
  }
  #u32(pointer: number, value?: number): number {
    const bytes = this.#bytes(pointer, 4), view = new DataView(bytes.buffer, bytes.byteOffset, 4)
    if (value !== undefined) view.setUint32(0, value, true)
    return view.getUint32(0, true)
  }
  async step(input: ProtocolStepInput): Promise<ProtocolStepOutput> {
    if (this.#closed) throw new Error('PROTOCOL_ENGINE_CLOSED')
    try {
      const bytes = encodeProtocolStep(input), pointer = this.#exports.chronolog_input(bytes.length)
      if (pointer === 0) throw new Error('PROTOCOL_WASI_INPUT_LIMIT')
      this.#bytes(pointer, bytes.length).set(bytes)
      if (this.#exports.chronolog_step() !== 1) throw new Error('PROTOCOL_WASI_STEP_FAILED')
      const result = decodeProtocolStep(this.#bytes(this.#exports.chronolog_output(), this.#exports.chronolog_output_len()).slice())
      if (result.id !== input.id) throw new Error('PROTOCOL_ENGINE_RESPONSE_CONTEXT')
      return result
    } catch (error) { this.#closed = true; throw error }
  }
  close(): void { this.#closed = true }
}

/** The optional artifact is loaded and compiled only when this factory is explicitly requested. */
export async function createWasiProtocolEngine(options: { readonly bytes: Uint8Array; readonly manifest: ProtocolEngineManifest }): Promise<ProtocolEngineFactory> {
  const bytes = options.bytes.slice(), manifest = immutableProtocolEngineManifest(options.manifest)
  const artifact = qualifyProtocolEngineArtifact(manifest, PROTOCOL_WASI_TARGET, bytes)
  const module = await compileWasm(bytes, 'protocol-wasi')
  return Object.freeze({ manifest, artifact, id: protocolEngineId(manifest), open: () => WasiProtocolStep.open(module, manifest.profile) } satisfies ProtocolEngineFactory)
}
