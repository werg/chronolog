import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { instrumentWasmModule } from '../../../packages/materializer/src/wasm-instrumentation.ts'
export const OUT = process.env['OUT'] ?? 'out'
export const bytesOf = (name: string, profile = 'release'): Uint8Array<ArrayBuffer> => new Uint8Array(readFileSync(join(OUT, `${name}.${profile}.wasm`)))
/** The same module as Chronolog's sandbox would run it: counted instructions, bounded depth and memory. */
export const metered = (bytes: Uint8Array): Uint8Array<ArrayBuffer> => instrumentWasmModule(bytes, { memoryMaxBytes: 64 << 20, fixedMemories: true, forbidFloats: true, allowProcImports: true }).bytes
const load = (name: string, meter: boolean): WebAssembly.Module => new WebAssembly.Module(meter ? metered(bytesOf(name)) : bytesOf(name))
export const set = (meter: boolean) => ({ root: load('root', meter), door: load('door', meter), work: load('work', meter) })
export const modules = set(false)
