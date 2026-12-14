/**
 * Pinned zero-import wasm programs (`tools/lib/pinned-program-wasm.mjs`): the page-sequence replay
 * form and the standard proof verifiers. A program is known by its CAS ref; callers may pass its
 * bytes (checked against the ref) or a precompiled module, and otherwise the embedded copy is loaded
 * lazily. ABI: `input(len) -> ptr`, `run() -> 0 | 1`, `output_ptr()`, `output_len()`.
 */
import { base64ToBytes, compileWasm, instantiateWasmAsync } from '@chronolog/canonical'
import { casRef, computeCasHash } from '@chronolog/records'

export interface PinnedProgramOptions {
  /** The module's bytes (checked against the program's CAS ref); default: the embedded copy. */
  readonly wasm?: Uint8Array
  /** A precompiled module, for runtimes that refuse to compile wasm at run time (static Workers). */
  readonly module?: WebAssembly.Module
}

export interface PinnedProgram {
  /** Error code prefix (`PAGE_SEQUENCE_REPLAY`, `ATTEST_QUORUM`). */
  readonly code: string
  readonly casRef: string
  /** The embedded module, base64 (a dynamic import, so the bytes load only when the program runs). */
  readonly embedded: () => Promise<string>
}

interface ProgramExports {
  readonly memory: WebAssembly.Memory
  input(len: number): number
  run(): number
  output_ptr(): number
  output_len(): number
}

const embeddedModules = new Map<string, Promise<WebAssembly.Module>>()
const compiled = new WeakMap<Uint8Array, Promise<WebAssembly.Module>>()

function compilePinned(bytes: Uint8Array, program: PinnedProgram): Promise<WebAssembly.Module> {
  if (casRef(computeCasHash(bytes, [])) !== program.casRef) throw new Error(`${program.code}_PROGRAM_MISMATCH`)
  return compileWasm(Uint8Array.from(bytes), 'pinned-program')
}

async function moduleFor(program: PinnedProgram, options: PinnedProgramOptions): Promise<WebAssembly.Module> {
  if (options.module !== undefined) return options.module
  if (options.wasm !== undefined) {
    let m = compiled.get(options.wasm)
    if (m === undefined) {
      m = compilePinned(options.wasm, program)
      compiled.set(options.wasm, m)
    }
    return m
  }
  let m = embeddedModules.get(program.casRef)
  if (m === undefined) {
    m = program.embedded().then(b64 => compilePinned(base64ToBytes(b64), program))
    embeddedModules.set(program.casRef, m)
  }
  return m
}

/** Run a pinned program on `input` in a fresh instance: its output, or `<code>_REFUSED:<reason>` / `<code>_TRAP`. */
export async function runPinnedProgram(program: PinnedProgram, input: Uint8Array, options: PinnedProgramOptions = {}): Promise<Uint8Array> {
  const instance = await instantiateWasmAsync(await moduleFor(program, options), {})
  const x = instance.exports as unknown as ProgramExports
  let status: number
  let output: Uint8Array
  try {
    const at = x.input(input.length)
    new Uint8Array(x.memory.buffer, at, input.length).set(input)
    status = x.run()
    output = new Uint8Array(x.memory.buffer, x.output_ptr(), x.output_len()).slice()
  } catch (error) {
    if (error instanceof WebAssembly.RuntimeError || error instanceof RangeError) throw new Error(`${program.code}_TRAP`, { cause: error })
    throw error
  }
  if (status !== 0) throw new Error(`${program.code}_REFUSED:${new TextDecoder().decode(output)}`)
  return output
}
