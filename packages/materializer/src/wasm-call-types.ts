import { WasmModuleRejectedError, WasmReader } from './wasm-instrumentation.js'

const I32 = 0x7f, I64 = 0x7e, F32 = 0x7d, F64 = 0x7c, V128 = 0x7b

interface FunctionType { readonly params: Uint8Array; readonly results: Uint8Array }

/** The functions a module imports with the types it declares for them, and the type of its export `start`. */
export interface DeclaredCalls {
  readonly imports: readonly (FunctionType & { readonly module: string; readonly name: string })[]
  readonly start?: FunctionType
}

/** Reads `DeclaredCalls` from a module the instrumentation has made: engines tell the names, not the types. */
export function declaredCalls(bytes: Uint8Array, start: string): DeclaredCalls {
  const r = new WasmReader(bytes)
  const types: FunctionType[] = [], functions: number[] = []
  const imports: (FunctionType & { module: string; name: string })[] = []
  let exported: number | undefined
  const vector = (): Uint8Array => {
    const length = r.u32(), first = r.pos
    r.skip(length)
    return bytes.subarray(first, r.pos)
  }
  const type = (index: number | undefined): FunctionType => {
    const found = index === undefined ? undefined : types[index]
    if (found === undefined) throw new WasmModuleRejectedError('type_index')
    return found
  }
  const limits = (): void => { if ((r.byte() & 1) !== 0) r.u32(); r.u32() }
  r.pos = 8
  while (!r.done) {
    const id = r.byte(), size = r.u32(), end = r.pos + size
    if (id === 1) {
      for (let n = r.u32(); n > 0; n--) {
        if (r.byte() !== 0x60) throw new WasmModuleRejectedError('non_func_type')
        types.push({ params: vector(), results: vector() })
      }
    } else if (id === 2) {
      for (let n = r.u32(); n > 0; n--) {
        const module = r.name(), name = r.name(), kind = r.byte()
        if (kind === 0) {
          const index = r.u32()
          functions.push(index)
          imports.push({ module, name, ...type(index) })
        } else if (kind === 1) { r.byte(); limits() }
        else if (kind === 2) limits()
        else r.skip(2)
      }
    } else if (id === 3) {
      for (let n = r.u32(); n > 0; n--) functions.push(r.u32())
    } else if (id === 7) {
      for (let n = r.u32(); n > 0; n--) {
        const name = r.name(), kind = r.byte(), index = r.u32()
        if (kind === 0 && name === start) exported = index
      }
    }
    r.pos = end
  }
  return { imports, ...(exported === undefined ? {} : { start: type(functions[exported]) }) }
}

/** The parameters of the host's calls that are i64s. Every other one is an i32, and so is what a call returns. */
const WIDE_PARAMS: Readonly<Record<string, Readonly<Record<string, readonly number[]>>>> = {
  wasi_snapshot_preview1: {
    clock_time_get: [1], fd_advise: [1, 2], fd_allocate: [1, 2], fd_filestat_set_size: [1], fd_filestat_set_times: [1, 2],
    fd_pread: [3], fd_pwrite: [3], fd_readdir: [3], fd_seek: [1], path_filestat_set_times: [4, 5], path_open: [5, 6],
  },
  wasi_ext: { mmap: [5] },
}

/** Whether a call declared as `type` passes and takes what the host's call `module.name` does. */
export function callFits(module: string, name: string, type: FunctionType): boolean {
  const names = Object.hasOwn(WIDE_PARAMS, module) ? WIDE_PARAMS[module]! : {}
  const wide = Object.hasOwn(names, name) ? names[name]! : []
  return type.params.every((t, i) => t === (wide.includes(i) ? I64 : I32)) && wide.every(i => i < type.params.length) &&
    (type.results.length === 0 || (type.results.length === 1 && type.results[0] === I32))
}

/** Whether a host can call a start function of this type: it passes nothing, which is 0 for a number and nothing for an i64. */
export function startFits(type: FunctionType): boolean {
  return type.params.every(t => t === I32 || t === F32 || t === F64) && type.results.every(t => t !== V128)
}
