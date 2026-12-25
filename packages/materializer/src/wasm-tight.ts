/**
 * The canonical program of `instrumentWasmModule` with less work in it, for runs that go from their beginning to their end:
 * a NaN is made canonical only where the program could tell (`walkBody`), and in a function with a loop the fuel counter is
 * in a local too, so that no charge waits for memory. A proof's guest runs the canonical form, whose outcome, memory,
 * counters and traps are the same (docs/WASM_RULES.md, 4).
 */
import { walkBody, type NumericType } from './wasm-body-walk.js'
import { instrumentWasmModule, WasmModuleRejectedError, type AnalyseBody, type InstrumentedWasm, type WasmInstrumentationOptions } from './wasm-instrumentation.js'

const NOWHERE = { entry: false, loops: false } as const

/** Null for a body with reference values, several memories or tables, or passive segments, which then has the canonical form. */
const analyse: AnalyseBody = ({ types, functions, globals }, type, body) => {
  try {
    const numbers = types as readonly { readonly params: readonly NumericType[]; readonly results: readonly NumericType[] }[]
    return walkBody({ types: numbers, functions, globals: globals as readonly NumericType[] }, numbers[type]!, body, () => false, NOWHERE)
  } catch (error) {
    if (error instanceof WasmModuleRejectedError) return null
    throw error
  }
}

export function tightenWasmModule(bytes: Uint8Array, options: WasmInstrumentationOptions = {}): InstrumentedWasm {
  return instrumentWasmModule(bytes, options, analyse)
}
