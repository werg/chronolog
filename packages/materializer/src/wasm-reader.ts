/** Reading a module's bytes, and the names that its metered form has (`wasm-instrumentation.ts`): what a device needs that runs one, without what makes one. */
import { decodeUtf8 } from '@chronolog/canonical'

/** Export name of the injected fuel counter global (reserved; user modules may not export it). */
export const WASM_FUEL_GLOBAL_EXPORT = '__chronolog_fuel'
/** Export name of the injected call-depth counter global (reserved). */
export const WASM_DEPTH_GLOBAL_EXPORT = '__chronolog_depth'
/** Export name of the injected flag set when the host refused `memory.grow` below the maximum (reserved). */
export const WASM_GROW_REFUSED_GLOBAL_EXPORT = '__chronolog_grow_refused'

/** Export name of an interpreter's stack pointer (reserved; `WasmInstrumentationOptions.interpreter`). */
export const WASM_STACK_GLOBAL_EXPORT = '__chronolog_stack'

/** A module the deterministic WASM profile refuses (malformed, non-MVP feature, unmeterable construct). */
export class WasmModuleRejectedError extends Error {
  readonly code = 'WASM_MODULE_REJECTED' as const
  constructor(readonly reason: string) {
    super(`WASM_MODULE_REJECTED:${reason}`)
    this.name = 'WasmModuleRejectedError'
  }
}

/** 128 to the power of each LEB128 byte's place */
const LEB_SCALE = [1, 2 ** 7, 2 ** 14, 2 ** 21, 2 ** 28]

export class WasmReader {
  pos = 0
  constructor(readonly bytes: Uint8Array) {}
  get done(): boolean { return this.pos >= this.bytes.byteLength }
  peek(): number | undefined { return this.bytes[this.pos] }
  byte(): number {
    if (this.pos >= this.bytes.byteLength) throw new WasmModuleRejectedError('unexpected_end')
    return this.bytes[this.pos++]!
  }
  u32(): number {
    const bytes = this.bytes
    const end = bytes.byteLength
    let pos = this.pos
    let result = 0
    for (let i = 0; i < 5; i++) {
      if (pos >= end) { this.pos = pos; throw new WasmModuleRejectedError('unexpected_end') }
      const b = bytes[pos++]!
      result += (b & 0x7f) * LEB_SCALE[i]!
      if ((b & 0x80) === 0) {
        this.pos = pos
        if (result > 0xffff_ffff) throw new WasmModuleRejectedError('leb_overflow')
        return result
      }
    }
    this.pos = pos
    throw new WasmModuleRejectedError('leb_too_long')
  }
  /** Skip a signed LEB128 of at most `maxBytes` bytes. */
  skipSleb(maxBytes: number): void {
    for (let i = 0; i < maxBytes; i++) {
      if ((this.byte() & 0x80) === 0) return
    }
    throw new WasmModuleRejectedError('leb_too_long')
  }
  /** Non-negative signed-33 block type index. */
  s33(): number {
    let result = 0
    for (let i = 0; i < 5; i++) {
      const b = this.byte()
      result += (b & 0x7f) * 2 ** (7 * i)
      if ((b & 0x80) === 0) {
        if ((b & 0x40) !== 0) throw new WasmModuleRejectedError('blocktype_negative')
        return result
      }
    }
    throw new WasmModuleRejectedError('leb_too_long')
  }
  skip(n: number): void {
    if (this.pos + n > this.bytes.byteLength) throw new WasmModuleRejectedError('unexpected_end')
    this.pos += n
  }
  name(): string {
    const len = this.u32()
    const start = this.pos
    this.skip(len)
    return decodeUtf8(this.bytes.subarray(start, start + len))
  }
}
