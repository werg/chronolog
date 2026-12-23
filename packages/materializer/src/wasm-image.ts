import { skipImmediates, WasmReader } from './wasm-instrumentation.js'

/**
 * Sees that no instruction of `module` changes its table. A program that writes itself out with its memory
 * (`guests/self-image`) can't see that, and an image would begin with the table as it was at first. Everything else
 * that would not get into an image, the program or its runner refuses.
 *
 * Whoever pins a program that makes images checks its module once; the images need no check.
 */
export function assertImageable(module: Uint8Array): void {
  const all = new WasmReader(module)
  all.skip(8)
  while (!all.done) {
    const id = all.byte(), size = all.u32(), start = all.pos
    all.skip(size)
    if (id !== 10) continue
    const code = new WasmReader(module.subarray(start, start + size))
    for (let n = code.u32(); n > 0; n--) {
      const length = code.u32(), from = code.pos
      code.skip(length)
      const r = new WasmReader(code.bytes.subarray(from, from + length))
      for (let groups = r.u32(); groups > 0; groups--) { r.u32(); r.byte() }
      while (!r.done) {
        const op = r.byte()
        // The instructions that change it in bulk are refused in here, as in every program Chronolog runs
        skipImmediates(r, op, { native: false })
        if (op === 0x26) throw new Error('WASM_IMAGE:table_changes')
      }
    }
  }
}
