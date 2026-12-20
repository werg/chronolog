const RESIDENT_MEMORY_EXPORT = '__chronolog_continuation_resident'
const WASM_MAGIC = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00] as const
const SECTION_EXPORT = 7
const SECTION_CODE = 10
const EXPORT_KIND_MEMORY = 2

export interface StripResidencyResult {
  readonly bytes: Uint8Array
  readonly strippedLoads: number
}

/**
 * Strip lazy-memory residency guard loads (`i32.load8_u` against the `__chronolog_continuation_resident`
 * memory) from a compiled continuation Wasm binary in-place, replacing each guard load with
 * `drop; i32.const 0; nop...` of identical byte length.
 *
 * Why this preserves 100% bit-identical semantics on fully-resident linear memory:
 * - Residency guards are inserted strictly after fuel metering (0 fuel) and `$miss` is not in
 *   `asyncify-imports` (0 Asyncify stop sites).
 * - Replacing each multi-memory `i32.load8_u` on memory `residentMemIdx` (`[i32] -> [i32]`) with
 *   `drop; i32.const 0; nop...` keeps exact instruction byte lengths, function/section sizes,
 *   globals, locals, fuel charges, Asyncify call-site IDs, memory, and stack identical, while
 *   allowing V8 Liftoff/TurboFan to constant-fold and eliminate the `if (0) { call $miss }` branch
 *   and the memory-1 lookup on every guest load/store.
 *
 * Returns `null` if the module has no `__chronolog_continuation_resident` memory export, contains an
 * unsupported opcode, or fails `WebAssembly.validate()`.
 */
export function stripResidencyGuards(wasmBytes: Uint8Array): StripResidencyResult | null {
  if (wasmBytes.byteLength < 8) return null
  for (let i = 0; i < 8; i++) {
    if (wasmBytes[i] !== WASM_MAGIC[i]) return null
  }

  let pos = 8
  const len = wasmBytes.byteLength

  const readU32 = (): number => {
    let result = 0
    let shift = 0
    for (;;) {
      if (pos >= len || shift > 28) throw new Error('WASM_EOF')
      const b = wasmBytes[pos++]!
      result |= (b & 0x7f) << shift
      if ((b & 0x80) === 0) return result >>> 0
      shift += 7
    }
  }

  const skipSignedLeb = (maxBytes: number): void => {
    for (let i = 0; i < maxBytes; i++) {
      if (pos >= len) throw new Error('WASM_EOF')
      if ((wasmBytes[pos++]! & 0x80) === 0) return
    }
    throw new Error('WASM_LEB_OVERFLOW')
  }

  const skipMemArg = (): { readonly memIdx: number } => {
    const alignFlags = readU32()
    const memIdx = (alignFlags & 0x40) !== 0 ? readU32() : 0
    readU32() // offset
    return { memIdx }
  }

  let residentMemIdx = -1
  let codeSectionStart = -1
  let codeSectionEnd = -1

  try {
    while (pos < len) {
      const sectionId = wasmBytes[pos++]!
      const sectionSize = readU32()
      const sectionStart = pos
      const sectionEnd = sectionStart + sectionSize
      if (sectionEnd > len) return null

      if (sectionId === SECTION_EXPORT) {
        const count = readU32()
        const decoder = new TextDecoder()
        for (let i = 0; i < count; i++) {
          const nameLen = readU32()
          if (pos + nameLen + 1 > sectionEnd) return null
          const name = decoder.decode(wasmBytes.subarray(pos, pos + nameLen))
          pos += nameLen
          const kind = wasmBytes[pos++]!
          const index = readU32()
          if (kind === EXPORT_KIND_MEMORY && name === RESIDENT_MEMORY_EXPORT) {
            residentMemIdx = index
          }
        }
      } else if (sectionId === SECTION_CODE) {
        codeSectionStart = sectionStart
        codeSectionEnd = sectionEnd
      }
      pos = sectionEnd
    }
  } catch {
    return null
  }

  if (residentMemIdx < 0 || codeSectionStart < 0) return null

  const out = wasmBytes.slice()
  let strippedLoads = 0

  try {
    pos = codeSectionStart
    const funcCount = readU32()
    for (let f = 0; f < funcCount; f++) {
      const bodySize = readU32()
      const bodyEnd = pos + bodySize
      if (bodyEnd > codeSectionEnd) return null

      const localDeclCount = readU32()
      for (let l = 0; l < localDeclCount; l++) {
        readU32() // count
        if (pos >= bodyEnd) return null
        const vt = wasmBytes[pos++]!
        if (vt === 0x63 || vt === 0x64) skipSignedLeb(5) // typed ref heaptype
      }

      while (pos < bodyEnd) {
        const instrStart = pos
        const op = wasmBytes[pos++]!

        if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0b || op === 0x0f || op === 0x1a || op === 0x1b || op === 0xd1) {
          continue
        }
        if (op === 0x02 || op === 0x03 || op === 0x04) {
          skipSignedLeb(5) // blocktype (0x40, valtype, or s33 typeidx)
          continue
        }
        if (op === 0x0c || op === 0x0d || op === 0x10 || op === 0x12 || (op >= 0x20 && op <= 0x26) || op === 0x3f || op === 0x40 || op === 0xd2) {
          readU32()
          continue
        }
        if (op === 0x0e) {
          const targets = readU32()
          for (let t = 0; t <= targets; t++) readU32()
          continue
        }
        if (op === 0x11 || op === 0x13) {
          readU32()
          readU32()
          continue
        }
        if (op === 0x1c) {
          const count = readU32()
          for (let i = 0; i < count; i++) {
            const vt = wasmBytes[pos++]!
            if (vt === 0x63 || vt === 0x64) skipSignedLeb(5)
          }
          continue
        }
        if (op >= 0x28 && op <= 0x3e) {
          const { memIdx } = skipMemArg()
          if (op === 0x2d && memIdx === residentMemIdx) {
            const instrLen = pos - instrStart
            if (instrLen < 3) return null
            // Replace `i32.load8_u (resident)` (`[i32] -> [i32]`) with `drop; i32.const 0; nop...`
            out[instrStart] = 0x1a // drop
            out[instrStart + 1] = 0x41 // i32.const
            out[instrStart + 2] = 0x00 // 0
            for (let k = instrStart + 3; k < pos; k++) out[k] = 0x01 // nop
            strippedLoads++
          }
          continue
        }
        if (op === 0x41) { skipSignedLeb(5); continue }
        if (op === 0x42) { skipSignedLeb(10); continue }
        if (op === 0x43) { pos += 4; continue }
        if (op === 0x44) { pos += 8; continue }
        if (op >= 0x45 && op <= 0xc4) continue
        if (op === 0xd0) { skipSignedLeb(5); continue }
        if (op === 0xfc) {
          const sub = readU32()
          if (sub <= 7) continue
          if (sub === 8 || sub === 10 || sub === 12 || sub === 14) { readU32(); readU32(); continue }
          if (sub === 9 || sub === 11 || sub === 13 || sub === 15 || sub === 16 || sub === 17) { readU32(); continue }
          return null
        }
        if (op === 0xfd) {
          const sub = readU32()
          if (sub <= 11 || sub === 92 || sub === 93) { skipMemArg(); continue }
          if (sub === 12 || sub === 13) { pos += 16; continue }
          if (sub >= 21 && sub <= 34) { pos += 1; continue }
          if (sub >= 84 && sub <= 91) { skipMemArg(); pos += 1; continue }
          if (sub <= 255) continue
          return null
        }
        return null
      }
      if (pos !== bodyEnd) return null
    }
    if (pos !== codeSectionEnd) return null
  } catch {
    return null
  }

  if (strippedLoads === 0) return null
  if (!WebAssembly.validate(out)) return null
  return { bytes: out, strippedLoads }
}
