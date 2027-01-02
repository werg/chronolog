/**
 * What goes into a circuit and comes out of it, read from its file (`circuit-mixed-v1`, docs/SECRET_PROGRAMS.md §4.3). Gates are only passed over: whether they are well made the engine
 * says, which refuses the circuit otherwise.
 */
import { equalBytes, utf8 } from '@chronolog/canonical'
import { SplitFormatError } from './form.js'

export interface CircuitOutput {
  readonly width: number
  /** One word of 32 or 64 bits. Otherwise it comes out as `width` bits. */
  readonly word: boolean
}
export interface CircuitShape {
  /** The width of each input, 1 to 64. Those of 32 and 64 bits are words, others are bits. */
  readonly inputs: readonly number[]
  readonly outputs: readonly CircuitOutput[]
}

export const isWord = (width: number): boolean => width === 32 || width === 64

const MAGIC = utf8('clgmix01')

export function circuitShape(file: Uint8Array): CircuitShape {
  const bad = (what: string) => new SplitFormatError('invalid_circuit', what)
  if (!equalBytes(file.subarray(0, MAGIC.length), MAGIC)) throw bad('not a mixed circuit')
  let at = MAGIC.length
  const byte = (): number => {
    const b = file[at++]
    if (b === undefined) throw bad('it ends too early')
    return b
  }
  /** Past a number of up to 64 bits, 7 of them in each byte. */
  const skip = (): void => {
    for (let n = 0; byte() >= 0x80; n++) if (n >= 9) throw bad('a number of more than 64 bits')
  }
  /** Each thing that is counted has a byte at least. */
  const count = (): number => {
    let n = 0, scale = 1, b: number
    do {
      b = byte()
      n += (b & 0x7f) * scale
      scale *= 128
      if (n > file.length) throw bad('more of something than the file has room for')
    } while (b >= 0x80)
    return n
  }
  const widthOf = (): number => {
    const width = byte()
    if (width < 1 || width > 64) throw bad('a width that is none')
    return width
  }

  const inputs = Array.from({ length: count() }, widthOf)
  for (let gates = count(); gates > 0; gates--) {
    const kind = byte()
    byte()
    if (kind === 3) skip()
    else {
      if (kind !== 1 && kind !== 2 && kind !== 4) throw bad('a step of a kind that is not known')
      if (kind === 1) skip()
      for (let n = count(); n > 0; n--) {
        if (kind === 4) byte()
        else skip()
        skip()
      }
    }
  }
  const outputs = Array.from({ length: count() }, (): CircuitOutput => {
    const width = widthOf(), wires = count(), word = isWord(width) && wires === 1
    if (!word && wires !== width) throw bad('an output that is not well made')
    for (let n = wires; n > 0; n--) skip()
    return { width, word }
  })
  if (at !== file.length) throw bad('something comes after its end')
  return { inputs, outputs }
}
