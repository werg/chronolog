/**
 * What stands in one node of a state (rust/core/tree/src/nodes.rs), for whoever has to know what its values name without loading the rest.
 * The bytes have to be ones that the tree has taken or made: nothing is checked here.
 */
import { decodePlain } from './value.js'

const MAP_PART = 1, TOP = 2, LIST_PART = 4
const CLOSED = 0, VALUE = 1, RECORD = 2, MAP = 3, LIST = 4, TEXT = 5, BYTES = 6, NOTHING = 7, LEAF = 8, INNER = 9, STATE = 10
/** A text or byte string is cut in pieces of so many bytes, and with more than 128 pieces it names rows of 128. */
const PIECE = 4096, ROW = 128

const texts = new TextDecoder()

/**
 * The values in the node, each as whole as it is there. A map or list of which a part lies in another node is not one of them: then what is in it stands
 * alone. A long text or byte string is null, and so is a record.
 */
export function valuesIn(bytes: Uint8Array, isPrivate: boolean): readonly unknown[] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length), head = isPrivate ? 4 : 0
  const loose: unknown[] = []
  let at = 1
  const count = (): number => { at += 8; return Number(view.getBigUint64(at - 8, true)) }
  const sized = (): Uint8Array => { const size = view.getUint32(at, true); at += 4 + size; return bytes.subarray(at - size, at) }

  /** What a part holds goes to `add`. Whether all of it was there. */
  const mapPart = (add: (step: Uint8Array, value: unknown) => void): boolean => {
    switch (bytes[at++]) {
      case CLOSED: at += 35; return false
      case NOTHING: return true
      case LEAF: {
        const step = sized()
        if (bytes[at] === STATE) { at += 33; return false }
        const value = place()
        if (value === undefined) return false
        add(step, value.is)
        return true
      }
      default: {
        const left = mapPart(add)
        return mapPart(add) && left
      }
    }
  }
  const listPart = (level: number, start: number, size: number, add: (value: unknown) => void): boolean => {
    if (bytes[at] === CLOSED) { at += 36; return false }
    if (level === 0) {
      const value = place()
      if (value !== undefined) add(value.is)
      return value !== undefined
    }
    at++
    const half = start + 2 ** (level - 1), left = listPart(level - 1, start, size, add)
    return half >= size ? left : listPart(level - 1, half, size, add) && left
  }
  /** The value, or undefined where a part of it lies elsewhere: then the rest of it is in `loose`. */
  const place = (): { readonly is: unknown } | undefined => {
    const kind = bytes[at++]
    at += head
    switch (kind) {
      case VALUE: return { is: decodePlain(sized()) }
      case RECORD: at += 64; return { is: null }
      case MAP: {
        const size = count(), members: [Uint8Array, unknown][] = []
        if (size > 0 && !mapPart((step, value) => members.push([step, value]))) { for (const [, value] of members) loose.push(value); return undefined }
        // Only names count for what a map is, and a key of another kind is none
        return { is: Object.fromEntries(members.map(([step, value], i) => [step[0] === 1 ? texts.decode(step.subarray(1)) : `\0${i}`, value])) }
      }
      case LIST: {
        const size = count(), items: unknown[] = []
        if (size > 0 && !listPart(Math.ceil(Math.log2(size)), 0, size, value => items.push(value))) { for (const value of items) loose.push(value); return undefined }
        return { is: items }
      }
      case TEXT: case BYTES: {
        const size = count(), pieces = Math.ceil(size / PIECE)
        at += 33 * (pieces > ROW ? Math.ceil(pieces / ROW) : pieces)
        return { is: null }
      }
      default: throw new Error('STATE_TREE_NODE: not a place')
    }
  }
  const add = (value: unknown): void => { loose.push(value) }
  if (bytes[0] === TOP) {
    const value = place()
    if (value !== undefined) add(value.is)
  } else if (bytes[0] === MAP_PART) mapPart((_, value) => { add(value) })
  else if (bytes[0] === LIST_PART) {
    // Its first item and its level are told by who names it. Read on its own it is a tree of parts whose bottom is a place
    const part = (): void => {
      if (bytes[at] === CLOSED) { at += 36; return }
      if (bytes[at] !== INNER) { const value = place(); if (value !== undefined) add(value.is); return }
      at++
      part()
      if (at < bytes.length) part()
    }
    part()
  }
  return loose
}
