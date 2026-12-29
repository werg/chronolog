import { compileWasmSync, instantiateWasm } from '@chronolog/canonical'

/**
 * Tells whether a page of a program's memory changed since it was last saved, without a second copy
 * of the memory: a mark of 16 bytes for each page. Marks are this device's alone and part of no
 * result. SHA-256 would do, but in a browser it takes seconds for a memory of 256 MiB.
 *
 * A mark is two sums of the page's 32-bit words, each word times a random 64-bit key of its place,
 * modulo 2^64 (multilinear hashing: two different pages have the same mark with a chance of at most
 * 2^-64). The keys are made in this process and no program sees them, so none can write pages for
 * which that does not hold.
 */
const PAGE = 4096
export const PAGE_MARK_BYTES = 16

/*
 * (memory (export "m") 1)                             ;; page, keys of each sum, the mark
 * (func (export "f") (local $p i32) (local $a i64) (local $b i64) (local $w i64)
 *   (loop $l
 *     (local.set $w (i64.load32_u (local.get $p)))
 *     (local.set $a (i64.add (local.get $a) (i64.mul (local.get $w) (i64.load offset=4096 (i32.shl (local.get $p) (i32.const 1))))))
 *     (local.set $b (i64.add (local.get $b) (i64.mul (local.get $w) (i64.load offset=12288 (i32.shl (local.get $p) (i32.const 1))))))
 *     (br_if $l (i32.lt_u (local.tee $p (i32.add (local.get $p) (i32.const 4))) (i32.const 4096))))
 *   (i64.store offset=20480 (i32.const 0) (local.get $a))
 *   (i64.store offset=20488 (i32.const 0) (local.get $b)))
 */
const BODY = [
  2, 1, 0x7f, 3, 0x7e, 0x03, 0x40,
  0x20, 0, 0x35, 2, 0, 0x21, 3,
  0x20, 1, 0x20, 3, 0x20, 0, 0x41, 1, 0x74, 0x29, 3, 0x80, 0x20, 0x7e, 0x7c, 0x21, 1,
  0x20, 2, 0x20, 3, 0x20, 0, 0x41, 1, 0x74, 0x29, 3, 0x80, 0xe0, 0, 0x7e, 0x7c, 0x21, 2,
  0x20, 0, 0x41, 4, 0x6a, 0x22, 0, 0x41, 0x80, 0x20, 0x49, 0x0d, 0, 0x0b,
  0x41, 0, 0x20, 1, 0x37, 3, 0x80, 0xa0, 1,
  0x41, 0, 0x20, 2, 0x37, 3, 0x88, 0xa0, 1, 0x0b,
]
export const PAGE_MARKS_WASM = Uint8Array.of(
  0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 5, 3, 1, 0, 1,
  7, 9, 2, 1, 0x6d, 2, 0, 1, 0x66, 0, 0, 10, BODY.length + 2, 1, BODY.length, ...BODY,
)

let marker: { readonly bytes: Uint8Array; readonly run: () => void } | undefined

/** The mark of one page of 4 KiB. The array is good until the next call. */
export function pageMark(page: Uint8Array): Uint8Array {
  if (page.byteLength !== PAGE) throw new Error('PAGE_MARK_SIZE')
  if (marker === undefined) {
    const { m, f } = instantiateWasm(compileWasmSync(PAGE_MARKS_WASM, 'page-marks')).exports
    const bytes = new Uint8Array((m as WebAssembly.Memory).buffer)
    crypto.getRandomValues(bytes.subarray(PAGE, PAGE * 5))
    marker = { bytes, run: f as () => void }
  }
  marker.bytes.set(page)
  marker.run()
  return marker.bytes.subarray(PAGE * 5, PAGE * 5 + PAGE_MARK_BYTES)
}
