#!/usr/bin/env node
// What logic on encrypted bits takes on this machine (docs/HOMOMORPHIC_LOGIC.md §1): runs the module of `@chronolog/he` as anybody would who computes, on one core.
//
//   node --import tsx tools/measure-he-logic.ts                     compares two numbers of 64 bits: 64 gates
//   node --import tsx tools/measure-he-logic.ts CIRCUIT NUMBER ...  a file of `secret-compiler keyed`, and its inputs
import { readFile } from 'node:fs/promises'
import { cpus } from 'node:os'
import { performance } from 'node:perf_hooks'
import process from 'node:process'
import console from 'node:console'
import { compileWasm } from '@chronolog/canonical'
import { Logic } from '../packages/he/src/logic.js'

/** `a < b`, as the compiler makes it: what is carried out of a + not b + 1, turned around. */
function less(): Uint8Array {
  const bytes = [...new TextEncoder().encode('clgkey01'), 2, 64, 64, 64]
  // Each gate takes a's bit 128 wires back, b's 64 back and turned around, and the carry: twice how far back, and one more if turned around
  for (let i = 0; i < 64; i++) bytes.push(1, 0x80, 0x02, 0x81, 0x01, i === 0 ? 1 : 2)
  return Uint8Array.from([...bytes, 1, 1, 3])
}
const [path, ...numbers] = process.argv.slice(2)
const circuit = path === undefined ? less() : new Uint8Array(await readFile(path)), values = path === undefined ? [1_000_000_007n, 999_999_999_999n] : numbers.map(BigInt)

const logic = new Logic(await compileWasm(new Uint8Array(await readFile(new URL('../packages/he/wasm/logic.wasm', import.meta.url))), 'logic'))
let from = performance.now()
const lap = (): string => {
  const now = performance.now(), took = now - from
  from = now
  return took < 1000 ? `${took.toFixed(1)} ms` : `${(took / 1000).toFixed(1)} s`
}
console.log(`${cpus()[0]?.model ?? 'a processor'}, node ${process.version}`)
const { seed, evaluationKey } = logic.key()
console.log(`key: ${lap()}, ${evaluationKey.length} bytes`)
const sealed = logic.seal(seed, circuit, values)
console.log(`inputs sealed: ${lap()}, ${sealed.length} bytes`)
let first = 0, last = 0, gates = 0
const output = await logic.evaluate({ circuit, evaluationKey, sealed, onProgress: () => {
  last = performance.now()
  if (gates++ === 0) first = last
} })
// What comes before the first gate is reading the key, which a longer run does once too
console.log(`evaluated: ${lap()}, ${output.length} bytes; ${gates} gates, ${((last - first) / Math.max(1, gates - 1)).toFixed(1)} ms each after the first`)
console.log(`opened: ${logic.open(seed, circuit, sealed, output).join(' ')}: ${lap()}`)
