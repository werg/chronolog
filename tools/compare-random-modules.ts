/**
 * Compares what the reference said of random modules with the engine of Node, which shares nothing with ours:
 * `MODULES_TO=<folder> cargo test --release --test modules` in proofs/wasm-native, then `node tools/compare-random-modules.ts <folder>`.
 */
import { Buffer } from 'node:buffer'
import console from 'node:console'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import process from 'node:process'

const folder = process.argv[2]
if (folder === undefined) throw new Error('usage: node tools/compare-random-modules.ts <folder>')
const all = readdirSync(folder).filter(name => name.endsWith('.wasm'))
if (all.length === 0) throw new Error(`no modules in ${folder}`)
let differ = 0, trapped = 0
for (const name of all) {
  let said = ''
  const fd_write = (_fd: number, list: number, _count: number, written: number): number => {
    const { buffer } = exports.memory as WebAssembly.Memory, view = new DataView(buffer), length = view.getUint32(list + 4, true)
    said += Buffer.from(buffer, view.getUint32(list, true), length).toString('latin1')
    view.setUint32(written, length, true)
    return 0
  }
  const { exports } = new WebAssembly.Instance(new WebAssembly.Module(readFileSync(join(folder, name))), { wasi_snapshot_preview1: { fd_write } })
  const start = exports._start as () => void
  try {
    start()
  } catch (error) {
    if (!(error instanceof WebAssembly.RuntimeError)) throw error
    said = 'trap'
    trapped++
  }
  const ours = readFileSync(join(folder, name.replace(/wasm$/u, 'txt')), 'utf8')
  if (ours !== said) {
    differ++
    console.log(`${name}: ${ours} by the reference, ${said} by Node`)
  }
}
console.log(`${differ} of ${all.length} differ, and ${trapped} trap`)
if (differ > 0) process.exitCode = 1
