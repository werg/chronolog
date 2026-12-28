// How much memory the checker of Wasm-native proofs takes for each of the example proofs, and for making a module's root. A Worker has 128 MiB for everything, so the checker may have 96 (tools/build-wasm-native-checker.ts), and what
// one device can't check none may. Fails if a proof isn't taken within that.
//
//   node tools/test-wasm-native-checker-memory.ts [checker.wasm] [folder of proofs]
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'
import console from 'node:console'

const root = fileURLToPath(new URL('../', import.meta.url))
const [wasm = `${root}packages/materializer/assets/wasm-native-checker.wasm`, fixtures = `${root}proofs/wasm-native/fixtures`] = process.argv.slice(2)
const MOST = 96, read = (file: string) => new Uint8Array(readFileSync(file)), code = await WebAssembly.compile(read(wasm))
const hex = (text: string) => Uint8Array.from(text.match(/../gu) ?? [], b => Number.parseInt(b, 16))
let wrong = 0

/** Calls the checker once, in an instance of its own, with these bytes or numbers. The bytes at the last place come back. */
async function ask(what: string, name: string, args: readonly (Uint8Array | number)[], out = 0): Promise<Uint8Array> {
  const { exports } = await WebAssembly.instantiate(code, {}), memory = exports.memory as WebAssembly.Memory
  const alloc = exports.chronolog_zk_alloc as (n: number) => number, place = (bytes: Uint8Array) => {
    const at = alloc(bytes.length)
    if (at === 0) throw new Error(`no room for ${bytes.length} bytes`)
    new Uint8Array(memory.buffer, at, bytes.length).set(bytes)
    return at
  }
  let said: string, back = new Uint8Array(out)
  const start = performance.now()
  try {
    const given = args.flatMap((a, i) => typeof a === 'number' ? [a] : name === 'chronolog_zk_verify_image' && i === 2 ? [place(a)] : [place(a), a.length]), to = out === 0 ? [] : [place(back)]
    said = (exports[name] as (...args: number[]) => number)(...given, ...to) === 1 ? 'taken' : 'REFUSED'
    if (out > 0) back = new Uint8Array(memory.buffer, to[0], out).slice()
  } catch (error) { said = `TRAPPED (${(error as Error).message})` }
  const MiB = memory.buffer.byteLength / 2 ** 20, fine = said === 'taken' && MiB <= MOST
  if (!fine) wrong++
  console.log(`${fine ? 'ok  ' : 'FAIL'} ${what}: ${said}, ${MiB.toFixed(1)} MiB, ${((performance.now() - start) / 1000).toFixed(2)} s`)
  return back
}

for (const dir of readdirSync(fixtures).sort()) {
  const at = (file: string) => `${fixtures}/${dir}/${file}`, has = (file: string) => existsSync(at(file))
  const module = read(`${root}packages/peer-session/wasm/${dir.startsWith('private-notes') ? 'private-notes' : 'private-balance'}.wasm`)
  // Its run is of no program: only what a check takes counts, and the checker's own tests have its refusal
  if (dir.endsWith('last-slice')) continue
  if (has('slices.json')) {
    const { slices } = JSON.parse(readFileSync(at('slices.json'), 'utf8')) as { slices: { run: string; statement?: string }[] }, known = await ask(`${dir}, the root`, 'chronolog_zk_root', [module, 3, 0], 35)
    for (const [i, { run, statement }] of slices.entries()) {
      const proof = read(at(`proof-${i}.bin`))
      await ask(`${dir} ${i}, ${proof.length} bytes, by the root`, 'chronolog_zk_verify_roots', [proof, hex(statement ?? run), known])
    }
    continue
  }
  if (has('meta.json') && has('statement.bin')) {
    const { stepCount, size } = JSON.parse(readFileSync(at('meta.json'), 'utf8')) as { stepCount: number; size: number }
    const proof = read(at('proof.bin'))
    await ask(`${dir}, ${proof.length} bytes (${stepCount} steps)`, 'chronolog_zk_verify_slice_chain', [proof, read(at('statement.bin')), stepCount, size, read(at('roots.bin'))])
    continue
  }
  const proof = read(at('proof.bin')), what = `${dir}, ${proof.length} bytes`
  if (has('list.bin')) await ask(what, 'chronolog_zk_verify_batch', [proof, read(at('list.bin'))])
  else if (has('program.bin')) await ask(what, 'chronolog_zk_verify_image', [proof, read(at('run.bin')), read(at('program.bin'))])
  else if (dir === 'spawn-program-folded') {
    const known: Uint8Array[] = []
    for (const module of ['wat/content', 'tool']) known.push(await ask(`${dir}, the root of ${module}`, 'chronolog_zk_root', [read(`${root}proofs/system/fixtures/${module}.wasm`), 4, 0], 35))
    await ask(`${what}, by the roots that were made here`, 'chronolog_zk_verify_roots', [proof, read(at('run.bin')), Buffer.concat(known)])
  }
  // Of many modules, whose roots are from a list
  else if (has('roots.bin')) await ask(what, 'chronolog_zk_verify_roots', [proof, read(at('run.bin')), read(at('roots.bin'))])
  else {
    const system = dir.endsWith('-system')
    if (!system) await ask(`${what}, by the module`, 'chronolog_zk_verify_module', [proof, read(at('run.bin')), module])
    if (dir.includes('-folded-')) continue
    const known = await ask(`${dir}, the root`, 'chronolog_zk_root', [module, system ? 2 : 1, 0], 35)
    await ask(`${what}, by the root`, 'chronolog_zk_verify_roots', [proof, read(at('run.bin')), known])
  }
}
if (wrong > 0) throw new Error(`${wrong} checks failed or took more than ${MOST} MiB`)
