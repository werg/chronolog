// Logic on encrypted bits through the module as it is built (docs/HOMOMORPHIC_LOGIC.md): the person's part, and that of whoever computes.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { compileWasm } from '@chronolog/canonical'
import { beforeAll, describe, expect, it } from 'vitest'
import { ownedTempDir } from '../../../tools/lib/owned-temp.ts'
import type { LogicError } from './logic.js';
import { Logic } from './logic.js'

const read = (path: string): Uint8Array => new Uint8Array(readFileSync(new URL(path, import.meta.url)))
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex')
const MINUTES = 60_000

/** What `secret-compiler` makes of a program, run as anybody would: under WASI, in a process that sees one folder. */
function compiled(entry: string, secret: string, output: string): Uint8Array {
  const dir = ownedTempDir('he-logic-')
  const file = (name: string): string => fileURLToPath(new URL(`../../derivations/wasm/${name}`, import.meta.url))
  writeFileSync(join(dir, 'program.wasm'), readFileSync(file('secret-programs.wasm')))
  const run = `
    import { readFileSync } from 'node:fs'
    import { WASI } from 'node:wasi'
    const [compiler, dir, ...args] = process.argv.slice(1)
    const wasi = new WASI({ version: 'preview1', args: ['secret-compiler', ...args], preopens: { '/': dir }, returnOnExit: false })
    wasi.start(await WebAssembly.instantiate(await WebAssembly.compile(readFileSync(compiler)), wasi.getImportObject()))`
  for (const args of [['compile', '/program.wasm', entry, '/words', '--secret', secret, '--output', output], ['keyed', '/words', '/keyed']]) {
    execFileSync(process.execPath, ['--no-warnings', '--input-type=module', '-e', run, file('secret-compiler.wasm'), dir, ...args])
  }
  return new Uint8Array(readFileSync(join(dir, 'keyed')))
}

/** The circuit `small` of rust/he/logic/tests/right.rs, where it is explained. */
const SMALL = Uint8Array.of(
  ...new TextEncoder().encode('clgkey01'), 3, 1, 1, 1, 6, 1, 6, 4, 2, 2, 8, 6, 4, 3, 10, 8, 6, 1, 0, 13, 8, 2, 9, 7, 1, 3, 7, 9, 12, 2, 6, 12, 10, 8, 6, 4, 2, 5, 13, 18, 19, 1, 0,
)
const SEED = new Uint8Array(32).fill(7)

describe('logic on encrypted bits', () => {
  let logic: Logic, evaluationKey: Uint8Array
  beforeAll(async () => {
    logic = new Logic(await compileWasm(read('../wasm/logic.wasm'), 'logic'))
    evaluationKey = logic.key(SEED).evaluationKey
  }, 2 * MINUTES)

  it('gives the same bytes as on any other machine', async () => {
    const sealed = logic.seal(SEED, SMALL, [1n, 0n, 1n], new Uint8Array(32).fill(9)), left: number[] = []
    const output = await logic.evaluate({ circuit: SMALL, evaluationKey, sealed, onProgress: n => { left.push(n) } })
    expect(left).toEqual([5, 4, 3, 2, 1, 0])
    // a = 1, b = 0, c = 1: most 1, odd 0, a ? b : c = 0, not a and c = 0, odd(0, 1, 1) = 0, and not 0 chooses not odd = 1. Then not most, a, not a, 1, 0
    expect(logic.open(SEED, SMALL, sealed, output)).toEqual([0b100001n, 0b01010n])
    expect(`key ${sha256(evaluationKey)}\nsealed ${sha256(sealed)}\noutput ${sha256(output)}\n`).toBe(new TextDecoder().decode(read('../../../rust/he/logic/tests/same-bytes.txt')))
  }, 5 * MINUTES)

  it('runs a program that somebody wrote in Rust, for one who sees none of its numbers', async () => {
    const circuit = compiled('second_price', 'u64*2', 'u32,u64'), { seed, evaluationKey: own } = logic.key()
    const sealed = logic.seal(seed, circuit, [1_000_000_007n, 999_999_999_999n])
    const output = await logic.evaluate({ circuit, evaluationKey: own, sealed })
    expect(logic.open(seed, circuit, sealed, output)).toEqual([1n, 1_000_000_007n])
  }, 15 * MINUTES)

  it('stops between two gates, and refuses what is not as it should be', async () => {
    const sealed = logic.seal(SEED, SMALL, [1n, 1n, 0n])
    const stop = new AbortController()
    let gates = 0
    await expect(logic.evaluate({ circuit: SMALL, evaluationKey, sealed, signal: stop.signal, onProgress: () => { if (++gates === 2) stop.abort() } })).rejects.toThrow()
    expect(gates).toBe(2)

    const refused = (reason: string): LogicError => expect.objectContaining({ code: 'HE_LOGIC_REFUSED', reason }) as LogicError
    await expect(logic.evaluate({ circuit: SMALL.slice(1), evaluationKey, sealed })).rejects.toEqual(refused('circuit'))
    await expect(logic.evaluate({ circuit: SMALL, evaluationKey: evaluationKey.slice(1), sealed })).rejects.toEqual(refused('key'))
    await expect(logic.evaluate({ circuit: SMALL, evaluationKey, sealed: sealed.slice(1) })).rejects.toEqual(refused('inputs'))
    expect(() => logic.open(SEED, SMALL, sealed, new Uint8Array(40))).toThrow(refused('output'))
    for (const values of [[1n, 1n], [1n, 1n, 2n], [1n, 1n, -1n]]) expect(() => logic.seal(SEED, SMALL, values)).toThrow(refused('value'))
  }, 5 * MINUTES)
})
