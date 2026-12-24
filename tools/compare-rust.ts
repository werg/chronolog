/**
 * Puts random cases to both programs that have a rule, TypeScript's and the one in rust/core, which has to say the same of each:
 * `signers` are chains of steps (packages/authority/src/signers.ts), `shown` parts that show rows of another log (packages/state-tree/src/shown.ts).
 * `tsx tools/compare-rust.ts signers|shown [cases] [seed]`; without a seed it takes a new one and names it.
 */
import { spawnSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { chainFile } from '../packages/authority/src/signers-chains.fixture.js'
import { shownCases } from '../packages/state-tree/src/shown-cases.fixture.js'
import { ownedTempDir } from './lib/owned-temp.mjs'

const RULES = {
  signers: { env: 'SIGNER_CHAINS', make: (seed: number, count: number): unknown => chainFile(seed, count) },
  shown: { env: 'SHOWN_CASES', make: shownCases },
}
const [name = '', count = '400', seed = String(Date.now() % 1_000_000_000)] = process.argv.slice(2)
if (name !== 'signers' && name !== 'shown') throw new Error('which rule: signers or shown')
const { env, make } = RULES[name], file = join(ownedTempDir('chronolog-compare-rust-'), 'cases.json')
console.log(`${count} cases of ${name} from seed ${seed}`)
writeFileSync(file, JSON.stringify(await make(Number(seed), Number(count))))
const cargo = spawnSync(process.execPath, ['tools/protocol-cargo.mjs', 'test', '--locked', '--release', '--manifest-path', 'rust/core/Cargo.toml', '-p', `chronolog-${name}`, '--', '--nocapture'],
  { cwd: resolve(import.meta.dirname, '..'), stdio: 'inherit', env: { ...process.env, [env]: file } })
process.exitCode = cargo.status ?? 1
