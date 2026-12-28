#!/usr/bin/env node
/**
 * The Lean side of `packages/ui`: the tables of what its libraries have (`lean/Ui/elements.json`, `radix.json`), and the apps in `lean` with their proofs, as the tests read them (`fixtures`).
 *
 *   pnpm tsx tools/build-ui-lean.ts --check      makes all of it anew and compares: the proofs hold, and the files are those of these sources (default)
 *   pnpm tsx tools/build-ui-lean.ts --update     writes it
 *   pnpm tsx tools/build-ui-lean.ts --elements   writes the tables alone, after a library was added or renewed
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import console from 'node:console'
import { mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { gunzipSync, gzipSync } from 'node:zlib'
import { leanPackage, ui } from '../packages/ui/src/cli.ts'
import { radixTableOf, tableOf, written } from '../packages/ui/src/elements.ts'
import { leanProgram } from '../packages/ui/src/lean.ts'
import { madeFile } from '../packages/ui/src/made.fixture.ts'
import { KNOWN } from '../packages/ui/src/translate.ts'

const mode = process.argv[2] ?? '--check'
if (process.argv.length > 3 || !['--check', '--update', '--elements'].includes(mode)) throw new Error('Usage: tsx tools/build-ui-lean.ts [--check|--update|--elements]')

const root = resolve(import.meta.dirname, '../packages/ui'), lean = leanPackage(join(root, 'lean')), fixtures = join(root, 'fixtures')
/** All of these have a proof. Of the last two the tests read more than the program. */
const APPS = ['Stars', 'Tasks', 'RadixStars', 'Board']
const READ = ['Ui.program', 'Gallery.program', 'Tasks.program', ...['Board', 'Stars', 'RadixStars'].flatMap(app => [`${app}.program`, `${app}.spec.json`, `${app}.release`])]
const other = (what: string): never => { throw new Error(`${what} is of other sources than those that are here. Make it anew: pnpm tsx tools/build-ui-lean.ts --update`) }

for (const [file, table] of [['elements.json', tableOf()], ['radix.json', radixTableOf()]] as const) {
  const path = join(lean.folder, 'Ui', file), text = written(table)
  if (mode !== '--check') await writeFile(path, text)
  else if (await readFile(path, 'utf8') !== text) other(`packages/ui/lean/Ui/${file}`)
}
if (mode !== '--elements') {
  await lean.build('Checks', 'Gallery')
  // All functions of the library itself
  const more = ['instBEqOfDecidableEq', 'instDecidableEqNat', 'Ui.holds', 'Ui.upTo', 'Ui.sorted']
  await lean.save('Ui.program', await leanProgram(['take', ...KNOWN, ...more], await lean.exported('Ui', more, true)))
  await ui(['take', 'Gallery'], {}, lean.folder)
  await ui(['all', ...APPS], {}, lean.folder)
  if (mode === '--update') { await rm(fixtures, { recursive: true, force: true }); await mkdir(fixtures, { recursive: true }) }
  for (const name of READ) {
    const bytes = await readFile(lean.out(name)), path = join(fixtures, madeFile(name)), packed = name.endsWith('.release')
    if (mode === '--update') await writeFile(path, packed ? bytes : gzipSync(bytes, { level: 9 }))
    else { const is = await readFile(path); if (!(packed ? is : gunzipSync(is)).equals(bytes)) other(`packages/ui/fixtures/${madeFile(name)}`) }
  }
  const all = new Set(READ.map(madeFile)), unknown = (await readdir(fixtures)).filter(name => !all.has(name))
  if (unknown.length > 0) throw new Error(`Nothing makes these: ${unknown.join(', ')}`)
}
console.log(`packages/ui/lean: ${mode === '--check' ? 'as it is here' : 'written'}`)
