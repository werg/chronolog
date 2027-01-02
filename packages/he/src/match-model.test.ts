import { execFile } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { promisify } from 'node:util'
import { expect, it } from 'vitest'
import { ownedTempDir } from '../../../tools/lib/owned-temp.ts'

const run = promisify(execFile)
const MODEL = 'match-step.tla.ts', CODE = 'match-step.ts'
// TLA-ts is a dependency of @chronolog/verify
const verify = createRequire(resolve(import.meta.dirname, '../../verify/package.json'))
const cli = join(dirname(verify.resolve('tla-ts/package.json')), 'dist/cli.js')

interface Control { readonly without: string; readonly breaks: string; readonly find: string; readonly put: string; readonly in?: string }

/** On a copy, since TLA-ts writes beside the model. */
async function check(signal: AbortSignal, change?: Control): Promise<string> {
  const dir = ownedTempDir('chronolog-match-')
  for (const file of [MODEL, CODE]) {
    const text = readFileSync(join(import.meta.dirname, file), 'utf8'), changed = change !== undefined && (change.in ?? CODE) === file
    if (changed) expect(text.split(change.find), `${change.find} stands once in ${file}`).toHaveLength(2)
    writeFileSync(join(dir, file), changed ? text.replace(change.find, () => change.put) : text)
  }
  try { return (await run(process.execPath, [cli, '-workers', '1', join(dir, MODEL)], { signal, maxBuffer: 1 << 26 })).stdout } catch (error) {
    // A violated invariant ends it with a code other than 0. Anything else that does shows in what it wrote
    const { stdout = '', stderr = '' } = error as { stdout?: string; stderr?: string }
    return `${stdout}\n${stderr}`
  }
}

it('holds with two devices, restarts and other items, in every order of the log', async ({ signal }) => {
  const said = await check(signal)
  expect(said).toContain('No error has been found')
  expect(Number(/([\d,]+) distinct states found/u.exec(said)?.[1]?.replaceAll(',', ''))).toBeGreaterThan(1_000)
}, 600_000)

const CONTROLS: readonly Control[] = [
  { without: 'refusing what asks items that are offered no more', breaks: 'oneAnswer', find: "  if (s.offer === 'gone') return 'refuse'\n", put: '' },
  { without: 'leaving asks to another device', breaks: 'oneAnswer', find: "  if (s.offer === 'current') return 'leave'\n", put: '' },
  { without: 'waiting until the count is final', breaks: 'withinCap', find: "  if (s.counted === 'sent') return 'wait'\n", put: "  if (s.counted === 'sent') return 'answer'\n" },
  { without: 'forgetting the key first', breaks: 'keyGoneFirst', find: "  if (s.key) return 'forget'\n", put: '' },
  // Rules of the session and the program, not of a function: coins that follow from the ask, and the cap in the log
  {
    without: 'coins that follow from the ask alone',
    breaks: 'oneAnswer',
    in: MODEL,
    find: "10 * items[d] + (x === 'one' ? 1 : 2)",
    put: "10 * items[d] + (x === 'one' ? 1 : 2) + (d === 'first' ? 100 : 200)",
  },
  { without: 'the cap in the log', breaks: 'withinCap', in: MODEL, find: '  if (used + 1 > CAP) {\n', put: '  if (used + 1 > CAP + 1) {\n' },
]
for (const control of CONTROLS) {
  it.concurrent(`breaks ${control.breaks} without ${control.without}`, async ({ signal }) => {
    expect(await check(signal, control)).toContain(`Invariant ${control.breaks} is violated`)
  }, 600_000)
}
