import { execFile } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { promisify } from 'node:util'
import { expect, it } from 'vitest'
import { ownedTempDir } from '../../../../tools/lib/owned-temp.ts'

const run = promisify(execFile)
const MODEL = 'split-step.tla.ts', CODE = 'step.ts'
// TLA-ts is a dependency of @chronolog/verify
const verify = createRequire(resolve(import.meta.dirname, '../../../verify/package.json'))
const cli = join(dirname(verify.resolve('tla-ts/package.json')), 'dist/cli.js')

interface Control { readonly without: string; readonly breaks: string; readonly find: string; readonly put: string; readonly in?: string }

/** On a copy, since TLA-ts writes beside the model. */
async function check(signal: AbortSignal, change?: Control): Promise<string> {
  const dir = ownedTempDir('chronolog-split-')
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

it('holds in every order of messages and crashes', async ({ signal }) => {
  const said = await check(signal)
  expect(said).toContain('No error has been found')
  expect(Number(/([\d,]+) distinct states found/u.exec(said)?.[1]?.replaceAll(',', ''))).toBeGreaterThan(1_000)
}, 600_000)

const CONTROLS: readonly Control[] = [
  { without: 'looking at the attempt', breaks: 'oneAttempt', find: "  if (m.attempt !== s.attempt) return 'drop'\n", put: '' },
  { without: 'dropping what is over', breaks: 'rightRound', find: "  if (m.round < s.round) return 'drop'\n", put: '' },
  { without: 'dropping what is too far ahead', breaks: 'rightRound', find: "  if (m.round > s.round + 1) return 'drop'\n", put: '' },
  { without: 'waiting for everybody', breaks: 'fromAll', find: "  if (s.heard < s.others) return 'wait'\n", put: '' },
  { without: 'the messages on disk before the next ones leave', breaks: 'oneMessage', find: "  return 'store'\n", put: "  return 'step'\n" },
  // Rules of the seat and not of a function: the seed is on disk before anything leaves, and the engine gets what is there
  { without: 'the seed on disk', breaks: 'oneMessage', in: MODEL, find: "  engine = SEED\n  here = NONE\n", put: "  engine = SEED + crashes\n  here = NONE\n" },
  { without: 'taking from disk what was stored', breaks: 'oneMessage', in: MODEL, find: 'stored > round ? disk : here', put: 'here.p > 0 && here.q > 0 ? here : disk' },
  { without: 'the sealed output on disk', breaks: 'oneOutput', find: "    if (!s.closed) return 'close'\n", put: '' },
  { without: 'waiting until two agreed', breaks: 'oneGiven', find: "  if (agreed === 'nothing') return 'keep'\n", put: '' },
  { without: 'looking at which output was agreed on', breaks: 'oneGiven', find: "  if (agreed === 'another') return 'keep'\n", put: '' },
  // The log's own rule, which GroupLife-after takes away too
  { without: 'that what is done stays done', breaks: 'oneGiven', in: MODEL, find: "  if (attempt === 2 || agreed !== 0) return\n  attempt = 2\n", put: "  if (attempt === 2) return\n  agreed = 0\n  attempt = 2\n" },
  { without: 'heeding the check', breaks: 'checkedFirst', find: "  if (s.says === 'wrong') return 'stop'\n  if (s.says === 'right') {\n", put: "  if (s.says !== 'going') {\n" },
]
for (const control of CONTROLS) {
  it.concurrent(`breaks ${control.breaks} without ${control.without}`, async ({ signal }) => {
    expect(await check(signal, control)).toContain(`Invariant ${control.breaks} is violated`)
  }, 600_000)
}
