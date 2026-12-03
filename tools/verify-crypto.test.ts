import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { expect, it } from 'vitest'

function run(mode: string) {
  const dir = mkdtempSync(join(tmpdir(), 'crypto-runner-'))
  try {
    const stub = `#!${process.execPath}
const fs = require('node:fs');
const path = process.argv.at(-1);
if (path.endsWith('.spthy')) {
  const names = [...fs.readFileSync(path, 'utf8').matchAll(/^lemma\\s+(\\w+)\\s*:/gm)].map(m => m[1]);
  for (const name of names) console.log(name + ' (all-traces): ' + (${JSON.stringify(mode)} === 'false' ? 'falsified - found trace' : 'verified (1 steps)'));
  if (${JSON.stringify(mode)} === 'warning') console.log('WARNING: 1 wellformedness check failed!');
} else console.log('RESULT query is ' + (${JSON.stringify(mode)} === 'unknown' ? 'unknown' : 'true') + '.');
`
    for (const tool of ['tamarin-prover', 'proverif']) writeFileSync(join(dir, tool), stub, { mode: 0o755 })
    return spawnSync(process.execPath, [resolve('tools/verify-crypto.mjs'), '--require-tools'], {
      env: { ...process.env, PATH: `${dir}:/usr/bin:/bin` }, encoding: 'utf8',
    })
  } finally { rmSync(dir, { recursive: true, force: true }) }
}

it('requires explicit successful proof results, even when native tools exit zero', () => {
  expect(run('true').status).toBe(0)
  for (const mode of ['false', 'warning', 'unknown']) expect(run(mode).status).not.toBe(0)
})

it('can require native tools instead of counting missing tools as success', () => {
  const result = spawnSync(process.execPath, [resolve('tools/verify-crypto.mjs'), '--require-tools'], {
    env: { ...process.env, PATH: '' }, encoding: 'utf8',
  })
  expect(result.status).toBe(1)
  expect(result.stdout).toContain('0 proof files verified; 5 skipped')
})
