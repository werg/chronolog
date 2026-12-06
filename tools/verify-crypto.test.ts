import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { expect, it } from 'vitest'

function run(mode: string) {
  const dir = mkdtempSync(join(tmpdir(), 'crypto-runner-'))
  try {
    writeFileSync(join(dir, 'package.json'), '{"type":"commonjs"}\n')
    const stub = `#!${process.execPath}
const fs = require('node:fs');
const path = process.argv.at(-1);
const mode = ${JSON.stringify(mode)};
if (path.endsWith('.spthy')) {
  const names = [...fs.readFileSync(path, 'utf8').matchAll(/^lemma\\s+(\\w+)\\s*:/gm)].map(m => m[1]);
  for (const name of mode === 'missing-lemma' ? names.slice(1) : names) console.log(name + ' (all-traces): ' + (mode === 'false' ? 'falsified - found trace' : 'verified (1 steps)'));
  if (mode === 'warning') console.log('WARNING: 1 wellformedness check failed!');
  if (mode === 'stderr-warning') console.error('WARNING: 1 wellformedness check failed!');
} else if (mode !== 'missing-query') console.log('RESULT query is ' + (mode === 'unknown' ? 'unknown' : mode === 'false-query' ? 'false' : 'true') + '.');
if (mode === 'exit-error') process.exit(1);
`
    for (const tool of ['tamarin-prover', 'proverif']) writeFileSync(join(dir, tool), stub, { mode: 0o755 })
    return spawnSync(process.execPath, [resolve('tools/verify-crypto.mjs'), '--require-tools'], {
      env: { ...process.env, PATH: `${dir}:/usr/bin:/bin` }, encoding: 'utf8',
    })
  } finally { rmSync(dir, { recursive: true, force: true }) }
}

// These stub executables use POSIX shebangs. The native proof workflow runs them on Linux.
it.skipIf(process.platform === 'win32')('requires explicit successful proof results, even when native tools exit zero', () => {
  const success = run('true')
  expect(success.status, success.stdout + success.stderr).toBe(0)
  for (const mode of ['false', 'warning', 'stderr-warning', 'unknown', 'false-query', 'missing-lemma', 'missing-query', 'exit-error']) expect(run(mode).status, mode).not.toBe(0)
})

it('requires native tools by default and labels an explicitly partial run incomplete', () => {
  for (const flags of [[], ['--require-tools'], ['--allow-missing-tools']]) {
    const result = spawnSync(process.execPath, [resolve('tools/verify-crypto.mjs'), ...flags], {
      env: { ...process.env, PATH: '' }, encoding: 'utf8',
    })
    expect(result.status).toBe(flags.includes('--allow-missing-tools') ? 0 : 1)
    expect(result.stdout).toContain('INCOMPLETE: 0 proof files verified; 8 skipped')
    expect(result.stdout).not.toContain('[verify:crypto] COMPLETE:')
  }
})
