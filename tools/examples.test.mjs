import assert from 'node:assert/strict'
import test from 'node:test'
import { spawnSync } from 'node:child_process'
import process from 'node:process'
import { fileURLToPath, URL } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))

test('the architecture walkthrough runs: it reads the private notes and stops at the fuel an entry allows', () => {
  const run = spawnSync(process.execPath, ['--import', 'tsx', 'examples/walkthrough.mjs'], { cwd: root, encoding: 'utf8', timeout: 60_000 })
  assert.equal(run.status, 0, run.stderr)
  const report = JSON.parse(run.stdout)
  assert.deepEqual(report.boot1Rtt, { unwrappedLockboxes: 1, privateNotesDecrypted: ['classified-note'] })
  assert.deepEqual(report.fuel, { state: { count: 4 }, status: 'fuel_exhausted', used: 500 })
})
