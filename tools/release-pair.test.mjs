import { URL } from 'node:url'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { execFileSync } from 'node:child_process'

const workflow = readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8')
const gate = workflow.split('  release-approval:\n')[1]?.split('  publish-packages:\n')[0] ?? ''
const publish = workflow.split('  publish-packages:\n')[1]?.split('\n  published')[0] ?? ''

test('the publisher needs a separate paired release check at a fixed verifier commit', () => {
  assert.match(gate, /repository: werg\/tendriller\s+ref: [a-f0-9]{40}\b/)
  assert.match(gate, /node scripts\/hosted-release.mjs stage-chronolog chronolog.json/)
  assert.match(gate, /id-token: write/)
  assert.match(publish, /needs: \[release-plan, portable-evidence, release-approval\]/)
  assert.match(publish, /APPROVED_ARCHIVES: \$\{\{ needs.release-approval.outputs.archives \}\}/)
  assert.match(publish, /\[\[ "\$existing" == "\$integrity" \]\] \|\| exit 1/)
})

test('the npm job rejects even a single changed archive before publishing', t => {
  const dir = mkdtempSync(join(tmpdir(), 'paired-release-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const fingerprint = gate.match(/archives=\$\((find evidence .+)\)"/)?.[1]
  assert.ok(fingerprint)
  assert.ok(publish.includes(fingerprint))
  const run = script => execFileSync('bash', ['-euo', 'pipefail', '-c', script], { cwd: dir, encoding: 'utf8' }).trim()
  run('mkdir evidence')
  const archive = join(dir, 'evidence', 'one.tgz')
  writeFileSync(archive, 'verified')
  const digest = run(fingerprint)
  assert.match(digest, /^[0-9a-f]{64}$/)
  const check = publish.split('\n').find(line => line.includes('find evidence '))
  const verify = () => run('APPROVED_ARCHIVES=' + digest + '\n' + check)
  verify()
  writeFileSync(archive, 'different')
  assert.throws(verify)
})

test('only the main release environment stages packages before independent verification', () => {
  assert.match(gate, /environment: release/)
  assert.ok(gate.includes("github.ref == 'refs/heads/main'"))
  assert.ok(gate.indexOf('node scripts/hosted-release.mjs stage-chronolog') > gate.indexOf('path: chronolog.json'))
  assert.match(workflow, /needs: \[release-approval, publish-packages, verify-registry\]/)
  assert.match(workflow, /needs.release-approval.outputs.candidate/)
  assert.match(workflow, /hosted-release.mjs record-chronolog chronolog.json/)
  assert.doesNotMatch(workflow, /RELEASE_EXECUTOR|RELEASE_MODE/)
})
