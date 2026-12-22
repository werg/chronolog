import { URL } from 'node:url'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { checkShards } from './check-release-tests.mjs'

const workflow = readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8')
const publish = workflow.split('  publish-packages:\n')[1]?.split('\n  verify-registry:')[0] ?? ''

test('publish-packages gates on the plan, preflight, every portable test shard and the evidence, with OIDC and provenance checks', () => {
  const needs = publish.match(/^ {4}needs: \[([^\]]*)\]/m)?.[1].split(',').map(job => job.trim()) ?? []
  for (const job of ['release-plan', 'preflight', 'portable-tests', 'portable-complete', 'portable-evidence']) assert.ok(needs.includes(job), `publish-packages needs ${job}`)
  assert.match(publish, /environment: release/)
  assert.match(publish, /id-token: write/)
  assert.ok(publish.includes("github.repository == 'werg/chronolog'"))
  assert.ok(publish.includes("github.ref == 'refs/heads/main'"))
  assert.match(publish, /\.source == \$sha and \.dirty == false/)
  assert.match(publish, /\[\[ "\$existing" == "\$integrity" \]\] \|\| exit 1/)
})

test('release workflow avoids circular release-approval self-gating and legacy executor flags', () => {
  assert.doesNotMatch(workflow, /\brelease-approval:/)
  assert.doesNotMatch(workflow, /RELEASE_EXECUTOR|RELEASE_MODE/)
})

test('each release shard runs its own part: together every test file once per OS, and none stored', () => {
  const run = /run: (pnpm test:fast .*--shard=.*)/.exec(workflow)?.[1] ?? ''
  // `pnpm run x -- --flag` passes the `--` on, and Vitest reads what follows as file names
  assert.match(run, /^pnpm test:fast --shard=\$\{\{ matrix\.shard \}\}\/4 /)
  assert.doesNotMatch(workflow, /check-files\.mjs|actions\/cache/)
  const report = (root, ...files) => ({ success: true, testResults: files.map(file => ({ name: root + file, status: 'passed' })) })
  const files = ['packages/a/src/x.test.ts', 'packages/a/tools/y.test.ts', 'tools/y.test.ts']
  const good = [report('/w/', files[0]), report('/w/', files[1], files[2])]
  assert.doesNotThrow(() => checkShards(good, files))
  assert.doesNotThrow(() => checkShards([report('D:\\w\\', files[0].replaceAll('/', '\\'), files[1]), report('D:/w/', files[2])], files))
  assert.throws(() => checkShards([good[0]], files), /in no shard: packages\/a\/tools\/y\.test\.ts, tools\/y\.test\.ts/)
  assert.throws(() => checkShards([...good, good[0]], files), /more than one shard/)
  assert.throws(() => checkShards([good[0], { ...good[1], success: false }], files), /failed/)
  assert.throws(() => checkShards([...good, report('/w/', 'other.test.ts')], files), /Unknown test file/)
  assert.throws(() => checkShards([], files), /in no shard/)
})
