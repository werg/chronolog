import { URL } from 'node:url'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const workflow = readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8')
const publish = workflow.split('  publish-packages:\n')[1]?.split('\n  verify-registry:')[0] ?? ''

test('publish-packages gates on the plan, preflight, every portable test shard and the evidence, with OIDC and provenance checks', () => {
  const needs = publish.match(/^ {4}needs: \[([^\]]*)\]/m)?.[1].split(',').map(job => job.trim()) ?? []
  for (const job of ['release-plan', 'preflight', 'portable-tests', 'portable-evidence']) assert.ok(needs.includes(job), `publish-packages needs ${job}`)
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
