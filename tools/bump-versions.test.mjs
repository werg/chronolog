import assert from 'node:assert/strict'
import test from 'node:test'
import { cutChangelog, nextVersion } from './bump-versions.mjs'

test('nextVersion increments patch, minor, major, and explicit semver', () => {
  assert.equal(nextVersion('0.2.0', 'patch'), '0.2.1')
  assert.equal(nextVersion('0.2.0', 'minor'), '0.3.0')
  assert.equal(nextVersion('0.2.0', 'major'), '1.0.0')
  assert.equal(nextVersion('0.2.0', '1.0.0-rc.1'), '1.0.0-rc.1')
})

test('cutChangelog promotes Unreleased into a dated release section and stays idempotent', () => {
  const input = `# Changelog\n\n## Unreleased\n\n### Outer shell\n\n- Added CLI.\n\n### On-log modules\n\n- Added checks.\n\n## [0.1.0] - 2026-12-01\n\n- Initial.\n`
  const first = cutChangelog(input, '0.2.0', '2026-12-07')
  assert.equal(first.changed, true)
  assert.match(first.updated, /^## Unreleased\n\n### Outer shell\n\n### On-log modules\n\n## \[0\.2\.0\] - 2026-12-07\n\n### Outer shell\n\n- Added CLI\./mu)
  assert.match(first.updated, /## \[0\.1\.0\] - 2026-12-01/u)

  const second = cutChangelog(first.updated, '0.2.0', '2026-12-07')
  assert.equal(second.changed, false)
  assert.equal(second.updated, first.updated)
})
