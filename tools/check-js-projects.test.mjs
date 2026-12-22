import assert from 'node:assert/strict'
import test from 'node:test'
import { uncovered } from './check-js-projects.mjs'

test('a JavaScript file no project includes is reported; checked and exempt files are not', () => {
  const files = ['tools/checked.mjs', 'scripts/new.mjs', 'test/fixtures/registry/b73a4cd.mjs']
  assert.deepEqual(uncovered(files, new Set(['tools/checked.mjs'])), ['scripts/new.mjs'])
})
