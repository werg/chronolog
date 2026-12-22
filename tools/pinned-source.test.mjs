import assert from 'node:assert/strict'
import test from 'node:test'
import { stripTypeLines } from './lib/pinned-source.mjs'

test('a verbatim program pins its text without whole-line type annotations', () => {
  const plain = 'const a = {\n  root: null,\n};\n'
  assert.equal(stripTypeLines('/** @type {Record<string, unknown>} */\nconst a = {\n  /** @type {string | null} */\n  root: null,\n};\n'), plain)
})

test('any other comment stays part of the program', () => {
  for (const source of [
    '/** A doc comment. */\nconst a = 1;\n',
    '/** @param {string} x */\nconst f = x => x;\n',
    'const a = /** @type {number} */ (1);\n',
    '/** @type {number} */ const a = 1;\n',
  ]) assert.equal(stripTypeLines(source), source)
})
