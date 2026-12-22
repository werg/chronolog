// Vitest reporter: how many errors no test file owns (an unhandled rejection, a lost worker). A run
// with one says nothing certain about any of its files, so none of them is stored.
import { writeFileSync } from 'node:fs'
import process from 'node:process'

export default class UnownedErrors {
  onTestRunEnd(_modules, errors, reason) {
    writeFileSync(/** @type {string} */ (process.env.CHRONOLOG_TRACE_REPORT), JSON.stringify({ unowned: errors.length, reason }))
  }
}
