// Vitest's V8 coverage provider, able to leave out and put back test files. V8's raw report of each
// test file is kept in CHRONOLOG_TRACE_COVERAGE, and the reports named in CHRONOLOG_TRACE_REUSED
// (files whose pass is reused, or that an earlier part of this run executed) join the run's own
// before anything is merged. The totals and thresholds are thus computed from every file's report
// by the unmodified provider, as when one run executes them all.
import v8 from '@vitest/coverage-v8'
import { readFileSync, writeFileSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import process from 'node:process'

const root = process.cwd()
const { CHRONOLOG_TRACE_COVERAGE: kept = '', CHRONOLOG_TRACE_REUSED: reused = '' } = process.env

/** The file name a test file's raw report is kept under. */
export const reportName = file => file.replace(/[^\w.-]/gu, '+') + '.json'

export default {
  ...v8,
  async getProvider() {
    const provider = /** @type {any} */ (await v8.getProvider())
    const { onAfterSuiteRun, generateCoverage } = provider
    provider.onAfterSuiteRun = function (meta) {
      onAfterSuiteRun.call(this, meta)
      if (!meta.coverage) return
      const [file, ...others] = meta.testFiles.map(path => relative(root, path).split(sep).join('/'))
      if (others.length) throw new Error('A coverage report covers several test files')
      const portable = { ...meta, testFiles: [file], coverage: { result: meta.coverage.result.map(script => ({ ...script, url: script.url.replace(root, '<root>') })) } }
      writeFileSync(join(kept, reportName(file)), JSON.stringify(portable))
    }
    provider.generateCoverage = function (context) {
      if (reused === '') return this.createCoverageMap() // a part of the run: the last one reports
      for (const path of JSON.parse(readFileSync(reused, 'utf8'))) {
        const meta = JSON.parse(readFileSync(path, 'utf8'))
        for (const script of meta.coverage.result) script.url = script.url.replace('<root>', root)
        onAfterSuiteRun.call(this, { ...meta, testFiles: meta.testFiles.map(file => join(root, file)) })
      }
      // Every test file is in: files none of them loads count too
      return generateCoverage.call(this, { ...context, allTestsRun: true })
    }
    if (reused === '') provider.reportCoverage = function () { return this.cleanAfterRun() }
    return provider
  },
}
