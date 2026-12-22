#!/usr/bin/env node
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { checkModels, checkReport, runVitest, testFiles } from './lib/verification-report.mjs'

const { values } = parseArgs({ options: { list: { type: 'boolean' } } })

const files = testFiles()
if (values.list) {
  process.stdout.write(JSON.stringify({ fast: files, excluded: [] }, null, 2) + '\n')
  process.exit(0)
}

const results = runVitest(['--no-file-parallelism'])
const verified = checkReport(results, files)
checkModels(verified)
const tests = [...verified.values()].reduce((n, { size }) => n + size, 0)
process.stdout.write(`Verified ${tests} assertions across ${verified.size} files without skips\n`)
