#!/usr/bin/env node
import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { checkReport, runVitest } from './lib/verification-report.mjs'

const root = resolve(import.meta.dirname, '..')
const { values } = parseArgs({ options: { list: { type: 'boolean' }, native: { type: 'boolean' } } })

function discover(dir) {
  const files = []
  for (const entry of readdirSync(join(root, dir), { withFileTypes: true })) {
    if (['node_modules', 'dist', 'artifacts', 'vendor'].includes(entry.name)) continue
    const path = dir + '/' + entry.name
    if (entry.isDirectory()) files.push(...discover(path))
    else if (values.native ? path.endsWith('.integration.ts') : path.endsWith('.test.ts')) files.push(path)
  }
  return files
}

// The browser worker is explicitly qualified in the Playwright workflow. Any
// other integration suite must be picked up by the native Vitest configuration.
const browser = 'packages/verify/src/browser-consensus.integration.ts'
const files = values.native ? discover('packages/verify/src').filter(file => file !== browser).sort()
  : ['packages', 'test', 'tools'].flatMap(discover).sort()
if (values.list) {
  process.stdout.write(JSON.stringify(values.native ? { native: files, browser: [browser] } : { fast: files, excluded: [] }, null, 2) + '\n')
  process.exit(0)
}

const results = runVitest(values.native ? ['--config', 'vitest.protocols.config.ts'] : ['--no-file-parallelism'])
const verified = checkReport(results, files)
if (values.native && (verified.size < 6 || results.numPassedTests < 23)) throw new Error('Native coverage below baseline')
if (!values.native && verified.size < 478) throw new Error('Full test inventory below baseline')
process.stdout.write(`Verified ${results.numPassedTests} assertions across ${verified.size} files without skips\n`)
