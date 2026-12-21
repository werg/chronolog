#!/usr/bin/env node
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { checkInventory, checkReport, runVitest } from './lib/verification-report.mjs'

const root = resolve(import.meta.dirname, '..')
const { values } = parseArgs({ options: { list: { type: 'boolean' } } })

function discover(dir) {
  const files = []
  for (const entry of readdirSync(join(root, dir), { withFileTypes: true })) {
    if (['node_modules', 'dist', 'artifacts', 'vendor'].includes(entry.name)) continue
    const path = dir + '/' + entry.name
    if (entry.isDirectory()) files.push(...discover(path))
    else if (path.endsWith('.test.ts')) files.push(path)
  }
  return files
}

const files = ['packages', 'test', 'tools'].flatMap(discover).sort()
if (values.list) {
  process.stdout.write(JSON.stringify({ fast: files, excluded: [] }, null, 2) + '\n')
  process.exit(0)
}

const results = runVitest(['--no-file-parallelism'])
const verified = checkReport(results, files)
checkInventory(verified)
if (verified.size < 402 || results.numPassedTests < 2640) throw new Error('Full test inventory below baseline')
process.stdout.write(`Verified ${results.numPassedTests} assertions across ${verified.size} files without skips\n`)
