#!/usr/bin/env node
// The release's portable tests, whole: on each OS every test file ran in exactly one shard.
//
//   node tools/check-release-tests.mjs <reports dir> <os id>...   (portable-<os id>-<shard>.json)
import console from 'node:console'
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { testFiles } from './lib/verification-report.mjs'

/**
 * @param {{ success: boolean, testResults: { name: string, status: string }[] }[]} reports one OS's shards
 * @param {string[]} files
 */
export function checkShards(reports, files) {
  const seen = new Set()
  for (const report of reports) {
    if (report.success !== true) throw new Error('A shard failed')
    for (const { name, status } of report.testResults) {
      const path = name.replaceAll('\\', '/')
      // The checkout's place differs by OS; the longest repository path it can be is the file
      const file = files.filter(file => path.endsWith('/' + file)).sort((a, b) => b.length - a.length)[0]
      if (file === undefined) throw new Error('Unknown test file: ' + name)
      if (status !== 'passed') throw new Error(`${file} failed`)
      if (seen.has(file)) throw new Error(`${file} ran in more than one shard`)
      seen.add(file)
    }
  }
  const missing = files.filter(file => !seen.has(file))
  if (missing.length) throw new Error('Test files in no shard: ' + missing.join(', '))
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [dir, ...systems] = process.argv.slice(2)
  if (dir === undefined || systems.length === 0) throw new Error('Expected <reports dir> <os id>...')
  const files = testFiles()
  for (const os of systems) {
    const names = readdirSync(dir).filter(name => name.startsWith(`portable-${os}-`) && name.endsWith('.json'))
    checkShards(names.map(name => JSON.parse(readFileSync(join(dir, name), 'utf8'))), files)
    console.log(`${os}: ${files.length} test files, each in one of ${names.length} shards`)
  }
}
