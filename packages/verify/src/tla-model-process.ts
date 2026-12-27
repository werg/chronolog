// Checks one model of specs/tla for tla-specs.test.ts, in a process of its own: the search never lets go of its thread.
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import process from 'node:process'
import { runTlaCheck } from './tla.js'

const [root, name, maxStates, maxDepth] = process.argv.slice(2) as [string, string, string, string]
const [source, config] = await Promise.all([
  readFile(resolve(root, `${name.split('-')[0]}.tla`), 'utf8'),
  readFile(resolve(root, `${name}.cfg`), 'utf8'),
])
const { verdict, reason, violationName } = await runTlaCheck({ source, config, maxStates: Number(maxStates), maxDepth: Number(maxDepth) })
process.stdout.write(JSON.stringify({ verdict, reason, violationName }))
