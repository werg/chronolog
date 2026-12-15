import console from 'node:console'
import { readFileSync, writeFileSync } from 'node:fs'
import process from 'node:process'
import { inventory, isCargoCase, mergeMutationReports, mutationShards } from './lib/mutations.mjs'

const [command, value] = process.argv.slice(2)
const cases = inventory()
const shards = mutationShards(cases, 12)
if (command === 'matrix') {
  console.log(JSON.stringify(shards.map((group, shard) => ({
    shard, lean: group.some(c => c.group === 'proofs'), rust: group.some(isCargoCase),
  }))))
} else if (command === 'ids' && shards[Number(value)]) {
  console.log(shards[Number(value)].map(c => c.id).join(','))
} else if (command === 'merge') {
  const reports = shards.map((_, i) => JSON.parse(readFileSync('artifacts/mutations-' + i + '.json', 'utf8')))
  const summary = mergeMutationReports(cases, reports)
  writeFileSync('artifacts/mutations.json', JSON.stringify(summary, null, 2) + '\n')
  console.log(summary.killed + '/' + summary.total + ' mutations killed')
} else {
  throw new Error('Expected matrix, ids <index> or merge')
}
