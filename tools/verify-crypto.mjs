#!/usr/bin/env node
/** Run every off-log protocol proof. Only --allow-missing-tools permits an incomplete run. */
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { ownedTempDir } from './lib/owned-temp.mjs'
import { join, resolve } from 'node:path'
import process from 'node:process'

const cryptoDir = resolve(import.meta.dirname, '../specs/crypto')
const flags = process.argv.slice(2)
if (flags.length > 1 || flags.some(flag => !['--require-tools', '--allow-missing-tools'].includes(flag))) {
  throw new Error('Usage: verify-crypto.mjs [--require-tools | --allow-missing-tools]')
}

// Check both directions. Discovery alone would silently accept a deleted proof file.
const obligations = {
  'key_chain_and_groups.spthy': 5,
  'group_lockbox.spthy': 4,
  'treekem_epochs.spthy': 2,
  'branch_scope_isolation.spthy': 2,
  'anonymous_envelopes.pv': 1,
  'key_exposure.pv': 1,
  'mlkem_secrecy.pv': 1,
  'group_recipient.pv': 2,
  'opaque_partition_settlement.pv': 3,
  'link_key.pv': 3,
}
const models = /** @type {string[]} */ (readdirSync(cryptoDir, { recursive: true })).filter(name => /\.(pv|spthy)$/u.test(name)).sort()
for (const name of models) {
  if (!Object.hasOwn(obligations, name)) throw new Error(`Unregistered proof file: ${name}. Update obligations in tools/verify-crypto.mjs.`)
}
for (const name of Object.keys(obligations)) {
  if (!models.includes(name)) throw new Error(`Missing proof file: ${name}`)
}

// Require a specific refutation from each temporary model, never just a nonzero exit.
const controls = {
  'branch_scope_isolation.spthy': {
    replace: 'Out(aenc(<$LChild, ~kChild>, pkC))',
    with: 'Out(aenc(<$LChild, ~kChild>, pkC)), Out(aenc(<$LParent, ~kParent>, pkC))',
    refuted: 'child_grant_never_leaks_parent_content (all-traces)',
  },
  'group_lockbox.spthy': {
    replace: 'OnlySuite(suite), ',
    with: '',
    refuted: 'lockbox_sole_post_quantum_suite (all-traces)',
  },
  'opaque_partition_settlement.pv': {
    replace: 'if digest(groupId, ct) = d then',
    with: '',
    refuted: 'event(DigestAccepted(groupId, ct)) ==> event(Settled(groupId, ct))',
  },
  // An answerer that takes the link as confirmed without opening the offerer's first record
  'link_key.pv': {
    replace: '  let m = open(record, lane(k, toAnswerer)) in\n',
    with: '',
    refuted: 'event(AnswererConfirms(a, b, t, k)) ==> event(OffererAccepts(a, b, t, k))',
  },
}

// ProVerif prints free names with [] and renumbers variables. Compare the actual
// query, including its conclusion, rather than counting lines ending in "true".
function queryId(text) {
  const names = new Map()
  return text.replaceAll('[]', '').replace(/\b(\w+)_\d+\b/gu, (variable, name) => {
    if (names.has(name) && names.get(name) !== variable) throw new Error('inconsistent query variable')
    names.set(name, variable)
    return name
  }).replace(/\s+/gu, '')
}

function declarations(source, tamarin) {
  if (tamarin) {
    const text = source.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/gu, '')
    return [...text.matchAll(/\blemma\s+(\w+)\s*:\s*(exists-trace|all-traces)?/gu)]
      .map(([, name, kind]) => `${name} (${kind ?? 'all-traces'})`)
  }
  // This suite uses one obligation per query declaration or a choice process.
  const text = source.replace(/\(\*[\s\S]*?\*\)/gu, '')
  const queries = [...text.matchAll(/\bquery\s+([^.]+)\./gu)]
    .map(([, query]) => query.split(';').at(-1).trim().replace(/^attacker\b/u, 'not attacker'))
  if (/\bchoice\s*\[/u.test(text)) queries.push('Observational equivalence')
  return queries.map(queryId)
}

function check(path, tool, claims, refuted) {
  const tamarin = tool === 'tamarin-prover'
  const args = tamarin ? ['--quit-on-warning', '--prove', path] : [path]
  const result = spawnSync(tool, args, { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 300_000 })
  const output = `${result.stdout ?? ''}\n${result.stderr ?? ''}`
  console.log(output)
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(`checker exited ${result.status ?? result.signal}`)
  if (/wellformedness checks? failed/iu.test(output)) throw new Error('wellformedness check failed')

  const pending = new Set(claims)
  if (refuted && !pending.has(refuted)) throw new Error('negative control no longer names a declared claim')
  const lines = tamarin
    ? output.match(/^[ \t]*\w+ \((?:all-traces|exists-trace)\):.*$/gmu) ?? []
    : output.match(/^[ \t]*RESULT\b.*$/gmu) ?? []
  for (const line of lines) {
    const verdict = tamarin
      ? /^(.+): (verified|falsified - found trace) \(\d+ steps?\)$/u.exec(line.trim())
      : /^RESULT (.+) is (true|false)\.$/u.exec(line.trim())
    if (!verdict) throw new Error(`inconclusive or malformed result: ${line}`)
    const claim = tamarin ? verdict[1] : queryId(verdict[1])
    if (!pending.delete(claim)) throw new Error(`unexpected or duplicate result: ${line}`)
    const passed = verdict[2] === 'verified' || verdict[2] === 'true'
    const expectedPass = claim !== refuted
    if (passed !== expectedPass) throw new Error(`unexpected verdict: ${line}`)
  }
  if (pending.size) throw new Error(`missing proof results: ${[...pending].join(', ')}`)
}

let ran = 0
let skipped = 0
let failed = 0
for (const model of models) {
  const tamarin = model.endsWith('.spthy')
  const tool = tamarin ? 'tamarin-prover' : 'proverif'
  const path = join(cryptoDir, model)
  const source = readFileSync(path, 'utf8')
  const claims = declarations(source, tamarin)
  if (new Set(claims).size !== claims.length || claims.length !== obligations[model]) {
    throw new Error(`${model}: expected ${obligations[model]} unique obligations. Check declarations and update the inventory.`)
  }
  try {
    console.log(`[${tool}] verifying ${model}...`)
    check(path, tool, claims)
    const control = controls[model]
    if (control) {
      console.log(`[${tool}] negative control for ${model}: expect ${control.refuted} to fail`)
      const dir = ownedTempDir('crypto-control-')
      try {
        const mutated = join(dir, model)
        if (source.split(control.replace).length !== 2) throw new Error('expected exactly one negative-control edit')
        writeFileSync(mutated, source.replace(control.replace, control.with))
        check(mutated, tool, claims, tamarin ? control.refuted : queryId(control.refuted))
      } finally { rmSync(dir, { recursive: true, force: true }) }
    }
    ran++
  } catch (error) {
    if (error.code === 'ENOENT' && error.path === tool) {
      skipped++
      console.log(`[${tool}] not found on PATH, skipping ${model}.`)
    } else {
      failed++
      console.error(`[${tool}] FAILED ${model}: ${error.message}`)
    }
  }
}
if (failed || (skipped && !flags.includes('--allow-missing-tools'))) process.exitCode = 1
const status = failed > 0 ? 'FAILED' : skipped > 0 ? 'INCOMPLETE' : 'COMPLETE'
console.log(`[verify:crypto] ${status}: ${ran} proof files verified; ${skipped} skipped; ${failed} failed.`)
