#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import { readFileSync, lstatSync } from 'node:fs'
import { resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const root = resolve(import.meta.dirname, '..')
const source = /^(?:packages\/[^/]+\/(?:src|wasm|assets|c)\/|protocols\/(?:src|abi)\/|rust\/|specs\/lean\/wasi-checker\/src\/|proofs\/(?:common|sequence)\/).+\.(?:tsx?|[cm]?js|wasm|c|h|rs)$/u
const fixture = /(?:\.(?:test|integration|generated|d)\.ts$|\/tests?\/|\/fixtures?\/|-fixture\.ts$|\/vendor\/|\/version\.ts$)/u
const implementation = /^packages\/verify\/src\/(?!tla(?:-specs|-runner)\.test|lean-cert\.test).+\.test\.ts$/u
const native = /^packages\/verify\/src\/native-.+\.integration\.ts$/u
const model = /^specs\/tla\/[^/]+\.(?:tla|cfg)$/u
const laws = /^specs\/lean\/ChronologCore\.lean$/u
const symbolic = /^specs\/crypto\/[^/]+\.(?:pv|spthy)$/u

// Requirements accumulate. For instance, a key-group state transition needs
// both protocol models and a real implementation test. Deletions trigger rules
// but cannot serve as evidence for any of them.
export function requirements(changed, evidence) {
  const code = changed.filter(path => source.test(path) && !fixture.test(path))
  const checks = []
  function requireFor(label, triggers, accepts, hint) {
    const inputs = code.filter(path => triggers.some(pattern => pattern.test(path)))
    if (inputs.length) checks.push({ label, inputs, evidence: evidence.filter(path => accepts.test(path)), hint })
  }
  requireFor('implementation', [/^(?!packages\/verify\/(?:src\/(?:lean|tla)\.ts$|wasm\/)|specs\/lean\/wasi-checker\/)/u],
    implementation, 'exercise the behavior in packages/verify/src/*.test.ts')
  requireFor('state machine', [
    /^protocols\//u,
    /^packages\/authority\/src\/settlement\./u,
    /^packages\/materializer\/src\/(?:scoped-interpretation|std\/programs\/interpretation)\./u,
    /^packages\/kernel\/src\/(?:domain-fold|consensus-state)/u,
    /^packages\/materializer\/src\/(?:kernel(?:-seals)?\.|settlement-|partition-|replay-|interpretation-)/u,
    /^packages\/materializer\/src\/std\/programs\/(?:admission|builders|groups|seals|branches)\./u,
    /^packages\/peer-session\/src\/(?:consensus|datalog-authority|admission\.|key-groups\.|snapshot-fsm|settlement|log-session\.|control-plane)/u,
    /^packages\/protocol\/src\/(?:partition|interpretation|seals-|builders-|authority-model)/u,
  ], model, 'update the TLA+ model and its mutation checks')
  requireFor('symbolic protocol', [
    /^packages\/crypto\/src\//u,
    /^packages\/protocol\/src\/(?:mldsa|invitation)/u,
    /^packages\/peer-session\/src\/(?:key-groups|wrap-keys|sealed-boxes|lockbox-set|secure-channel|fork-recipients)/u,
    /^packages\/materializer\/src\/key-exposure/u,
  ], symbolic, 'update the Tamarin or ProVerif model')
  requireFor('core laws', [
    /^packages\/kernel\/src\/domain-fold/u,
    /^packages\/materializer\/src\/(?:scoped-interpretation|std\/programs\/interpretation)\./u,
    /^packages\/protocol\/src\/(?:interpretation|partition)\./u,
    /^packages\/materializer\/src\/(?:interpretation-program|interpreter-strategy|partition-policy|replay-derivation|replay-sequence|sorted-inputs)\./u,
  ], laws, 'update ChronologCore.lean and regenerate the export')
  requireFor('native consensus', [
    /^protocols\//u,
    /^packages\/peer-session\/src\/consensus(?:-driver|-config)?\.ts$/u,
    /^packages\/materializer\/(?:wasm\/engine|src\/(?:native-protocol|protocol-(?:wasi|step|engine|delta)))/u,
  ], native, 'exercise the native and WASI profiles in native-*.integration.ts')
  requireFor('Lean verifier', [/^specs\/lean\/wasi-checker\/src\//u, /^packages\/verify\/(?:src\/lean\.ts|wasm\/)/u],
    /^packages\/verify\/src\/lean-cert\.test\.ts$/u, 'update lean-cert.test.ts')
  requireFor('TLA verifier', [/^packages\/verify\/src\/tla\.ts$/u],
    /^packages\/verify\/src\/tla-runner\.test\.ts$/u, 'update tla-runner.test.ts')
  return checks
}

export function changedPaths(base, cwd = root) {
  const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8' })
  const paths = (...args) => git(...args).split('\0').filter(Boolean)
  const ref = git('rev-parse', '--verify', '--end-of-options', base + '^{commit}').trim()
  const ancestor = git('merge-base', ref, 'HEAD').trim()
  const diff = ['diff', '--no-renames', '--name-only', '-z']
  const added = paths('ls-files', '--others', '--exclude-standard', '-z')
  // A chmod, blank file, whitespace edit or a diff that only removes assertions
  // cannot supply coverage. Keep file names intact even when they contain tabs.
  const modified = paths('diff', '--no-renames', '--numstat', '-z', '--ignore-all-space', '--ignore-blank-lines',
    '--diff-filter=AM', ancestor, '--')
    .filter(row => /^[1-9]\d*\t/u.test(row))
    .map(row => row.slice(row.indexOf('\t', row.indexOf('\t') + 1) + 1))
  const evidence = [...modified, ...added].filter(path => {
    if (![implementation, native, model, laws, symbolic, /\.test\.ts$/u].some(pattern => pattern.test(path))) return false
    const file = resolve(cwd, path)
    return lstatSync(file).isFile() && readFileSync(file, 'utf8').trim().length > 0
  })
  return { changed: [...paths(...diff, ancestor, '--'), ...added], evidence }
}

if (resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({ options: { base: { type: 'string', default: 'origin/main' } } })
  const { changed, evidence } = changedPaths(values.base)
  const checks = requirements(changed, evidence)
  console.log(`Verification review against ${values.base} (${changed.length} paths)`)
  for (const check of checks) {
    if (check.evidence.length) console.log(`  ${check.label}: ${check.evidence.join(', ')}`)
    else {
      console.error(`Missing ${check.label} coverage for ${check.inputs.join(', ')}. Please ${check.hint}.`)
      process.exitCode = 1
    }
  }
  if (!checks.length) console.log('No covered production paths changed. Suite checks still apply.')
}
