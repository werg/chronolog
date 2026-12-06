#!/usr/bin/env node
/**
 * Machine-checkable formal verification gate across all layers:
 * - Generated standard-program artifacts (--check staleness verification)
 * - Layer 1: bounded TLA+ model checks (`packages/verify/src/tla-specs.test.ts`, floor >= 45 unique checks)
 * - Layer 2: symbolic Tamarin + ProVerif proofs (`tools/verify-crypto.mjs --require-tools`, floor >= 8)
 * - Layer 4: Lean 4 core proofs (`specs/lean/ChronologCore.lean`, floor >= 46 theorems) +
 *            byte-exact `chronolog-core.export` check + independent `nanoda-lean4.wasm` checker (`lean-cert.test.ts`)
 *
 * Fails closed whenever any tool is missing, any check fails, or any layer drops below its declared floor.
 */
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const FLOORS = Object.freeze({
  tlaChecks: 45,
  cryptoProofs: 8,
  leanCoreTheorems: 46,
  leanCertTests: 1,
})

const args = process.argv.slice(2)
let jsonOutputPath = null
let skipCrypto = false
let skipLean = false
for (let i = 0; i < args.length; i++) {
  const arg = args[i]
  if (arg === '--json') {
    jsonOutputPath = args[++i]
    if (!jsonOutputPath) throw new Error('Missing path after --json')
  } else if (arg === '--skip-crypto') {
    skipCrypto = true
  } else if (arg === '--skip-lean') {
    skipLean = true
  } else {
    throw new Error(`Unknown flag: ${arg}\nUsage: node tools/verify-formal.mjs [--json <path>] [--skip-crypto] [--skip-lean]`)
  }
}

function run(command, commandArgs, label) {
  const res = spawnSync(command, commandArgs, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    timeout: 600_000,
  })
  const output = `${res.stdout ?? ''}${res.stderr ?? ''}`
  if (res.error !== undefined) throw new Error(`[${label}] failed to spawn ${command}: ${res.error.message}`)
  if (res.status !== 0) {
    console.error(output)
    throw new Error(`[${label}] exited with code ${String(res.status ?? res.signal)}`)
  }
  return output
}

const workDir = mkdtempSync(join(tmpdir(), 'chronolog-verify-formal-'))
try {
  // 1. Generated standard-program artifact freshness
  const generators = ['tools/compile-std-programs.mjs']
  for (const script of generators) run(process.execPath, [script, '--check'], script)

  // 2. Layer 1: Bounded TLA+ model checks
  const tlaReportPath = join(workDir, 'tla.json')
  run('pnpm', ['exec', 'vitest', 'run', '--pool=forks', 'packages/verify/src/tla-specs.test.ts', '--reporter=json', `--outputFile=${tlaReportPath}`], 'layer1:tla')
  const tlaReport = JSON.parse(readFileSync(tlaReportPath, 'utf8'))
  const tlaPassed = Number(tlaReport.numPassedTests ?? 0)
  const tlaFailed = Number(tlaReport.numFailedTests ?? 0)
  const tlaAssertions = (tlaReport.testResults ?? []).flatMap(r => r.assertionResults ?? [])
  const tlaUniqueTitles = new Set(tlaAssertions.map(a => a.fullName))
  if (tlaUniqueTitles.size !== tlaAssertions.length) {
    throw new Error(`[layer1:tla] duplicate test titles detected (${tlaUniqueTitles.size} unique vs ${tlaAssertions.length} total)`)
  }
  if (!tlaReport.success || tlaFailed !== 0 || tlaPassed < FLOORS.tlaChecks) {
    throw new Error(`[layer1:tla] expected >= ${FLOORS.tlaChecks} passing checks with 0 failures; got ${tlaPassed} passed, ${tlaFailed} failed`)
  }

  // 3. Layer 2: Symbolic Tamarin + ProVerif crypto proofs
  let cryptoResult
  if (skipCrypto) {
    cryptoResult = { skipped: true, min: FLOORS.cryptoProofs }
  } else {
    const cryptoOut = run(process.execPath, ['tools/verify-crypto.mjs', '--require-tools'], 'layer2:crypto')
    const match = /\[verify:crypto\] (COMPLETE|INCOMPLETE|FAILED): (\d+) proof files verified; (\d+) skipped; (\d+) failed\./u.exec(cryptoOut)
    if (match === null) throw new Error('[layer2:crypto] unable to parse verify-crypto summary')
    const status = match[1]
    const verified = Number(match[2])
    const skipped = Number(match[3])
    const failed = Number(match[4])
    if (status !== 'COMPLETE' || skipped !== 0 || failed !== 0 || verified < FLOORS.cryptoProofs) {
      throw new Error(`[layer2:crypto] expected COMPLETE with >= ${FLOORS.cryptoProofs} proofs, 0 skipped, 0 failed; got ${status} (${verified}/${skipped}/${failed})`)
    }
    cryptoResult = { verified, skipped, failed, min: FLOORS.cryptoProofs }
  }

  // 4. Layer 4: Lean 4 core proofs + export freshness + independent nanoda-lean4.wasm checker
  const leanCertReportPath = join(workDir, 'lean-cert.json')
  run('pnpm', ['exec', 'vitest', 'run', '--pool=forks', 'packages/verify/src/lean-cert.test.ts', '--reporter=json', `--outputFile=${leanCertReportPath}`], 'layer4:lean-cert')
  const leanCertReport = JSON.parse(readFileSync(leanCertReportPath, 'utf8'))
  const leanCertPassed = Number(leanCertReport.numPassedTests ?? 0)
  const leanCertFailed = Number(leanCertReport.numFailedTests ?? 0)
  if (!leanCertReport.success || leanCertFailed !== 0 || leanCertPassed < FLOORS.leanCertTests) {
    throw new Error(`[layer4:lean-cert] expected >= ${FLOORS.leanCertTests} passing tests with 0 failures; got ${leanCertPassed} passed, ${leanCertFailed} failed`)
  }

  let leanCoreResult
  if (skipLean) {
    leanCoreResult = { skipped: true, certTestsPassed: leanCertPassed, min: FLOORS.leanCoreTheorems }
  } else {
    run('lean', ['specs/lean/ChronologCore.lean'], 'layer4:lean')
    const exportOut = run(process.execPath, ['tools/export-core-proof.mjs', '--check'], 'layer4:lean-export')
    const match = /Verified (\d+) core theorems \((\d+) bytes\)/u.exec(exportOut)
    if (match === null) throw new Error(`[layer4:lean-export] unable to parse export summary: ${exportOut}`)
    const coreTheorems = Number(match[1])
    const exportBytes = Number(match[2])
    if (coreTheorems < FLOORS.leanCoreTheorems) {
      throw new Error(`[layer4:lean-export] expected >= ${FLOORS.leanCoreTheorems} core theorems; got ${coreTheorems}`)
    }
    leanCoreResult = { coreTheorems, exportBytes, certTestsPassed: leanCertPassed, min: FLOORS.leanCoreTheorems }
  }

  const summary = {
    ok: true,
    complete: !skipCrypto && !skipLean,
    generatedArtifactsChecked: generators.length,
    tla: { passed: tlaPassed, failed: tlaFailed, min: FLOORS.tlaChecks },
    crypto: cryptoResult,
    lean: leanCoreResult,
  }
  const serialized = `${JSON.stringify(summary, null, 2)}\n`
  if (jsonOutputPath !== null) {
    const outFile = resolve(root, jsonOutputPath)
    mkdirSync(dirname(outFile), { recursive: true })
    writeFileSync(outFile, serialized, 'utf8')
  }
  console.log(serialized.trimEnd())
} finally {
  rmSync(workDir, { recursive: true, force: true })
}
