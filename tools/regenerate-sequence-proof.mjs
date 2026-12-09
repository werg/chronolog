#!/usr/bin/env node
/**
 * Rebuild every committed sequence-proof artifact in dependency order:
 *
 *   fixtures  records template + fresh signed witnesses (tools/sequence-proof-fixture.ts)
 *   build     pinned guests, image IDs, raw/metered verifier, build-inputs.json (tools/build-sequence-proof.mjs)
 *   prove     authenticate (+ its real unresolved receipt), attribute, authorization, snapshot,
 *             then the disclosed-signature witness (tools/sequence-external-fixture.ts) and its receipt
 *   bundle    fixtures/receipt-bundle.json: the images the receipts were proven by and every file digest
 *   verify    the README verification commands, then proofs/sequence/qualification.json from the report
 *
 * Source the pinned toolchain first (proofs/common/README.md). Proving runs one bounded job at a time
 * through tools/prove-sequence.mjs (CHRONOLOG_SEGMENT_PO2, CHRONOLOG_PROVER_THREADS and
 * CHRONOLOG_PROVER_MEMORY_GIB apply). Checkpoints are keyed by witness digest, so after an
 * interruption `--from prove` resumes; `--from fixtures` mints a new identity and starts over.
 */
import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { cpus, totalmem } from 'node:os'
import { fileURLToPath, URL } from 'node:url'
import { parseArgs } from 'node:util'
import process from 'node:process'
import console from 'node:console'

const STAGES = ['fixtures', 'build', 'prove', 'bundle', 'verify']
const { values } = parseArgs({ options: { from: { type: 'string', default: 'fixtures' } } })
const start = STAGES.indexOf(values.from)
if (start < 0) throw new Error(`--from must be one of ${STAGES.join(', ')}`)
if (!process.env.RISC0_HOME) throw new Error('Source the pinned proof toolchain env.sh first (tools/install-proof-toolchain.sh)')

const root = fileURLToPath(new URL('../', import.meta.url))
const fixtures = `${root}proofs/sequence/fixtures`
const work = `${root}proofs/sequence/artifacts/regenerate`
const statsFile = `${work}/proving.json`
const segmentPo2 = Number(process.env.CHRONOLOG_SEGMENT_PO2 ?? 20)
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const tsx = ['--import', 'tsx']

function run(command, args) {
  console.log(`\n$ ${command} ${args.join(' ')}`)
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit' })
  if (result.status !== 0) throw new Error(`Failed: ${command} ${args.join(' ')}`)
}

/** One bounded proof; returns the prover's own segment/cycle/size summary. */
async function prove(stage, name) {
  const witness = `${fixtures}/${name}.json`
  const checkpoint = `${work}/${name}-${sha256(await readFile(witness)).slice(0, 16)}-po${segmentPo2}`
  const args = ['tools/prove-sequence.mjs', stage, witness, `${fixtures}/${name}.receipt`, `${fixtures}/${name}.journal`, checkpoint]
  console.log(`\n$ node ${args.join(' ')}`)
  const child = spawn(process.execPath, args, { cwd: root, stdio: ['ignore', 'pipe', 'inherit'] })
  let output = ''
  child.stdout.on('data', chunk => { process.stdout.write(chunk); output = (output + chunk).slice(-4096) })
  const code = await new Promise(resolve => { child.once('exit', resolve); child.once('error', () => resolve(1)) })
  const summary = /receipt; (\d+) segments, (\d+) user cycles, (\d+) bytes/u.exec(output)
  if (code !== 0 || !summary) throw new Error(`Proving ${name} failed; rerun with --from prove to resume from ${checkpoint}`)
  const stats = JSON.parse(await readFile(statsFile, 'utf8').catch(() => '{}'))
  stats[name] = { segmentPo2, segments: Number(summary[1]), userCycles: Number(summary[2]), receiptBytes: Number(summary[3]) }
  await writeFile(statsFile, `${JSON.stringify(stats, null, 2)}\n`)
  return checkpoint
}

const pinned = async () => {
  const source = await readFile(`${root}packages/materializer/src/sequence-proof-artifact.ts`, 'utf8')
  const image = name => JSON.parse(new RegExp(`export const ${name}: readonly number\\[\\] = (\\[[0-9, ]+\\])`, 'u').exec(source)[1])
  return {
    images: { project: image('SEQUENCE_IMAGE_ID'), authenticate: image('SEQUENCE_AUTH_IMAGE_ID'), external: image('SEQUENCE_EXTERNAL_AUTH_IMAGE_ID') },
    verifierSha256: /SEQUENCE_VERIFIER_SHA256 = '([0-9a-f]{64})'/u.exec(source)[1],
  }
}

await mkdir(work, { recursive: true, mode: 0o700 })
for (const stage of STAGES.slice(start)) {
  console.log(`\n== ${stage}`)
  if (stage === 'fixtures') {
    run(process.execPath, [...tsx, 'tools/sequence-proof-fixture.ts'])
  } else if (stage === 'build') {
    run(process.execPath, ['tools/build-sequence-proof.mjs'])
  } else if (stage === 'prove') {
    const authentication = await prove('authenticate', 'authenticate')
    await copyFile(`${authentication}/unresolved.receipt`, `${fixtures}/authenticate-unresolved.receipt`)
    for (const name of ['attribute', 'authorization', 'snapshot']) await prove('project', name)
    run(process.execPath, [...tsx, 'tools/sequence-external-fixture.ts'])
    await prove('external', 'external')
    const journal = JSON.parse(await readFile(`${fixtures}/external.journal`, 'utf8'))
    const expected = JSON.parse(await readFile(`${fixtures}/external.expected.json`, 'utf8'))
    if (JSON.stringify(journal) !== JSON.stringify(expected)) throw new Error('external.journal differs from the independently derived external.expected.json')
  } else if (stage === 'bundle') {
    const names = ['authenticate', 'attribute', 'authorization', 'snapshot', 'external']
    const files = {}
    for (const file of [...names.flatMap(n => [`${n}.json`, `${n}.receipt`, `${n}.journal`]), 'authenticate-unresolved.receipt',
      'template-genesis.cbor', 'expected-state.json', 'external.expected.json', 'external.signatures.json']) {
      files[file] = sha256(await readFile(`${fixtures}/${file}`))
    }
    await writeFile(`${fixtures}/receipt-bundle.json`, `${JSON.stringify({
      format: 'chronolog-proof-fixture-bundle/v1',
      note: 'Generated by tools/regenerate-sequence-proof.mjs. Every receipt was proven by these pinned images.',
      ...await pinned(), files,
    }, null, 2)}\n`)
  } else if (stage === 'verify') {
    run(process.execPath, ['tools/protocol-cargo.mjs', 'test', '--locked', '--manifest-path', 'proofs/sequence/Cargo.toml', '-p', 'chronolog-sequence-core', '-p', 'chronolog-sequence-verifier'])
    run(process.execPath, ['tools/protocol-cargo.mjs', 'test', '--locked', '--manifest-path', 'proofs/sequence/external/Cargo.toml', '-p', 'chronolog-sequence-external-core'])
    run(process.execPath, ['tools/protocol-cargo.mjs', 'build', '--locked', '--manifest-path', 'proofs/sequence/Cargo.toml', '-p', 'chronolog-sequence-core', '--bin', 'replay'])
    run(process.execPath, [...tsx, 'packages/verify/src/sequence-replay-differential.ts'])
    run('pnpm', ['exec', 'vitest', 'run', 'packages/verify/src/sequence-proof-pins.test.ts', 'packages/verify/src/sequence-proof.test.ts',
      'packages/verify/src/sequence-external-auth.test.ts', 'packages/verify/src/sequence-observation.test.ts',
      'packages/verify/src/proof-authority-qualification.test.ts', 'packages/verify/src/authority-profile-differential.test.ts',
      'packages/verify/src/proof-keccak.test.ts'])
    run(process.execPath, ['tools/test-sequence-proof.mjs'])
    const report = JSON.parse(await readFile(`${root}artifacts/sequence-proof/report.json`, 'utf8'))
    await writeFile(`${root}proofs/sequence/qualification.json`, `${JSON.stringify({
      note: 'Generated by tools/regenerate-sequence-proof.mjs on one shared host: a sample, not a throughput SLA.',
      date: new Date().toISOString().slice(0, 10),
      runtime: process.version, cpu: cpus()[0]?.model, logicalCpus: cpus().length, hostMemoryBytes: totalmem(),
      images: (await pinned()).images,
      proving: JSON.parse(await readFile(statsFile, 'utf8')),
      verification: report,
    }, null, 2)}\n`)
  }
}
console.log('\nSequence-proof artifacts regenerated. Commit proofs/sequence, packages/materializer/assets/sequence-*.wasm and packages/materializer/src/sequence-proof-artifact.ts.')
