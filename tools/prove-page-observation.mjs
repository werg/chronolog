#!/usr/bin/env node
/**
 * Owner-run proving of a page export (docs/PAGE_OBSERVATIONS.md, "Proving"): reads the witnesses a
 * page's `observations.proofWitnesses(name)` returned (JSON), proves the authentication and the
 * projection receipts one bounded job at a time (tools/prove-sequence.mjs: CHRONOLOG_SEGMENT_PO2,
 * CHRONOLOG_PROVER_THREADS and CHRONOLOG_PROVER_MEMORY_GIB apply), and writes the bundle the page's
 * `observations.attachProof(name, { bundle })` takes, as JSON with base64 receipts and journals.
 *
 *   node tools/prove-page-observation.mjs <witnesses.json> <bundle.json> [work-directory]
 *
 * The witnesses and the work directory hold the private facts and traces: keep them on this
 * device and delete them when done. The bundle holds receipts and public journals only.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'
import console from 'node:console'

const [witnessFile, bundleFile, workArg] = process.argv.slice(2)
if (!witnessFile || !bundleFile) throw new Error('Usage: node tools/prove-page-observation.mjs <witnesses.json> <bundle.json> [work-directory]')
const root = fileURLToPath(new URL('../', import.meta.url))
const witnesses = JSON.parse(await readFile(witnessFile, 'utf8'))
if (witnesses === null || typeof witnesses !== 'object' || typeof witnesses.authenticate !== 'object' || typeof witnesses.project !== 'object') throw new Error('Not page proof witnesses (observations.proofWitnesses)')
const digest = createHash('sha256').update(JSON.stringify(witnesses)).digest('hex').slice(0, 16)
const work = resolve(workArg ?? `${root}proofs/sequence/artifacts/page-${digest}`)
await mkdir(work, { recursive: true, mode: 0o700 })

async function prove(stage, name, witness) {
  const input = `${work}/${name}.json`
  await writeFile(input, JSON.stringify(witness), { mode: 0o600 })
  const args = [`${root}tools/prove-sequence.mjs`, stage, input, `${work}/${name}.receipt`, `${work}/${name}.journal`, `${work}/${name}-checkpoint`]
  console.log(`$ node ${args.join(' ')}`)
  const result = spawnSync(process.execPath, args, { stdio: 'inherit' })
  if (result.status !== 0) throw new Error(`Proving ${name} failed; run again to resume from ${work}/${name}-checkpoint`)
  return { receipt: (await readFile(`${work}/${name}.receipt`)).toString('base64'), journal: (await readFile(`${work}/${name}.journal`)).toString('base64') }
}

const authentication = await prove('page-authenticate', 'authenticate', witnesses.authenticate)
const projection = await prove('page-project', 'project', witnesses.project)
await writeFile(bundleFile, `${JSON.stringify({ format: 'chronolog-page-proof-bundle/v1', projection, authentication: [authentication] })}\n`)
console.log(`Wrote ${bundleFile}. Attach it with observations.attachProof(name, { bundle }); delete ${work} and the witnesses when done.`)
