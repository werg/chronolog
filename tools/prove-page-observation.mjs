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
 *
 * Authentication is incremental: the facts are cut into batches of whole signature chunks
 * (`CHRONOLOG_SIGNATURE_CHUNK`, default 13: batches of 26, two digests each), and each batch's authentication receipt is kept in a cache keyed
 * by its fact ids (CHRONOLOG_PAGE_PROOF_CACHE, default ~/.cache/chronolog/page-auth; `off` disables
 * it). A later proof reuses every full cached batch whose facts it still covers and proves only the
 * rest, then the projection. The cache holds receipts, public journals and batch salts, no fact.
 */
import { spawnSync } from 'node:child_process'
import { Buffer } from 'node:buffer'
import { createHash } from 'node:crypto'
import { mkdir, readdir, readFile, rename, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'
import { planAuthenticationBatches } from './lib/page-proof-batches.mjs'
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

/** Signature checks per committed digest (`CHRONOLOG_SIGNATURE_CHUNK`, 1 to 16, default 13): one
 * ML-DSA circuit proof each, so a smaller chunk suits a prover with less memory. */
const CHUNK = Number(process.env.CHRONOLOG_SIGNATURE_CHUNK ?? 13)
if (!Number.isSafeInteger(CHUNK) || CHUNK < 1 || CHUNK > 16) throw new Error('CHRONOLOG_SIGNATURE_CHUNK is 1 to 16')
/** Facts per authentication batch, the cache unit: whole signature chunks, so no batch pays a circuit
 * proof for a short chunk, and at least 16 facts, so the guest's 16 batches cover
 * `PAGE_PROOF_MAX_FACTS` (26 at the default chunk: 10 batches). */
const BATCH = CHUNK * Math.ceil(16 / CHUNK)
const MAX_BATCHES = Math.ceil(256 / BATCH)
const sha256 = (...parts) => { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest('hex') }
const facts = witnesses.project.batches.flatMap(b => b.facts).map(f => ({ ...f, id: sha256(Buffer.from(f.payload), Buffer.from(f.signature)) }))
const covered = new Map(facts.map(f => [f.id, f]))

// The cache is per authentication image and per source and label
const image = spawnSync(`${root}proofs/sequence/artifacts/page-authenticate-prover`, ['image'], { encoding: 'utf8' })
if (image.status !== 0) throw new Error('Build the page provers first (tools/build-sequence-proof.mjs)')
const cacheRoot = process.env.CHRONOLOG_PAGE_PROOF_CACHE ?? join(homedir(), '.cache', 'chronolog', 'page-auth')
const cache = cacheRoot === 'off' ? null : join(cacheRoot, sha256(image.stdout).slice(0, 16), sha256(witnesses.project.source, '\0', witnesses.project.label).slice(0, 32))
const cached = []
if (cache !== null) {
  await mkdir(cache, { recursive: true, mode: 0o700 })
  for (const file of (await readdir(cache)).filter(f => f.endsWith('.json')).sort()) {
    const entry = JSON.parse(await readFile(join(cache, file), 'utf8'))
    const journal = JSON.parse(Buffer.from(entry.journal, 'base64').toString('utf8'))
    // A batch's receipt states exactly its fact ids
    if (JSON.stringify(journal.coverage) === JSON.stringify([...entry.ids].sort())) cached.push(entry)
  }
}
const plan = planAuthenticationBatches(facts, cached, { size: BATCH, maxBatches: MAX_BATCHES })
const batches = [...plan.reuse], fresh = plan.fresh, rest = fresh.flat()
console.log(`Authentication: ${batches.length} cached batch(es), ${fresh.length} to prove (${rest.length} facts)`)
const base = { mode: 'authenticate', source: witnesses.authenticate.source, label: witnesses.authenticate.label, program: '', snapshot_salt: [] }
for (const [i, batch] of fresh.entries()) {
  // In id order: the projection lists each batch's facts in the same order, so the batches' signature
  // statements (in witness order) agree
  const part = [...batch].sort((x, y) => (x.id < y.id ? -1 : 1))
  // From the witnesses' private salt and the batch's ids: a run of the same witnesses resumes
  const salt = [...createHash('sha256').update(Buffer.from(witnesses.authenticate.batches[0].salt)).update(part.map(f => f.id).join(',')).digest()]
  const proved = await prove('page-authenticate', `authenticate-${i}`, { ...base, batches: [{ salt, chunk: CHUNK, facts: part.map(({ payload, signature }) => ({ payload, signature })) }] })
  const entry = { ids: part.map(f => f.id).sort(), salt, ...proved }
  if (cache !== null) {
    const file = join(cache, `${sha256(entry.ids.join(','))}.json`)
    await writeFile(`${file}.tmp`, JSON.stringify(entry), { mode: 0o600 })
    await rename(`${file}.tmp`, file)
  }
  batches.push(entry)
}
const projection = await prove('page-project', 'project', {
  ...witnesses.project,
  // Each batch with the chunk its receipt committed (a cached batch may have used another)
  batches: batches.map(b => ({ salt: b.salt, chunk: JSON.parse(Buffer.from(b.journal, 'base64').toString('utf8')).signatures.chunk,
    facts: b.ids.map(id => covered.get(id)).map(({ payload, signature }) => ({ payload, signature })) })),
})
await writeFile(bundleFile, `${JSON.stringify({ format: 'chronolog-page-proof-bundle/v1', projection, authentication: batches.map(({ receipt, journal }) => ({ receipt, journal })) })}\n`)
console.log(`Wrote ${bundleFile}. Attach it with observations.attachProof(name, { bundle }); delete ${work} and the witnesses when done.`)
