#!/usr/bin/env node
// Build the canonical `chronolog-npm-release/v1` manifest from qualified release
// archives and record it unidirectionally onto the team's Chronolog release log
// (when RELEASE_CHANNELS is configured). Never blocks npm publication.
/* global AbortSignal, console, fetch, URL */
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { pathToFileURL } from 'node:url'

const PACKAGES = [
  'peer-session', 'pack', 'protocol', 'crypto', 'records', 'prolly',
  'datalog', 'kernel', 'chronolog-db', 'materializer', 'derivations',
]
const nameOf = id => (id === 'chronolog-db' ? id : '@chronolog/' + id)
const sha256 = data => createHash('sha256').update(data).digest('hex')

export function buildNpmManifest(root, commit) {
  let version, tree
  const artifacts = PACKAGES.map(id => {
    const dir = join(root, id === 'pack' || id === 'peer-session' ? id : 'standalone/' + (id === 'chronolog-db' ? 'sqlite-cas' : id))
    const files = readdirSync(dir).filter(file => file.endsWith('.tgz'))
    if (files.length !== 1) throw new Error(`Expected one archive for ${id}, found ${files.length}`)
    const bytes = readFileSync(join(dir, files[0]))
    const readJson = file => JSON.parse(execFileSync('tar', ['-xzOf', '-', 'package/' + file], { input: bytes, maxBuffer: 8 << 20 }).toString('utf8'))
    const pkg = readJson('package.json')
    const proof = readJson('provenance.json')
    version ??= pkg.version
    tree ??= proof.sourceTree
    if (pkg.name !== nameOf(id) || pkg.version !== version || proof.source !== commit ||
        proof.repository !== 'werg/chronolog' || proof.dirty !== false ||
        !/^[a-f0-9]{40}$/u.test(tree) || proof.sourceTree !== tree) {
      throw new Error(`Provenance mismatch for ${id}`)
    }
    return { name: pkg.name, sha256: sha256(bytes) }
  })
  return { format: 'chronolog-npm-release/v1', source_commit: commit, version, artifacts }
}

async function fetchJson(url, options = {}) {
  const res = await fetch(url, { signal: AbortSignal.timeout(60_000), redirect: 'error', cache: 'no-store', ...options })
  const data = await res.json()
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${typeof data?.error === 'string' ? data.error : JSON.stringify(data)}`)
  return data
}

async function main() {
  const [evidenceDir, commit] = process.argv.slice(2)
  if (!evidenceDir || !/^[a-f0-9]{40}$/u.test(commit ?? '')) {
    throw new Error('Usage: node tools/record-release.mjs <evidence-dir> <commit-sha>')
  }
  const manifest = buildNpmManifest(evidenceDir, commit)
  const text = JSON.stringify(manifest, null, 2)
  if (!process.env.RELEASE_CHANNELS) {
    console.log(`Built ${manifest.format} for ${manifest.version} (${commit.slice(0, 8)}); RELEASE_CHANNELS not configured, skipping log record.`)
    return
  }
  const { base, pins } = JSON.parse(process.env.RELEASE_CHANNELS)
  const status = await fetchJson(`${base}/status`)
  if (!status.enabled || status.pins?.chronolog !== pins?.chronolog) {
    throw new Error('Inactive or mismatched Chronolog release channel')
  }
  const action = 'record-chronolog'
  const revision = status.revision
  const aud = `${base}/${sha256(JSON.stringify([status.policy, revision, action, sha256(text)]))}`
  const oidcUrl = new URL(/** @type {string} */ (process.env.ACTIONS_ID_TOKEN_REQUEST_URL))
  oidcUrl.searchParams.set('audience', aud)
  const { value: token } = await fetchJson(oidcUrl, {
    headers: { Authorization: `Bearer ${process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
  })
  const recorded = await fetchJson(`${base}/submit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ action, revision, text }),
  })
  console.log(`Recorded Chronolog ${manifest.version} on release log: ${recorded.id}`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await main()
}
