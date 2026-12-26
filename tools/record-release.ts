#!/usr/bin/env node
// Build the canonical `chronolog-npm-release/v1` manifest from qualified release
// archives and record it unidirectionally onto the team's Chronolog release log
// (when RELEASE_CHANNELS is configured). Never blocks npm publication.
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { pathToFileURL } from 'node:url'
import { PUBLISHABLE_PACKAGES } from './lib/packages.ts'

export interface NpmReleaseArtifact {
  readonly name: string
  readonly sha256: string
}

export interface NpmReleaseManifest {
  readonly format: 'chronolog-npm-release/v1'
  readonly source_commit: string
  readonly version: string
  readonly artifacts: readonly NpmReleaseArtifact[]
}

const sha256 = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex')

export function buildNpmManifest(root: string, commit: string): NpmReleaseManifest {
  let version: string | undefined
  let tree: string | undefined
  const artifacts: NpmReleaseArtifact[] = PUBLISHABLE_PACKAGES.map(entry => {
    const dir = join(root, entry.evidenceDir!)
    const files = readdirSync(dir).filter(file => file.endsWith('.tgz'))
    if (files.length !== 1) throw new Error(`Expected one archive for ${entry.name}, found ${files.length}`)
    const bytes = readFileSync(join(dir, files[0]!))
    const readJson = <T>(file: string): T =>
      JSON.parse(execFileSync('tar', ['-xzOf', '-', 'package/' + file], { input: bytes, maxBuffer: 8 << 20 }).toString('utf8')) as T
    const pkg = readJson<{ name: string; version: string }>('package.json')
    const proof = readJson<{ source: string; repository: string; dirty: boolean; sourceTree: string }>('provenance.json')
    version ??= pkg.version
    tree ??= proof.sourceTree
    if (
      pkg.name !== entry.name
      || pkg.version !== version
      || proof.source !== commit
      || proof.repository !== 'werg/chronolog'
      || proof.dirty !== false
      || !/^[a-f0-9]{40}$/u.test(tree)
      || proof.sourceTree !== tree
    ) {
      throw new Error(`Provenance mismatch for ${entry.name}`)
    }
    return { name: pkg.name, sha256: sha256(bytes) }
  })
  if (version === undefined) throw new Error('No publishable packages found')
  return { format: 'chronolog-npm-release/v1', source_commit: commit, version, artifacts }
}

async function fetchJson<T>(url: string | URL, options: RequestInit = {}): Promise<T> {
  const res = await fetch(url, { signal: AbortSignal.timeout(60_000), redirect: 'error', cache: 'no-store', ...options })
  const data = (await res.json()) as { error?: unknown }
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${typeof data?.error === 'string' ? data.error : JSON.stringify(data)}`)
  return data as T
}

async function main(): Promise<void> {
  const [evidenceDir, commit] = process.argv.slice(2)
  if (!evidenceDir || !commit || !/^[a-f0-9]{40}$/u.test(commit)) {
    throw new Error('Usage: node tools/record-release.ts <evidence-dir> <commit-sha>')
  }
  const manifest = buildNpmManifest(evidenceDir, commit)
  const text = JSON.stringify(manifest, null, 2)
  if (!process.env.RELEASE_CHANNELS) {
    console.log(`Built ${manifest.format} for ${manifest.version} (${commit.slice(0, 8)}); RELEASE_CHANNELS not configured, skipping log record.`)
    return
  }
  const { base, pins } = JSON.parse(process.env.RELEASE_CHANNELS) as { base: string; pins?: { chronolog?: string } }
  const status = await fetchJson<{ enabled: boolean; pins?: { chronolog?: string }; revision: unknown; policy: unknown }>(`${base}/status`)
  if (!status.enabled || status.pins?.chronolog !== pins?.chronolog) {
    throw new Error('Inactive or mismatched Chronolog release channel')
  }
  const action = 'record-chronolog'
  const revision = status.revision
  const aud = `${base}/${sha256(JSON.stringify([status.policy, revision, action, sha256(text)]))}`
  const oidcUrl = new URL(process.env.ACTIONS_ID_TOKEN_REQUEST_URL!)
  oidcUrl.searchParams.set('audience', aud)
  const { value: token } = await fetchJson<{ value: string }>(oidcUrl, {
    headers: { Authorization: `Bearer ${process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
  })
  const recorded = await fetchJson<{ id: string }>(`${base}/submit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ action, revision, text }),
  })
  console.log(`Recorded Chronolog ${manifest.version} on release log: ${recorded.id}`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await main()
}
