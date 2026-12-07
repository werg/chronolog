import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import process from 'node:process'
import test from 'node:test'

const root = resolve(import.meta.dirname, '..')
const scriptPath = join(root, 'tools/sync-local-downstream.mjs')

test('sync-local-downstream copies latest tarballs, updates pins, and prunes old archives in target repo', async () => {
  const targetDir = await mkdtemp(join(tmpdir(), 'chronolog-sync-downstream-'))
  try {
    await mkdir(join(targetDir, 'test/artifacts'), { recursive: true })
    await writeFile(join(targetDir, 'test/artifacts/chronolog-peer-session-00000000.tgz'), 'old-tarball', 'utf8')
    await writeFile(join(targetDir, 'test/artifacts/chronolog-authority-00000000.tgz'), 'old-tarball', 'utf8')
    await writeFile(
      join(targetDir, 'package.json'),
      `${JSON.stringify({
        name: 'downstream-fixture',
        private: true,
        dependencies: {
          '@chronolog/authority': 'file:test/artifacts/chronolog-authority-00000000.tgz',
        },
        devDependencies: {
          '@chronolog/peer-session': 'file:test/artifacts/chronolog-peer-session-00000000.tgz',
        },
      }, null, 2)}\n`,
      'utf8',
    )

    // 1) Dry run must not mutate package.json or prune files
    const dryOut = execFileSync(
      process.execPath,
      [scriptPath, targetDir, '--packages', 'peer-session,authority', '--skip-build', '--no-install', '--prune', '--dry-run'],
      { cwd: root, encoding: 'utf8' },
    )
    assert.match(dryOut, /\[dry-run\] pinned @chronolog\/peer-session -> file:test\/artifacts\/chronolog-peer-session-/u)
    const afterDry = JSON.parse(await readFile(join(targetDir, 'package.json'), 'utf8'))
    assert.equal(afterDry.devDependencies['@chronolog/peer-session'], 'file:test/artifacts/chronolog-peer-session-00000000.tgz')

    // 2) Real sync with --prune updates existing dependency sections and removes old tarballs
    const syncOut = execFileSync(
      process.execPath,
      [scriptPath, targetDir, '--packages', 'peer-session,authority,pack', '--skip-build', '--no-install', '--prune'],
      { cwd: root, encoding: 'utf8' },
    )
    assert.match(syncOut, /pruned test\/artifacts\/chronolog-peer-session-00000000\.tgz/u)
    assert.match(syncOut, /pinned @chronolog\/pack -> file:test\/artifacts\/chronolog-pack-/u)

    const updatedPkg = JSON.parse(await readFile(join(targetDir, 'package.json'), 'utf8'))
    assert.match(updatedPkg.dependencies['@chronolog/authority'], /^file:test\/artifacts\/chronolog-authority-.*\.tgz$/u)
    assert.equal(updatedPkg.devDependencies['@chronolog/authority'], undefined)
    assert.match(updatedPkg.devDependencies['@chronolog/peer-session'], /^file:test\/artifacts\/chronolog-peer-session-.*\.tgz$/u)
    assert.match(updatedPkg.devDependencies['@chronolog/pack'], /^file:test\/artifacts\/chronolog-pack-.*\.tgz$/u)

    const artifactFiles = await readdir(join(targetDir, 'test/artifacts'))
    assert.equal(artifactFiles.includes('chronolog-peer-session-00000000.tgz'), false)
    assert.equal(artifactFiles.includes('chronolog-authority-00000000.tgz'), false)
    assert.equal(artifactFiles.length, 3)
  } finally {
    await rm(targetDir, { recursive: true, force: true })
  }
})
