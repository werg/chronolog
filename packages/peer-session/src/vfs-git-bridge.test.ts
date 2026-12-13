import { describe, expect, it } from 'vitest'
import { base64ToBytes, decodeUtf8, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox, STANDARD_MODULE_SOURCES } from '@chronolog/materializer'
import { ContentAddressedStore, gitBlobHash, gitTreeHashFromFiles, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { checkoutGitTreeToVfs, exportVfsToGitTree } from './vfs-git-bridge.js'
import { notaryPolicy } from './log-anchors.js'

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: 1_000, intervalMs: 0 })

describe('Milestone 2: Prolly-backed chronolog/vfs + zero-Linux Git bridge', () => {
  it('stores VFS directory metadata in an O(1)-state Prolly tree and round-trips bit-exact Git trees without Linux', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity({ accountId: 'ada' })
    const genesis = await createLog(host, { settlement: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'fs', label: 'public', isDefaultDomain: true, topics: ['vfs'] }],
    })

    const appStore = new MemoryBytesStore()
    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    const schemaRef = `cas:sha256-${await setupCas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/schema']!), [], 'public')}`
    const reducerRef = `cas:sha256-${await setupCas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/reducer']!), [], 'public')}`
    const vfsRef = `cas:sha256-${await setupCas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/vfs']!), [], 'public')}`
    const sharedImports = {
      'chronolog/schema': schemaRef,
      'chronolog/reducer': reducerRef,
      'chronolog/vfs': vfsRef,
    }

    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      modules: { cas: setupCas, sandbox },
    })
    await setup.bootFromHost()
    expect((await setup.bindTopic({ domain: 'fs', topic: 'vfs', module: vfsRef, imports: sharedImports })).ok).toBe(true)

    const app = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: appStore,
      syncIntervalMs: 0,
    })
    await app.sync()

    // 1. Checkout a multi-directory Git tree directly into `chronolog/vfs` (pure JS, zero Linux)
    const initialFiles: Record<string, Uint8Array | string> = {
      'README.md': '# Chronolog Unified VFS\n',
      'src/app.ts': 'export const answer = 42\n',
      'scripts/build.sh': '#!/bin/sh\necho ok\n',
      'docs/latest': 'README.md',
    }
    const initialModes = {
      'scripts/build.sh': '100755' as const,
      'docs/latest': '120000' as const,
    }

    const checkedOut = await checkoutGitTreeToVfs(app, {
      vfsTopic: 'vfs',
      files: initialFiles,
      fileModes: initialModes,
    })
    expect(checkedOut.writtenCount).toBe(4)

    // 2. Verify topic state is tiny constant-size Prolly root (~120 bytes), NOT a giant in-topic map
    const view = await app.readView()
    const rawState = view.topic('vfs') as {
      format: string
      treeRoot: string
      nextIno: number
    }
    view.release()
    expect(rawState.format).toBe('chronolog-vfs/v2')
    expect(typeof rawState.treeRoot).toBe('string')
    expect(rawState.treeRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    expect(JSON.stringify(rawState).length).toBeLessThan(200)

    // 3. Verify both POSIX queries (`readdir`, `readRange`, `treeRoot`) and `chronolog/fs` compat (`list`, `tree`, `conflicts`)
    const rootList = await app.query<Array<{ path: string; kind: string }>>('vfs', { query: 'readdir', arguments: { path: '/' } })
    expect(rootList.map(e => e.path)).toEqual(['/README.md', '/docs', '/scripts', '/src'])

    const fsList = await app.query<{ path: string; entries: Array<{ path: string; size: number }> }>('vfs', {
      query: 'list',
      arguments: { path: '/src' },
    })
    expect(fsList.entries).toHaveLength(1)
    expect(fsList.entries[0]?.path).toBe('/src/app.ts')

    const readSlice = await app.query<{ base64: string; size: number }>('vfs', {
      query: 'readRange',
      arguments: {
        path: '/src/app.ts',
        offset: 13,
        length: 11,
      },
    })
    expect(decodeUtf8(base64ToBytes(readSlice.base64))).toBe('answer = 42')
    const readText = await app.query<{ text: string }>('vfs', { query: 'readRange', arguments: { path: '/src/app.ts', encoding: 'utf8' } })
    expect(readText.text).toBe('export const answer = 42\n')

    const treeRootRes = await app.query<string>('vfs', { query: 'treeRoot', arguments: {} })
    expect(treeRootRes).toBe(rawState.treeRoot)

    // 4. Perform a POSIX range overwrite (exactly as Linux virtio-9p would!) and export back to a canonical Git tree
    const editSub = await app.submit({
      updates: [
        {
          topic: 'vfs',
          input: {
            command: 'writeRange',
            arguments: {
              path: '/src/app.ts',
              offset: 22,
              bytes: Array.from(utf8('99\n')),
            },
          },
        },
      ],
    })
    await app.sync()
    const editMat = await editSub.finalized()
    expect(editMat.outcome).toBe('accepted')

    const updatedRoot = await app.query<string>('vfs', { query: 'treeRoot', arguments: {} })
    expect(updatedRoot).not.toBe(rawState.treeRoot)

    const exported = await exportVfsToGitTree(app.cas, updatedRoot, {
      commit: {
        author: { name: 'Ada', email: 'ada@chronolog.local', timestampSec: 1_700_000_000, tzOffset: '+0000' },
        message: 'update answer to 99',
      },
    })

    const expectedFiles: Record<string, Uint8Array> = {
      'README.md': utf8('# Chronolog Unified VFS\n'),
      'src/app.ts': utf8('export const answer = 99\n'),
      'scripts/build.sh': utf8('#!/bin/sh\necho ok\n'),
      'docs/latest': utf8('README.md'),
    }
    expect(exported.treeSha).toBe(gitTreeHashFromFiles(expectedFiles, initialModes))
    expect(exported.blobShas['src/app.ts']).toBe(gitBlobHash(expectedFiles['src/app.ts']!))
    expect(exported.fileModes['scripts/build.sh']).toBe('100755')
    expect(exported.fileModes['docs/latest']).toBe('120000')
    expect(exported.commit?.commitSha).toMatch(/^[0-9a-f]{40}$/u)

    // 5. Verify optimistic version conflict tracking + `resolveConflict` compatibility
    const vfsMeta = await app.query<{ version: number }>('vfs', { query: 'stat', arguments: { path: '/README.md' } })
    const conflictSub = await app.submit({
      updates: [
        {
          topic: 'vfs',
          input: {
            command: 'writeFile',
            arguments: {
              path: '/README.md',
              bytes: Array.from(utf8('# Conflicting Edit\n')),
              expectedVersion: vfsMeta.version + 99,
              onConflict: 'fork',
            },
          },
        },
      ],
    })
    await app.sync()
    await conflictSub.finalized()

    const conflictsRes = await app.query<{ conflicts: Array<{ path: string; conflictOf: string }> }>('vfs', {
      query: 'conflicts',
      arguments: {},
    })
    expect(conflictsRes.conflicts).toHaveLength(1)
    expect(conflictsRes.conflicts[0]?.conflictOf).toBe('/README.md')

    const resolveSub = await app.submit({
      updates: [
        {
          topic: 'vfs',
          input: {
            command: 'resolveConflict',
            arguments: { conflictPath: conflictsRes.conflicts[0]!.path, strategy: 'keep_original' },
          },
        },
      ],
    })
    await app.sync()
    await resolveSub.finalized()
    const afterResolve = await app.query<{ conflicts: unknown[] }>('vfs', { query: 'conflicts', arguments: {} })
    expect(afterResolve.conflicts).toHaveLength(0)

    // 6. A file written by `ref` exports its blob, never an empty file
    const blobBytes = utf8('content held by a CAS blob\n')
    const blobHash = await app.cas.put(blobBytes, [], 'public')
    const refSub = await app.submit({
      updates: [{ topic: 'vfs', input: { command: 'writeFile', arguments: { path: '/blob.txt', ref: `cas:sha256-${blobHash}`, size: blobBytes.byteLength } } }],
    })
    await app.sync()
    expect((await refSub.finalized()).outcome).toBe('accepted')
    const withRef = await exportVfsToGitTree(app.cas, await app.query<string>('vfs', { query: 'treeRoot', arguments: {} }))
    expect(decodeUtf8(withRef.files['blob.txt']!)).toBe('content held by a CAS blob\n')
    const unresolvedSub = await app.submit({
      updates: [{ topic: 'vfs', input: { command: 'writeFile', arguments: { path: '/external.bin', ref: 'https://example.invalid/x', size: 3 } } }],
    })
    await app.sync()
    await unresolvedSub.finalized()
    const unresolvedRoot = await app.query<string>('vfs', { query: 'treeRoot', arguments: {} })
    await expect(exportVfsToGitTree(app.cas, unresolvedRoot)).rejects.toThrow('VFS_GIT_REF_UNRESOLVED:/external.bin')
    const resolved = await exportVfsToGitTree(app.cas, unresolvedRoot, { resolveRef: ref => (ref === 'https://example.invalid/x' ? utf8('abc') : null) })
    expect(decodeUtf8(resolved.files['external.bin']!)).toBe('abc')

    // 7. Checking out another tree removes what it does not name: the VFS exports exactly its treeSha
    const nextFiles = { 'src/app.ts': 'export const answer = 7\n', 'src/lib/util.ts': 'export {}\n' }
    const nextCheckout = await checkoutGitTreeToVfs(app, { vfsTopic: 'vfs', files: nextFiles })
    expect(nextCheckout.deletedCount).toBeGreaterThan(0)
    const nextExport = await exportVfsToGitTree(app.cas, await app.query<string>('vfs', { query: 'treeRoot', arguments: {} }))
    expect(Object.keys(nextExport.files).sort()).toEqual(['src/app.ts', 'src/lib/util.ts'])
    expect(nextExport.treeSha).toBe(nextCheckout.treeSha)

    await app.close()
  })
})
