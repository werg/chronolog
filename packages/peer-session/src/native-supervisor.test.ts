import { spawn } from 'node:child_process'
import { existsSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { ownedTempDir } from '../../../tools/lib/owned-temp.mjs'
import { basename, join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { connectNativeIpc, openExclusiveSqliteFence, startNativeIpcServer, type ExclusiveSqliteFence } from './native-supervisor.js'

let dir: string
const socketIn = (directory: string): string => process.platform === 'win32'
  ? `\\\\.\\pipe\\${basename(directory)}` : join(directory, 'ipc.sock')
// A Unix socket path fits in sun_path (103 bytes on macOS): a contained run's TMPDIR nests deep
// (macOS: /var/folders/…/T/chronolog-vitest-…/), so the sockets' directory is a short owned one
const shortRoot = process.platform === 'win32' ? {} : { root: '/tmp' }
beforeEach(() => { dir = ownedTempDir('cns-', shortRoot) })
afterEach(() => { rmSync(dir, { recursive: true, force: true }) })

/** Hold the fence from a separate OS process, like a second agent on the same state directory. */
async function holdFenceInChild(dbPath: string): Promise<{ kill(): Promise<void> }> {
  const child = spawn(process.execPath, ['-e', `
    const { DatabaseSync } = require('node:sqlite')
    const db = new DatabaseSync(process.argv[1])
    db.exec('PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; CREATE TABLE IF NOT EXISTS owner_fence(id INTEGER PRIMARY KEY);')
    process.stdout.write('held\\n')
    setInterval(() => {}, 1000)
  `, dbPath], { stdio: ['ignore', 'pipe', 'inherit'] })
  await new Promise<void>((resolve, reject) => {
    child.once('error', reject)
    child.once('exit', code => reject(new Error(`fence child exited early: ${String(code)}`)))
    child.stdout.once('data', () => { child.removeAllListeners('exit'); resolve() })
  })
  return {
    kill: () => new Promise<void>(resolve => { child.once('exit', () => resolve()); child.kill('SIGKILL') }),
  }
}

/** A crashed owner (SIGKILL) cannot unlink its socket, so the file is left behind. */
async function leaveStaleSocketBehind(socketPath: string): Promise<void> {
  const child = spawn(process.execPath, ['-e', `
    require('node:net').createServer().listen(process.argv[1], () => process.stdout.write('listening\\n'))
  `, socketPath], { stdio: ['ignore', 'pipe', 'inherit'] })
  await new Promise<void>((resolve, reject) => {
    child.once('error', reject)
    child.stdout.once('data', () => resolve())
  })
  await new Promise<void>(resolve => { child.once('exit', () => resolve()); child.kill('SIGKILL') })
}

describe('native supervisor owner fence', () => {
  it('refuses a second process while a live owner holds it and recovers after the owner is killed', async () => {
    const path = join(dir, 'owner.sqlite')
    const child = await holdFenceInChild(path)
    try {
      expect(() => openExclusiveSqliteFence(path)).toThrow(expect.objectContaining({ code: 'OWNER_BUSY' }))
    } finally {
      await child.kill()
    }
    // The kernel dropped the dead owner's lock; no stale-lock cleanup logic is involved.
    openExclusiveSqliteFence(path).close()
  })
})

describe('native supervisor IPC', () => {
  it('refuses to create or unlink a socket without a held fence', async () => {
    const socketPath = socketIn(dir)
    const live = createServer()
    await new Promise<void>((resolve, reject) => live.once('error', reject).listen(socketPath, resolve))
    try {
      const fence: ExclusiveSqliteFence = openExclusiveSqliteFence(join(dir, 'owner.sqlite'))
      fence.close()
      await expect(startNativeIpcServer({ socketPath, fence, onConnection: () => {} }))
        .rejects.toMatchObject({ code: 'OWNER_FENCE_NOT_HELD' })
      // The live owner's socket was not unlinked by the fenceless attempt.
      const client = await connectNativeIpc(socketPath)
      client.close()
    } finally {
      await new Promise<void>(resolve => live.close(() => resolve()))
    }
  })

  it('replaces only a leftover socket, never a regular file', async () => {
    const fence = openExclusiveSqliteFence(join(dir, 'owner.sqlite'))
    try {
      const filePath = join(dir, 'not-a-socket')
      writeFileSync(filePath, 'precious')
      await expect(startNativeIpcServer({ socketPath: filePath, fence, onConnection: () => {} }))
        .rejects.toMatchObject({ code: 'EEXIST' })
      expect(existsSync(filePath)).toBe(true)

      // The OS automatically removes a dead process's Windows named pipe.
      if (process.platform === 'win32') return
      // A crashed owner leaves a socket file behind; the fence holder reclaims it.
      const stalePath = join(dir, 'stale.sock')
      await leaveStaleSocketBehind(stalePath)
      expect(existsSync(stalePath)).toBe(true)
      const srv = await startNativeIpcServer({ socketPath: stalePath, fence, onConnection: () => {} })
      const client = await connectNativeIpc(stalePath)
      client.close()
      await srv.close()
    } finally {
      fence.close()
    }
  })
})
