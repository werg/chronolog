import { spawn } from 'node:child_process'
import { rmSync } from 'node:fs'
import { ownedTempDir } from '../../../tools/lib/owned-temp.ts'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { openExclusiveSqliteFence } from './native-supervisor.js'

let dir: string
beforeEach(() => { dir = ownedTempDir('cns-') })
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
