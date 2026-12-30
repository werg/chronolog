import { chmodSync, mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

/** Create a private directory (0700 on POSIX). */
export function ensurePrivateDirectory(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  try { chmodSync(dir, 0o700) } catch { /* Windows */ }
}

/**
 * The single owner fence: an OS-level exclusive SQLite lock held for as long as the handle is open.
 * The kernel releases it when the process dies, so there is no stale-lock recovery, no PID reuse
 * hazard, and no read-then-delete race.
 */
export interface ExclusiveSqliteFence {
  readonly path: string
  /** True until `close()`; proof that this process still holds the fence. */
  readonly held: boolean
  close(): void
}

function isSqliteBusy(err: unknown): boolean {
  const { errcode, message } = err as { errcode?: unknown; message?: unknown }
  if (typeof errcode === 'number') return (errcode & 0xff) === 5 || (errcode & 0xff) === 6
  return typeof message === 'string' && /database (?:table )?is (?:locked|busy)/iu.test(message)
}

/**
 * Acquire an OS-level exclusive SQLite fence (`PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE`)
 * using Node's built-in `node:sqlite` (`DatabaseSync`) so two processes can never own the same
 * state directory (and so never sign concurrently).
 * Throws `OWNER_BUSY` when another process holds it; any other failure is rethrown unchanged.
 */
export function openExclusiveSqliteFence(dbPath: string): ExclusiveSqliteFence {
  ensurePrivateDirectory(dirname(dbPath))
  let db: DatabaseSync | undefined
  try {
    db = new DatabaseSync(dbPath)
    db.exec('PRAGMA busy_timeout=0; PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; CREATE TABLE IF NOT EXISTS owner_fence(id INTEGER PRIMARY KEY);')
  } catch (err) {
    try { db?.close() } catch { /* ignore */ }
    if (!isSqliteBusy(err)) throw err
    throw Object.assign(new Error(`Exclusive SQLite fence busy: ${dbPath}`), { code: 'OWNER_BUSY', cause: err })
  }
  const handle = db
  let closed = false
  return {
    path: dbPath,
    get held() { return !closed },
    close() {
      if (closed) return
      closed = true
      try { handle.exec('ROLLBACK') } catch { /* ignore */ }
      try { handle.close() } catch { /* ignore */ }
    },
  }
}
