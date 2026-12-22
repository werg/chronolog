// Owned temporary directories for tests, benches, tools and scripts: the one way this repo makes a
// temporary directory (tools/check-owned-temp.mjs fails on a raw `mkdtemp` in the system temp dir).
//
// `ownedTempDir(prefix)` makes `<root>/<prefix><pid>-XXXXXX` (root: `os.tmpdir()`). The process
// removes it when it ends: on a normal exit, `process.exit()`, an uncaught exception or unhandled
// rejection (all run 'exit' listeners), and on SIGINT, SIGTERM or SIGHUP when nothing else handles
// the signal (the process then dies by it, as it would have; when another listener handles it, the
// removal waits for the 'exit' that listener leads to). A process killed outright (SIGKILL, an OOM
// kill, a V8 abort) runs nothing: the next `ownedTempDir` with the same prefix in the same root
// removes every directory of that prefix whose pid is no longer alive. On Windows every signal
// another process sends is such a kill (only a console's Ctrl+C or close reaches a listener).
// Removing a directory earlier (`rm`, `rmSync`, `removeOwnedTemp`) stays fine.
//
// `containTmp()` contains a whole run: it makes an owned run directory and points TMPDIR at it, so
// what this process, its children and the tools they start (browsers, compilers, stores) leave in
// the temp dir goes when the run ends, or at the next run's sweep if the run was killed. A process
// whose ancestor already contains the run joins that run directory. Vitest runs contained through
// tools/lib/vitest-owned-tmp.ts (globalSetup); the repo's test, bench and release scripts call it
// first thing. Caches meant to outlive a run live outside the temp dir (~/.cache, node_modules/.cache).
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import process from 'node:process'

/** The environment variable naming the run directory a contained run's processes share. */
export const RUN_TMPDIR_ENV = 'CHRONOLOG_RUN_TMPDIR'
const SIGNALS = /** @type {const} */ (['SIGINT', 'SIGTERM', 'SIGHUP'])
/** What follows the prefix in an owned name: the creating pid and mkdtemp's six random characters. */
const OWNED_SUFFIX = /^([1-9]\d*)-[A-Za-z0-9]{6}$/u

const owned = new Set()
const swept = new Set()
let installed = false

function removeAll() {
  for (const dir of owned) {
    try { rmSync(dir, { recursive: true, force: true, maxRetries: 3 }) } catch { /* best effort while exiting */ }
  }
  owned.clear()
}

function onSignal(signal) {
  // Another listener owns this signal's outcome; its exit (if any) runs the 'exit' removal
  if (process.listenerCount(signal) > 1) return
  removeAll()
  for (const s of SIGNALS) process.removeListener(s, onSignal)
  process.kill(process.pid, signal)
}

function install() {
  if (installed) return
  installed = true
  process.on('exit', removeAll)
  // Worker threads get no signals; their 'exit' runs when the thread ends
  for (const signal of SIGNALS) process.on(signal, onSignal)
}

/** Whether a process with this pid exists (EPERM: it does, under another user). */
export function pidAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return /** @type {NodeJS.ErrnoException} */ (error).code === 'EPERM'
  }
}

/**
 * Removes the directories `<root>/<prefix><pid>-XXXXXX` whose pid is dead and that this user owns;
 * returns their paths. A live pid's directories (this process's included) are left alone.
 */
export function sweepOwnedTemp(prefix, root = tmpdir()) {
  checkPrefix(prefix)
  const removed = []
  let names
  try { names = readdirSync(root) } catch { return removed }
  const uid = process.getuid?.()
  for (const name of names) {
    if (!name.startsWith(prefix)) continue
    const match = OWNED_SUFFIX.exec(name.slice(prefix.length))
    if (!match) continue
    const pid = Number(match[1])
    if (pid === process.pid || pidAlive(pid)) continue
    const path = join(root, name)
    try {
      const stat = lstatSync(path)
      if (!stat.isDirectory() || (uid !== undefined && stat.uid !== uid)) continue
      rmSync(path, { recursive: true, force: true, maxRetries: 3 })
      removed.push(path)
    } catch { /* gone already, or another sweeper's */ }
  }
  return removed
}

function checkPrefix(prefix) {
  // A trailing digit would make the pid ambiguous; a separator would leave the root
  if (typeof prefix !== 'string' || !/^[A-Za-z0-9._-]*[A-Za-z._-]$/u.test(prefix)) {
    throw new TypeError(`owned temp prefix must be a file-name prefix not ending in a digit: ${JSON.stringify(prefix)}`)
  }
}

/**
 * A new directory `<root>/<prefix><pid>-XXXXXX` (root: `os.tmpdir()`, read at the call) that this
 * process removes when it ends, however it ends short of being killed outright; stale directories of
 * the same prefix left by dead processes are swept first (once per prefix and root per process).
 * @param {string} prefix
 * @param {{ root?: string }} [options]
 * @returns {string}
 */
export function ownedTempDir(prefix, options = {}) {
  checkPrefix(prefix)
  const root = resolve(options.root ?? tmpdir())
  const key = `${root}\0${prefix}`
  if (!swept.has(key)) {
    swept.add(key)
    sweepOwnedTemp(prefix, root)
  }
  mkdirSync(root, { recursive: true })
  install()
  const dir = mkdtempSync(join(root, `${prefix}${process.pid}-`))
  owned.add(dir)
  return dir
}

/** Removes an owned directory now (it stays harmless to remove it any other way). */
export function removeOwnedTemp(dir) {
  owned.delete(dir)
  rmSync(dir, { recursive: true, force: true, maxRetries: 3 })
}

/**
 * Points this process's (and so its children's) TMPDIR at an owned run directory and returns it.
 * Inside a run an ancestor contains (TMPDIR is that ancestor's live run directory), it returns that
 * directory and changes nothing.
 * @param {string} [prefix]
 * @returns {string}
 */
export function containTmp(prefix = 'chronolog-run-') {
  const inherited = process.env[RUN_TMPDIR_ENV]
  if (inherited && resolve(tmpdir()) === inherited && isDirectory(inherited)) return inherited
  const dir = ownedTempDir(prefix)
  process.env[RUN_TMPDIR_ENV] = dir
  process.env.TMPDIR = dir
  for (const name of ['TMP', 'TEMP']) if (process.env[name] !== undefined) process.env[name] = dir
  return dir
}

function isDirectory(path) {
  try { return lstatSync(path).isDirectory() } catch { return false }
}
