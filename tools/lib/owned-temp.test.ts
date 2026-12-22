import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterAll, describe, expect, it } from 'vitest'
import { RUN_TMPDIR_ENV, ownedTempDir, removeOwnedTemp, sweepOwnedTemp } from './owned-temp.mjs'

const MODULE = pathToFileURL(resolve(import.meta.dirname, 'owned-temp.mjs')).href
const PREFIX = 'owned-temp-probe-'
/**
 * Windows has no POSIX signals between processes: `kill(pid, signal)` ends the process outright and
 * runs none of its listeners, whatever the signal. Such a death is the killed case there, so the
 * directory goes at the next sweep, not with the process.
 */
const WINDOWS = process.platform === 'win32'

/** A tiny node child running `body` (an ES module, `owned` imported); TMPDIR is `root`, outside any run. */
function child(root: string, body: string, extra: NodeJS.ProcessEnv = {}) {
  // Windows reads its temp dir from TEMP and TMP, not TMPDIR
  const env: NodeJS.ProcessEnv = { ...process.env, ...extra, TMPDIR: root, ...(WINDOWS ? { TEMP: root, TMP: root } : {}) }
  delete env[RUN_TMPDIR_ENV]
  const proc = spawn(process.execPath, ['--input-type=module', '-e', `import * as owned from ${JSON.stringify(MODULE)}\n${body}`], { env, stdio: ['ignore', 'pipe', 'pipe'] })
  let out = '', err = ''
  proc.stdout.setEncoding('utf8').on('data', (chunk: string) => { out += chunk })
  proc.stderr.setEncoding('utf8').on('data', (chunk: string) => { err += chunk })
  const exited = once(proc, 'exit') as Promise<[number | null, NodeJS.Signals | null]>
  return {
    proc,
    exited: exited.then(([code, signal]) => ({ code, signal, out, err })),
    /** The first `n` lines the child printed. */
    async lines(n: number): Promise<string[]> {
      while (out.split('\n').length <= n) {
        if (proc.exitCode !== null || proc.signalCode !== null) throw new Error(`child ended early: ${err}`)
        await new Promise(r => setTimeout(r, 10))
      }
      return out.split('\n').slice(0, n)
    },
  }
}

/** A pid that has just ended. */
async function deadPid(): Promise<number> {
  const proc = spawn(process.execPath, ['-e', ''], { stdio: 'ignore' })
  await once(proc, 'exit')
  return proc.pid!
}

const roots: string[] = []
function root(): string {
  const dir = ownedTempDir('owned-temp-test-')
  roots.push(dir)
  return dir
}
afterAll(() => { for (const dir of roots) removeOwnedTemp(dir) })

describe('owned temporary directories', () => {
  it.each(['SIGTERM', 'SIGINT', 'SIGHUP'] as const)('removes the directory on %s and dies by the signal', async signal => {
    const base = root()
    const c = child(base, `const dir = owned.ownedTempDir(${JSON.stringify(PREFIX)});
      (await import('node:fs')).writeFileSync(dir + '/file', 'x'); console.log(dir); setInterval(() => {}, 1000)`)
    const [dir] = await c.lines(1)
    expect(basename(dir!)).toMatch(new RegExp(`^${PREFIX}${c.proc.pid}-[A-Za-z0-9]{6}$`))
    expect(existsSync(join(dir!, 'file'))).toBe(true)
    c.proc.kill(signal)
    const result = await c.exited
    if (WINDOWS) {
      // Ended by the kill, not by its own exit; Node reports some of these signals as SIGKILL
      expect(result.code).toBe(null)
      expect(result.signal).not.toBe(null)
      expect(existsSync(join(dir!, 'file'))).toBe(true)
      expect(sweepOwnedTemp(PREFIX, base)).toEqual([dir])
    } else {
      expect(result).toMatchObject({ code: null, signal })
    }
    expect(existsSync(dir!)).toBe(false)
    expect(readdirSync(base)).toEqual([])
  })

  it('removes the directory on an uncaught error and on a normal exit', async () => {
    const base = root()
    const thrown = child(base, `console.log(owned.ownedTempDir(${JSON.stringify(PREFIX)})); setTimeout(() => { throw new Error('boom') }, 1)`)
    const failed = await thrown.exited
    expect(failed.code).toBe(1)
    expect(failed.err).toContain('boom')
    expect(existsSync(failed.out.trim())).toBe(false)
    const normal = await child(base, `console.log(owned.ownedTempDir(${JSON.stringify(PREFIX)}))`).exited
    expect(normal.code).toBe(0)
    expect(existsSync(normal.out.trim())).toBe(false)
    expect(readdirSync(base)).toEqual([])
  })

  it('leaves a signal another listener handles to that listener and removes at its exit', async () => {
    const base = root()
    const c = child(base, `const dir = owned.ownedTempDir(${JSON.stringify(PREFIX)});
      const { existsSync } = await import('node:fs')
      process.on('SIGTERM', () => { console.log('handled ' + existsSync(dir)); setTimeout(() => process.exit(3), 20) })
      console.log(dir); setInterval(() => {}, 1000)
      // No process can send Windows a signal it could handle, so the child raises the event itself
      if (process.platform === 'win32') setTimeout(() => process.emit('SIGTERM', 'SIGTERM'), 20)`)
    const [dir] = await c.lines(1)
    if (!WINDOWS) c.proc.kill('SIGTERM')
    const result = await c.exited
    expect(result).toMatchObject({ code: 3, signal: null })
    expect(result.out).toContain('handled true')
    expect(existsSync(dir!)).toBe(false)
  })

  it("sweeps dead pids' directories of its prefix and leaves live pids' and other names alone", async () => {
    const base = root()
    const dead = await deadPid()
    const live = child(base, `console.log('up'); setInterval(() => {}, 1000)`)
    await live.lines(1)
    const names = {
      dead: `${PREFIX}${dead}-AbC123`,
      live: `${PREFIX}${live.proc.pid}-AbC123`,
      mine: `${PREFIX}${process.pid}-AbC123`,
      otherPrefix: `owned-temp-other-${dead}-AbC123`,
      longerPrefix: `${PREFIX}x-${dead}-AbC123`,
      unrelated: `${PREFIX}${dead}-notmkdtemp`,
    }
    for (const name of Object.values(names)) {
      mkdirSync(join(base, name))
      writeFileSync(join(base, name, 'f'), 'x')
    }
    const made = ownedTempDir(PREFIX, { root: base })
    expect(readdirSync(base).sort()).toEqual([...Object.values(names).filter(n => n !== names.dead), basename(made)].sort())
    // Once the live pid ends, the next sweep takes its directory too
    live.proc.kill('SIGKILL')
    await live.exited
    expect(sweepOwnedTemp(PREFIX, base)).toEqual([join(base, names.live)])
    expect(existsSync(made)).toBe(true)
  })

  it("runs a contained child's run in an owned TMPDIR and removes a killed grandchild's leftovers", async () => {
    const base = root()
    // The runner's grandchild writes into the temp dir as a browser or compiler would, then is killed
    const grandchild = `import { containTmp } from ${JSON.stringify(MODULE)}
      import { mkdirSync, writeFileSync } from 'node:fs'
      import { tmpdir } from 'node:os'
      console.log(containTmp() === tmpdir() ? 'joined' : 'nested')
      mkdirSync(tmpdir() + '/.org.chromium.Chromium.abc'); writeFileSync(tmpdir() + '/.org.chromium.Chromium.abc/leftover', 'x')
      process.kill(process.pid, 'SIGKILL')`
    const runner = child(base, `const dir = owned.containTmp()
      const { spawnSync } = await import('node:child_process')
      const { readdirSync } = await import('node:fs')
      const nested = spawnSync(process.execPath, ['--input-type=module', '-e', process.env.GRANDCHILD], { encoding: 'utf8' })
      console.log(dir); console.log(nested.stdout.trim() + ' ' + nested.signal + ' ' + readdirSync(dir).join(','))`, { GRANDCHILD: grandchild })
    const result = await runner.exited
    const [dir, report] = result.out.trim().split('\n')
    expect(result.code).toBe(0)
    expect(basename(dir!)).toMatch(new RegExp(`^chronolog-run-${runner.proc.pid}-`))
    // Windows reports a process that killed itself as an exit, with no signal
    expect(report).toBe(`joined ${WINDOWS ? null : 'SIGKILL'} .org.chromium.Chromium.abc`)
    expect(readdirSync(base)).toEqual([])
  })

  it("sweeps a killed run's directory, with its leftovers, at the next contained run", async () => {
    const base = root()
    const killed = child(base, `const dir = owned.containTmp(); (await import('node:fs')).writeFileSync(dir + '/leftover', 'x'); console.log(dir); setInterval(() => {}, 1000)`)
    const [dir] = await killed.lines(1)
    killed.proc.kill('SIGKILL')
    await killed.exited
    expect(existsSync(join(dir!, 'leftover'))).toBe(true)
    const next = await child(base, `console.log(owned.containTmp())`).exited
    expect(next.code).toBe(0)
    expect(existsSync(dir!)).toBe(false)
    expect(readdirSync(base)).toEqual([])
  })

  it('rejects a prefix that would make the pid ambiguous or leave the root', () => {
    expect(() => ownedTempDir('build7')).toThrow(TypeError)
    expect(() => ownedTempDir('../escape-')).toThrow(TypeError)
  })

  it('runs vitest itself inside an owned run directory', () => {
    expect(process.env[RUN_TMPDIR_ENV]).toBe(resolve(tmpdir()))
    expect(basename(tmpdir())).toMatch(/^chronolog-(?:vitest|run)-\d+-[A-Za-z0-9]{6}$/u)
  })
})
