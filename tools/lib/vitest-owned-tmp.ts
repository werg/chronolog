/**
 * Vitest globalSetup: the run, its workers and whatever they start keep their temporary files in an
 * owned run directory (`containTmp`), removed at teardown, on the run's signals and exit, or by the
 * next run's sweep if this one was killed. Workers inherit TMPDIR because the pool starts after this.
 */
import { RUN_TMPDIR_ENV, containTmp, removeOwnedTemp } from './owned-temp.mjs'

const NAMES = [RUN_TMPDIR_ENV, 'TMPDIR', 'TMP', 'TEMP'] as const

export default function setup(): () => void {
  const before = NAMES.map(name => process.env[name])
  const dir = containTmp('chronolog-vitest-')
  // A run an ancestor contains belongs to that ancestor
  if (dir === before[0]) return () => {}
  return () => {
    NAMES.forEach((name, i) => {
      const value = before[i]
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    })
    removeOwnedTemp(dir)
  }
}
