import { readFileSync } from 'node:fs'
import { describe, expect, it, vi } from 'vitest'
import { advanceStdHistory, checkStdHistory, STD_HISTORY_FORMAT, type StdHistory } from './std-history.js'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { seedStandardModules, STANDARD_MODULE_SOURCES, STANDARD_MODULE_IMPORTS, STANDARD_MODULE_SUPERSEDED, supersededStandardModule } from './std-modules.js'

const ref = (n: number) => `cas:sha256-${n.toString(16).padStart(64, '0')}`
const shipped = JSON.parse(readFileSync(new URL('./std/programs/history.json', import.meta.url), 'utf8')) as StdHistory
// chronolog/proc-tree before its interrupt keys followed the deliver rule (48f5e9e1)
const PROC_TREE_BEFORE_INTERRUPT_KEYS = 'cas:sha256-52179106bc16990689d0fdebf515db4d66e79dd4438a080debf1de301e32b4ea'

describe('standard program history', () => {
  it('lists a program\'s former ref when its ref changes, keeps a program no longer shipped, and only grows', () => {
    const first = advanceStdHistory(null, { 'chronolog/a': ref(1), 'chronolog/b': ref(2) })
    expect(first).toEqual({ format: STD_HISTORY_FORMAT, programs: { 'chronolog/a': { current: ref(1), superseded: [] }, 'chronolog/b': { current: ref(2), superseded: [] } } })
    const second = advanceStdHistory(first, { 'chronolog/a': ref(3) })
    expect(second.programs['chronolog/a'], 'a changed program lists its former ref').toEqual({ current: ref(3), superseded: [ref(1)] })
    expect(second.programs['chronolog/b'], 'a program no longer shipped keeps its entry').toEqual({ current: ref(2), superseded: [] })
    // Back to a former source: listed once, and nothing is dropped
    const third = advanceStdHistory(second, { 'chronolog/a': ref(1) })
    expect(third.programs['chronolog/a']).toEqual({ current: ref(1), superseded: [ref(1), ref(3)] })
    expect(() => checkStdHistory(first, second)).not.toThrow()
    expect(() => checkStdHistory(second, third)).not.toThrow()
  })

  it('refuses a history that drops a superseded ref, a former current ref or a program', () => {
    const before = advanceStdHistory(advanceStdHistory(null, { 'chronolog/a': ref(1), 'chronolog/b': ref(5) }), { 'chronolog/a': ref(2), 'chronolog/b': ref(5) })
    const without = (programs: StdHistory['programs']): StdHistory => ({ format: STD_HISTORY_FORMAT, programs })
    expect(() => checkStdHistory(before, without({ ...before.programs, 'chronolog/a': { current: ref(2), superseded: [] } })), 'a removed superseded ref')
      .toThrow('STD_HISTORY_ENTRY_REMOVED:chronolog/a:' + ref(1))
    expect(() => checkStdHistory(before, without({ ...before.programs, 'chronolog/a': { current: ref(3), superseded: [ref(1)] } })), 'a former current ref not kept')
      .toThrow('STD_HISTORY_ENTRY_REMOVED:chronolog/a:' + ref(2))
    expect(() => checkStdHistory(before, without({ 'chronolog/a': before.programs['chronolog/a']! })), 'a removed program')
      .toThrow('STD_HISTORY_ENTRY_REMOVED:chronolog/b:' + ref(5))
  })

  it('ships a history whose current refs are this build\'s, which knows the process tree before its interrupt keys', () => {
    expect(() => checkStdHistory(shipped, advanceStdHistory(shipped, STANDARD_MODULE_IMPORTS))).not.toThrow()
    for (const [specifier, current] of Object.entries(STANDARD_MODULE_IMPORTS)) {
      expect(shipped.programs[specifier]?.current, specifier).toBe(current)
      expect(STANDARD_MODULE_SUPERSEDED[specifier]).toEqual(shipped.programs[specifier]!.superseded)
    }
    expect(supersededStandardModule('chronolog/proc-tree', PROC_TREE_BEFORE_INTERRUPT_KEYS), 'a replaced process tree is known').toBe(true)
    expect(supersededStandardModule('chronolog/proc-tree', STANDARD_MODULE_IMPORTS['chronolog/proc-tree']!), 'the current one is not superseded').toBe(false)
    expect(supersededStandardModule('chronolog/proc-tree', ref(9)), 'an unknown ref is not superseded').toBe(false)
  })
})

it('seeds the public standard modules under one retention fence, including on repeat', async () => {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const commit = vi.spyOn(cas.retention, 'tryCommit')
  for (const n of [1, 2]) {
    expect(await seedStandardModules(cas)).toEqual(STANDARD_MODULE_IMPORTS)
    expect(commit).toHaveBeenCalledTimes(n)
    const reopened = new ContentAddressedStore({ store })
    for (const [name, ref] of Object.entries(STANDARD_MODULE_IMPORTS)) {
      const node = await reopened.get(ref.slice('cas:sha256-'.length), 'public')
      expect(new TextDecoder().decode(node?.bytes)).toBe(STANDARD_MODULE_SOURCES[name])
    }
  }
  commit.mockRejectedValueOnce(new Error('storage interrupted'))
  await expect(seedStandardModules(cas)).rejects.toThrow('storage interrupted')
  expect(await seedStandardModules(cas)).toEqual(STANDARD_MODULE_IMPORTS)
})
