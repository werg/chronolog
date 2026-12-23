import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { seedStandardModules, STANDARD_MODULE_IMPORTS, STANDARD_MODULE_SOURCES, standardProgramStanding } from './std-modules.js'
import { checkStandardReleases, releaseStandardProgram, standardProgramRelease } from './std-release.js'

const TREE = 'chronolog/proc-tree'
const own = STANDARD_MODULE_SOURCES[TREE]!
const release = standardProgramRelease(TREE, utf8(own))!
const at = (number: number, body = 'export default {}\n') => releaseStandardProgram(TREE, number, body)

describe('the release of a standard program', () => {
  it('is part of the source every shipped program is pinned by', () => {
    for (const [name, source] of Object.entries(STANDARD_MODULE_SOURCES)) {
      expect(standardProgramRelease(name, utf8(source)), name).toBeGreaterThan(0)
    }
    expect(standardProgramRelease('chronolog/sql', utf8(own)), 'another program\'s').toBeNull()
    for (const text of ['', 'export default {}\n', at(3).split('\n')[0]!, '\n' + at(3), `// ${TREE} release 3\nexport default {}\n`]) {
      expect(standardProgramRelease(TREE, utf8(text)), JSON.stringify(text.slice(0, 40))).toBeNull()
    }
    expect(standardProgramRelease(TREE, utf8(at(3, '')))).toBe(3)
    for (const number of [-1, 1.5, 1e9, NaN]) expect(() => at(number)).toThrow('STANDARD_RELEASE_INVALID')
  })

  it('has to rise with every change of the program', () => {
    const check = (before: string, after: string) => () => { checkStandardReleases({ [TREE]: before }, { [TREE]: after }) }
    expect(check(at(3), at(3)), 'no change').not.toThrow()
    expect(check(at(3), at(4, 'changed\n'))).not.toThrow()
    expect(check(at(3), at(4)), 'a higher number alone').not.toThrow()
    expect(check(at(3), at(3, 'changed\n'))).toThrow(`STANDARD_RELEASE_UNCHANGED:${TREE}: it changed since release 3; set release 4`)
    expect(check(at(3), at(2)), 'never down').toThrow('STANDARD_RELEASE_UNCHANGED')
    expect(check(at(3), 'changed\n'), 'no number').toThrow('STANDARD_RELEASE_UNCHANGED')
    expect(() => { checkStandardReleases({}, { [TREE]: at(1) }) }, 'a new program').not.toThrow()
  })
})

describe('how a bound program stands to this build\'s', () => {
  const store = () => new ContentAddressedStore({ store: new MemoryBytesStore() })
  const put = (cas: ContentAddressedStore, source: string | Uint8Array) =>
    cas.put(typeof source === 'string' ? utf8(source) : source, [], 'public').then(hash => `cas:sha256-${hash}`)

  it('is older only when it is an unchanged program of a lower release', async () => {
    const cas = store()
    const standing = async (source: string | Uint8Array) => standardProgramStanding({ cas }, TREE, await put(cas, source))
    expect(await standardProgramStanding({ cas }, TREE, STANDARD_MODULE_IMPORTS[TREE]!), 'needs no read').toBe('current')
    expect(await standing(at(release - 1))).toBe('older')
    expect(await standing(at(release + 1))).toBe('newer')
    expect(await standing(at(release)), 'two builds of ours with one number').toBe('differs')
    expect(await standing('export default {}\n'), 'a program of the log\'s own').toBe('foreign')
    expect(await standing(STANDARD_MODULE_SOURCES['chronolog/sql']!), 'another standard program').toBe('foreign')
    expect(await standardProgramStanding({ cas }, 'chronolog/none', await put(cas, at(1)))).toBe('foreign')
  })

  it('is foreign when somebody changed a copy, of this release or an older one', async () => {
    const cas = store()
    const body = own.slice(own.indexOf('\n') + 1)
    for (const [number, source] of [[release, own], [release - 1, at(release - 1, body)]] as const) {
      const middle = Math.floor(source.length / 2)
      const copies: Record<string, string | Uint8Array> = {
        'one character': source.slice(0, middle) + (source[middle] === ' ' ? '\t' : ' ') + source.slice(middle + 1),
        'only the number': source.replace(` release ${number} `, ` release ${number + 5} `),
        'only the name': source.replace(TREE, 'chronolog/proc-free'),
        'line endings': source.replaceAll('\n', '\r\n'),
        'line endings below the first line': source.slice(0, source.indexOf('\n') + 1) + source.slice(source.indexOf('\n') + 1).replaceAll('\n', '\r\n'),
        'a byte order mark': new Uint8Array([0xef, 0xbb, 0xbf, ...utf8(source)]),
        'a line at the end': source + '\n',
        'no last line end': source.slice(0, -1),
      }
      for (const [change, copy] of Object.entries(copies)) {
        expect(await standardProgramStanding({ cas }, TREE, await put(cas, copy)), `${change}, release ${number}`).toBe('foreign')
      }
    }
  })

  it('fetches a program the device does not hold, and says when it cannot', async () => {
    const elsewhere = store(), cas = store()
    const text = at(release + 1), ref = await put(elsewhere, text)
    expect(await standardProgramStanding({ cas }, TREE, ref)).toBe('unread')
    const offline = { fetchContent: vi.fn(async () => { throw new Error('offline') }) }
    expect(await standardProgramStanding({ cas, session: offline }, TREE, ref)).toBe('unread')
    const online = { fetchContent: vi.fn(async () => { await put(cas, text) }) }
    expect(await standardProgramStanding({ cas, session: online }, TREE, ref)).toBe('newer')
    expect(online.fetchContent).toHaveBeenCalledExactlyOnceWith([ref.slice('cas:sha256-'.length)])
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
