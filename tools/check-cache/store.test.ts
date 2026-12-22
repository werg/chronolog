import { mkdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { ownedTempDir } from '../lib/owned-temp.mjs'
// @ts-expect-error: a plain .mjs tool without declarations
import { InputReader } from './inputs.mjs'
// @ts-expect-error: a plain .mjs tool without declarations
import { MAX_AGE_DAYS, ResultStore } from './store.mjs'
// @ts-expect-error: a plain .mjs tool without declarations
import { digestInputs, vitestInputs } from './traces.mjs'

type Input = ['f' | 'd' | 'r' | 'p', string, string]
let root: string
beforeEach(() => {
  root = ownedTempDir('check-cache-store-')
  mkdirSync(join(root, 'dir'))
  writeFileSync(join(root, 'a.ts'), 'a')
  writeFileSync(join(root, 'dir/one'), '')
})
afterEach(() => rmSync(root, { recursive: true, force: true }))

const inputs = (): Input[] => {
  const reader = new InputReader(root) as { value: (type: string, path: string) => string }
  return ([['f', 'a.ts'], ['f', 'absent.ts'], ['d', 'dir'], ['p', 'later.ts']] as const).map(([type, path]) => [type, path, reader.value(type, path)])
}
type Store = { size: number; lookup: (key: string, reader: unknown) => { entry: object | null }; add: (pass: object) => void; save: () => void }
const store = (now?: number) => new ResultStore(join(root, 'store'), now === undefined ? {} : { now }) as Store
const reused = (s: Store) => s.lookup('key', new InputReader(root)).entry !== null
const pass = () => { const s = store(); s.add({ key: 'key', unit: 'u', inputs: inputs(), commit: 'c' }); s.save(); return s }

describe('the store of passes', () => {
  it('reuses a pass only while every input is as it was', () => {
    pass()
    expect(reused(store())).toBe(true)
    const edits: [string, string][] = [['a.ts', 'b'], ['absent.ts', ''], ['dir/two', ''], ['later.ts', '']]
    for (const [path, text] of edits) {
      writeFileSync(join(root, path), text)
      expect(reused(store()), path).toBe(false)
      if (path === 'a.ts') writeFileSync(join(root, path), 'a')
      else rmSync(join(root, path))
      expect(reused(store()), path + ' undone').toBe(true)
    }
    expect(store().lookup('other', new InputReader(root)).entry).toBeNull()
  })

  it('ignores an entry that was altered', () => {
    pass()
    const path = join(root, 'store/results.json'), data = JSON.parse(readFileSync(path, 'utf8'))
    writeFileSync(join(root, 'a.ts'), 'b')
    const now = inputs()
    // Its inputs rewritten to today's, without the run that would show it still passes
    data.records = now
    writeFileSync(path, JSON.stringify(data))
    expect(store().size).toBe(0)
  })

  it('drops a pass after its time', () => {
    pass()
    const day = 86_400_000
    expect(store(Date.now() + (MAX_AGE_DAYS - 1) * day).size).toBe(1)
    expect(store(Date.now() + (MAX_AGE_DAYS + 1) * day).size).toBe(0)
    expect(store(Date.now() - 2 * day).size).toBe(0)
  })
})

describe('the inputs of a run', () => {
  const trace = (name: string, records: object[]) => writeFileSync(join(root, 'trace', name + '.jsonl'), records.map(r => JSON.stringify(r) + '\n').join(''))
  const run = (worker: object[], child: object[] | null) => {
    mkdirSync(join(root, 'trace'), { recursive: true })
    const test = join(root, 'a.ts')
    trace('main', [{ t: 'start', spawn: null }, { t: 's', id: 'w', cmd: 'worker' }, { t: 'f', p: test, size: 1, mtime: 1_000 }])
    trace('worker', [{ t: 'start', spawn: 'w' }, { t: 'o', p: test }, { t: 'm', id: test }, ...worker])
    if (child !== null) trace('child', [{ t: 'start', spawn: 'c' }, ...child])
    utimesSync(test, 1, 1)
    const found = (vitestInputs(root, join(root, 'trace')) as Map<string, object>).get('a.ts')
    return digestInputs(new InputReader(root), found) as { reasons: string[]; inputs: Input[] }
  }

  it('are complete only when every process it started reported', () => {
    const spawns = { t: 's', id: 'c', cmd: 'git status' }
    expect(run([], null).reasons).toEqual([])
    const followed = run([spawns], [{ t: 'd', p: join(root, 'dir') }])
    expect(followed.reasons).toEqual([])
    expect(followed.inputs.map(input => input[1]).sort()).toEqual(['a.ts', 'dir'])
    rmSync(join(root, 'trace'), { recursive: true })
    expect(run([spawns], null).reasons).toEqual(['starts a process the tracer cannot follow: git status'])
    expect(run([{ t: 'u', reason: 'opens a connection' }], null).reasons).toEqual(['opens a connection'])
  })

  it('are refused when one changed after the run read it', () => {
    expect(run([{ t: 'f', p: join(root, 'dir/one'), size: 7, mtime: 0 }], null).reasons).toEqual(['an input changed while it ran: dir/one'])
  })
})
