/** What quickjs-ng gets wrong and our build of it does as the language says (`quickjs/engine.patch`). */
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { QuickJsSandbox } from './quickjs-sandbox.js'

const LOOPS: readonly (readonly [name: string, loop: string, seen: unknown])[] = [
  ['for', 'for (let i = 0; i < 3; i++) { made.push(() => i); continue }', [0, 1, 2]],
  ['for, some turns', 'for (let i = 0; i < 4; i++) { made.push(() => i); if (i & 1) continue; n++ }', [0, 1, 2, 3]],
  ['for, a variable of the body', 'for (let i = 0; i < 3; i++) { const k = i * 2; made.push(() => k); if (k > 0) continue; n++ }', [0, 2, 4]],
  ['for-of', 'for (const item of [5, 6, 7]) { made.push(() => item); if (item > 5) continue; n++ }', [5, 6, 7]],
  ['for-in', "for (const key in { a: 1, b: 2, c: 3 }) { made.push(() => key); if (key !== 'a') continue; n++ }", ['a', 'b', 'c']],
  ['while', 'while (n < 3) { let k = n++; made.push(() => k); if (k < 2) continue; n += 0 }', [0, 1, 2]],
  ['do-while', 'do { let k = n++; made.push(() => k); if (k < 2) continue; n += 0 } while (n < 3)', [0, 1, 2]],
  ['a labelled continue', 'outer: for (let i = 0; i < 2; i++) for (let k = 0; k < 3; k++) { made.push(() => [i, k]); if (k) continue outer }', [[0, 0], [0, 1], [1, 0], [1, 1]]],
  ['a continue that leaves a try', 'for (let i = 0; i < 3; i++) { try { made.push(() => i); continue } finally { n++ } }', [0, 1, 2]],
  ['a throw that leaves a try', 'for (let i = 0; i < 3; i++) { try { let k = i; made.push(() => k); throw 1 } catch {} }', [0, 1, 2]],
  ['a throw that leaves a loop in a try', 'for (let i = 0; i < 3; i++) { try { for (let k = i; ;) { made.push(() => k); null.x } } catch {} }', [0, 1, 2]],
  ['a throw that a finally ends', 'for (let i = 0; i < 3; i++) { try { let k = i; made.push(() => k); throw 1 } finally { continue } }', [0, 1, 2]],
  ['a throw that leaves a catch', 'for (let i = 0; i < 2; i++) { try { try { throw i } catch (e) { let k = e; made.push(() => [e, k]); throw 1 } finally { n++ } } catch {} }', [[0, 0], [1, 1]]],
  ['a variable around the try', 'for (let i = 0; i < 3; i++) { let k = i; try { made.push(() => k); throw 1 } catch { k += 10 } k++ }', [11, 12, 13]],
  ['a turn that goes on to its end', 'for (let i = 0; i < 3; i++) made.push(() => i)', [0, 1, 2]],
]

const OTHERS: typeof LOOPS = [
  ['a function in a block beside a let of its name', 'const g = 5; made.push((() => { { { function g() {} } let g = 1 } return () => g })())', [5]],
  ['a function in a block, from outside it', 'made.push(() => { { function g() {} } try { return g } catch (e) { return e.name } })', ['ReferenceError']],
  ['a const before its declaration', "made.push(() => { try { (() => { x = 1; const x = 2 })() } catch (e) { return e.name } })", ['ReferenceError']],
  ['a const after its declaration', "made.push(() => { try { (() => { const x = 2; x = 1 })() } catch (e) { return e.name } })", ['TypeError']],
]

describe('the engine of reducers', () => {
  it.for([['a function made in a loop sees the variables of its own turn', LOOPS], ['a name is what its block says', OTHERS]] as const)('%s, in a reducer and in its queries', { timeout: 60_000 }, async ([, cases]) => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = new QuickJsSandbox()
    const source = `const loops = {\n${cases.map(([name, loop]) => `${JSON.stringify(name)}() { const made = []; let n = 0; ${loop}; return made.map(see => see()) },`).join('\n')}\n}
      const all = () => Object.fromEntries(Object.entries(loops).map(([name, run]) => [name, run()]))
      export default { reduce() { return { ok: true, state: all() } }, query() { return all() } }`
    const call = {
      imports: {}, builtins: {}, moduleSpecifier: `cas:sha256-${await cas.put(utf8(source), [], 'private')}`, exportName: 'default', logId: 'ab'.repeat(32), state: null, payload: null, topics: {},
      tx: { opId: '0'.repeat(64), author: '1'.repeat(64), authorTimestampMs: 5, operationId: 'op' }, cas, casPartition: 'private', maxMemoryBytes: 64 << 20, maxFuel: 10_000,
    } as const
    const seen = Object.fromEntries(cases.map(([name, , each]) => [name, each]))
    expect(await sandbox.invoke({ ...call, method: 'reduce', readOnly: false })).toEqual({ ok: true, value: { ok: true, state: seen } })
    expect(await sandbox.invoke({ ...call, method: 'query', readOnly: true })).toEqual({ ok: true, value: seen })
  })
})
