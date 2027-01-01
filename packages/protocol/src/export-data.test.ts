import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { materializeExportData } from './export-data.js'
import { MAX_EXPORT_ROWS, type TopicExportSpec } from './exports.js'

const valueOf = (spec: Parameters<typeof materializeExportData>[0], rows: unknown): unknown => {
  const data = materializeExportData(spec, rows)
  if (data?.layout !== 'value') throw new Error('not a value')
  return data.value
}

describe('a declared export', () => {
  it('keeps the keys that people wrote as keys, whatever objects share under that name', () => {
    const names = ['__proto__', 'constructor', 'toString', 'ann']
    const rows = names.map(name => ({ name, balance: 1, polluted: true }))
    const grouped = valueOf({ groupBy: 'name' }, rows) as Record<string, unknown>, keyed = valueOf({ by: 'name', fields: ['balance'] }, rows) as Record<string, unknown>
    expect(Object.keys(grouped)).toEqual(names)
    expect(Object.keys(keyed)).toEqual(names)
    expect(Object.entries(grouped).map(([, bucket]) => Object.keys(bucket as object))).toEqual([['0'], ['1'], ['2'], ['3']])
    expect(Object.keys(valueOf({ by: 'name', layout: 'balance16' }, rows) as object)).toEqual(names)
    // Nothing of it got onto what every object has
    expect(Object.keys(Object.prototype)).toEqual([])
    expect(Object.keys(Object)).toEqual([])
  })

  it('has one order of numbers and texts, however the rows came', () => {
    const at = [9, '5', 10, undefined, 'b', -1, 2.5], sorted = [undefined, -1, 2.5, 9, 10, '5', 'b']
    for (let turn = 0; turn < at.length; turn++) {
      const rows = [...at.slice(turn), ...at.slice(0, turn)].map(v => (v === undefined ? {} : { v }))
      expect((valueOf({ order: 'v' }, rows) as { v?: unknown }[]).map(row => row.v)).toEqual(sorted)
    }
    expect((valueOf({ order: 'v', last: 2 }, at.map(v => ({ v }))) as { v?: unknown }[]).map(row => row.v)).toEqual(['5', 'b'])
  })

  it('keeps rows with the same value in the order of their list, and of an object\'s members in that of their names', () => {
    const rows = Array.from({ length: 12 }, (_, n) => ({ n, at: 1 }))
    expect((valueOf({ order: 'at' }, rows) as { n: number }[]).map(row => row.n)).toEqual(rows.map(row => row.n))
    expect((valueOf({ order: 'at', last: 3 }, { columns: ['n', 'at'], rows: rows.map(({ n, at }) => [n, at]) }) as { n: number }[]).map(row => row.n)).toEqual([9, 10, 11])
    // However the object was made: of two rows under one key the same one stays
    const one = { a: { id: 'x', at: 1, n: 1 }, b: { id: 'x', at: 1, n: 2 } }, other = { b: one.b, a: one.a }
    const either: readonly TopicExportSpec[] = [{ order: 'at' }, { by: 'id' }]
    for (const spec of either) expect(valueOf(spec, other)).toEqual(valueOf(spec, one))
    expect(valueOf({ by: 'id', fields: ['n'] }, other)).toEqual({ x: { n: 2 } })
  })

  it('leaves out a row that does not fit, and has all the others', () => {
    const record = (n: number) => bytesToHex(new Uint8Array(64).fill(n)), bytes = (n: number) => new Uint8Array(64).fill(n)
    for (const bad of [null, 7, 'short', 'ab'.repeat(63), {}, { record64: 5 }, [], new Uint8Array(63)]) {
      expect(materializeExportData({ layout: 'record64' }, [record(1), bad, record(2)])).toEqual({ layout: 'record64', kind: 'list', records: [bytes(1), bytes(2)] })
      expect(materializeExportData({ layout: 'record64', by: 'id' }, [{ id: 'a', record64: record(1) }, { id: 'a', record64: bad }, { id: 'b', record64: bad }])).toEqual({ layout: 'record64', kind: 'map', records: new Map([['a', bytes(1)]]) })
    }
    for (const bad of [null, -1, 1.5, '-1', '1e3', 'x', 2n ** 96n, String(2n ** 96n), '9'.repeat(1_000), 'ff'.repeat(16), new Uint8Array(16).fill(1), {}, { balance: null }]) {
      expect(Object.keys(valueOf({ layout: 'balance16' }, { ann: 1, bad, zoe: String(2n ** 96n - 1n) }) as object)).toEqual(['ann', 'zoe'])
      expect(Object.keys(valueOf({ layout: 'balance16', by: 'id' }, [{ id: 'ann', balance: 1 }, { id: 'bad', balance: bad }]) as object)).toEqual(['ann'])
    }
  })

  it('is none with more rows than it may have, and never a part of them, but for the newest in an order', () => {
    const rows = Array.from({ length: MAX_EXPORT_ROWS + 1 }, (_, n) => ({ n })), plain: readonly TopicExportSpec[] = [{}, { by: 'n' }, { groupBy: 'n' }, { layout: 'balance16', by: 'n' }]
    for (const spec of plain) expect(materializeExportData(spec, rows)).toBeNull()
    expect(valueOf({ by: 'n' }, rows.slice(1))).toBeTypeOf('object')
    expect(valueOf({ order: 'n' }, rows)).toEqual(rows.slice(1))
  })
})
