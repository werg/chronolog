import { describe, expect, it } from 'vitest'
import { blake3Sync, bytesToHex, hexToBytes } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'
import { DomainFoldEngine } from './domain-fold.js'
import { entryBy } from './entry.fixture.js'
import { onceMark } from './entry.js'
import { openRules } from './log-rules.fixture.js'
import { ackedRows, decodeOutboxHead, outboxReceiverKey, outboxRows, refusedDelivery, type OutboxRow, type ShownFrom } from './outbox.js'

const LOG = 'b'.repeat(64), PROG = '2'.repeat(64), FACT = 'c'.repeat(64)
const sender = { factId: FACT, command: 0, topic: 'pay', author: 'd'.repeat(64), logId: LOG, kept: (value: unknown) => value }
const send = (more: object = {}) => ({ to: { domain: 'shop', topic: 'in' }, slot: 'a', payload: { n: 1 }, ...more })
const rowOf = (more: object = {}): OutboxRow => outboxRows([send(more)], sender)![0]!

/** What a sibling's proof of these rows comes to, each taken by `topic`. */
const shownOf = (rows: readonly OutboxRow[], topic = 'in'): ShownFrom => ({
  from: { scope: 'self', domain: 'ledger' },
  rows: rows.flatMap(({ receiver, id, source, head }) => [
    { path: ['out', receiver, id], found: 'map' as const, value: 5, taken: ['topic', topic] },
    { path: ['out', receiver, id, 'source'], found: 'value' as const, value: source, taken: null },
    { path: ['out', receiver, id, 'head'], found: 'record' as const, value: head, taken: null },
  ]),
})

describe('the outbox', () => {
  it('has a head that says what was sent, and refuses what would be read as something else', () => {
    const head = decodeOutboxHead(rowOf({ amount: '79228162514264337593543950335', kind: 7, asset: 1, sender: 2, receiver: 0xffff_ffff, ends: 120_000 }).head)
    expect(head).toEqual({ payloadDigest: blake3Sync(encodeKernelCbor({ n: 1 })), amount: 2n ** 96n - 1n, endsMinute: 2, kind: 7, asset: 1, sender: 2, receiver: 0xffff_ffff })
    for (const wrong of [
      { amount: 'abc' }, { amount: -1 }, { amount: 1.5 }, { amount: Number.NaN }, { amount: {} }, { amount: 2n ** 96n },
      { receiver: 2 ** 32 + 5 }, { kind: -1 }, { asset: 0.5 }, { sender: '5' }, { slot: '' }, { ends: -1 }, { to: null }, { to: { domain: 'shop', topic: 'in', logId: 'x' } },
    ]) expect(outboxRows([send(wrong)], sender), JSON.stringify(Object.keys(wrong))).toBeNull()
    expect(outboxRows([send(), send()], sender)).toBeNull()
    expect(outboxRows({}, sender)).toBeNull()
  })

  it('goes to a sibling by either name of its own log', () => {
    expect(rowOf({ to: { domain: 'shop', topic: 'in', logId: LOG } })).toEqual(rowOf())
    expect(rowOf({ to: { domain: 'shop', topic: 'in', logId: 'a'.repeat(64) } }).receiver).toBe(outboxReceiverKey({ logId: 'a'.repeat(64), domain: 'shop', topic: 'in' }))
  })

  it('hands over only what the rows say of a message', () => {
    const row = rowOf(), item = { id: row.id, payload: row.payload, source: row.source, entry: row.entry }
    const check = (items: unknown, more: object = {}) => refusedDelivery({ items, shown: [shownOf([row])], topic: 'in', domain: 'shop', logId: LOG, takes: ['self:ledger/pay'], ...more })?.code ?? null
    expect(check([item])).toBeNull()
    expect(check([{ id: row.id, payload: row.payload }])).toBeNull()
    expect(check([{ ...item, payload: { n: 2 } }])).toBe('OUTBOX_PAYLOAD_MISMATCH:in')
    expect(check([item, item])).toBe('OUTBOX_UNVERIFIED:in')
    // What a program would go by, and no proof says
    expect(check([{ ...item, source: 'payroll' }])).toBe('OUTBOX_ITEM_MISMATCH:in')
    expect(check([{ ...item, entry: { ...row.entry, id: 'e'.repeat(64) } }])).toBe('OUTBOX_ITEM_MISMATCH:in')
    expect(check([{ ...item, amount: 1_000_000 }])).toBe('OUTBOX_ITEM_MISMATCH:in')
    expect(check([item], { takes: ['self:ledger/other'] })).toBe('OUTBOX_NOT_TAKEN:in')
    expect(check([item], { takes: undefined })).toBe('OUTBOX_NOT_TAKEN:in')
    expect(check([item], { domain: 'elsewhere' })).toBe('OUTBOX_TARGET_MISMATCH:in')
  })

  it('is left by a row that was taken, or that nobody can take any more', () => {
    const open = rowOf(), late = rowOf({ slot: 'b', ends: 1_000 }), log = hexToBytes(LOG), held = new Map([open, late].map(row => [row.id, row]))
    const ack = (row: OutboxRow, atMs: number, shown: readonly ShownFrom[] = []) =>
      ackedRows({ items: [{ receiver: row.receiver, id: row.id }], shown, domain: 'ledger', log, atMs, rowAt: (_, id) => held.get(id) })
    expect(ack(open, 5_000)).toEqual({ refused: 'OUTBOX_ACK_UNVERIFIED' })
    expect(ack(late, 1_000)).toEqual({ refused: 'OUTBOX_ACK_UNVERIFIED' })
    expect(ack(late, 1_001)).toEqual({ rows: [{ receiver: late.receiver, id: late.id }] })
    const mark = onceMark(['topic', 'in'], { log, domain: 'ledger', map: ['out', open.receiver], key: open.id })
    const taken = (domain: string): ShownFrom => ({ from: { scope: 'self', domain }, rows: [{ path: ['once', 'never', `${LOG}/ledger`, mark], found: 'value', value: FACT, taken: null }] })
    expect(ack(open, 5_000, [taken('shop')])).toEqual({ rows: [{ receiver: open.receiver, id: open.id }] })
    // Only the receiver says what it took
    expect(ack(open, 5_000, [taken('elsewhere')])).toEqual({ refused: 'OUTBOX_ACK_UNVERIFIED' })
  })

  it('refuses a bad message on every device and folds on, drops none of an applied topic, and comes back with an exported state', async () => {
    const build = (): DomainFoldEngine => {
      const e = new DomainFoldEngine({ domain: 'ledger', label: 'public', logId: LOG })
      e.registerProgram({ hash: PROG, parallel: true, takesFrom: ['pay'], reduce: (_state, command, input) => {
        if (command === 'pass') return { state: command, applies: [{ topic: 'other', commands: [{ command: 'send', arguments: {} }] }] }
        return { state: command, outbox: [send({ amount: (input as { amount?: unknown }).amount ?? 1 })] as never }
      } })
      for (const t of ['pay', 'other']) e.bindInitial(t, PROG, null)
      return e
    }
    const e = build(), by = new Uint8Array(32).fill(33), rules = openRules({ admit: () => ({}) })
    const entry = (n: number, command: string, input: object) => ({ entry: entryBy(by, 1000 + n, { log: LOG, domain: 'ledger', commands: [{ topic: 'pay', command, input }] }), rules })
    const outcomes = await e.fold([entry(1, 'send', { amount: 'abc' }), entry(2, 'pass', {}), entry(3, 'send', { amount: 5 })])
    expect(outcomes.map(o => o.reason ?? o.status)).toEqual(['OUTBOX_INVALID: pay', 'APPLY_NOT_FINAL: other', 'accepted'])
    expect([...e.outboxRows().values()].flatMap(rows => [...rows.values()].map(row => decodeOutboxHead(row.head).amount))).toEqual([5n])

    const again = build()
    again.importState(structuredClone(e.exportState()))
    expect(again.exportState()).toEqual(e.exportState())
    expect(bytesToHex(encodeKernelCbor([...again.outboxRows().values()].map(rows => [...rows.values()])))).toBe(bytesToHex(encodeKernelCbor([...e.outboxRows().values()].map(rows => [...rows.values()]))))
  })
})
