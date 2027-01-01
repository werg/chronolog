import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { generateMlKemKeyPair } from '@chronolog/crypto'
import { encodeRunWork, openOutput, runSalt, sealOutput, type RunWork, type RunWorkRecord } from '@chronolog/derivations/runs'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  actHash, freshOf, openTaskWork, openTaskWorkWith, readTask, recordOf, sealTaskWork, standingTask, taskDraftId, taskId, taskSlotKey, taskWorkKey,
  type SlotInput, type StandingTask, type TaskFormatCode,
} from './index.js'

interface Vectors {
  readonly tasks: readonly { readonly task: StandingTask; readonly id: string; readonly draftId: string }[]
  readonly key: string
  readonly workKey: string
  readonly slotKeys: readonly { readonly n: number; readonly key: string }[]
  readonly slots: readonly { readonly slot: SlotInput; readonly fresh: string }[]
  readonly record: RunWorkRecord
  readonly slotRecord: RunWorkRecord
  readonly act: { readonly task: string; readonly n: number; readonly what: JsonValue; readonly hash: string }
}
const vectors = JSON.parse(readFileSync(new URL('./forms.vectors.json', import.meta.url), 'utf8')) as Vectors
const [every, onChange] = vectors.tasks.map(({ task }) => task) as [StandingTask, StandingTask]
const withCode = (code: TaskFormatCode): Error => expect.objectContaining({ name: 'TaskFormatError', code }) as Error

describe('the form', () => {
  it('gives the ids, hashes and keys of the vectors', () => {
    for (const { task, id, draftId } of vectors.tasks) {
      expect(readTask(task)).toEqual(task)
      expect([taskId(task), taskDraftId(task)]).toEqual([id, draftId])
      expect(taskId(Object.fromEntries(Object.entries(task).reverse()) as unknown as StandingTask)).toBe(id)
    }
    const key = hexToBytes(vectors.key)
    expect(bytesToHex(taskWorkKey(key))).toBe(vectors.workKey)
    for (const slot of vectors.slotKeys) expect(bytesToHex(taskSlotKey(key, slot.n))).toBe(slot.key)
    for (const { slot, fresh } of vectors.slots) expect(bytesToHex(freshOf(slot))).toBe(fresh)
    const { task, n, what, hash } = vectors.act
    expect(bytesToHex(actHash(task, n, what))).toBe(hash)
  })

  it('takes exactly its fields, and each only as §4.1 has it', () => {
    const other = '44'.repeat(32), { executor, standby } = every.runs
    const row = every.reads[0]!
    const bad: readonly Record<string, unknown>[] = [
      { format: 'chronolog-task/v2' }, { work: 'x' }, { base: 'AB'.repeat(32) }, { sealed: 1 }, { maxFuel: 0 }, { maxFuel: 1.5 }, { more: 1 }, { carry: null },
      { runs: { mode: 'split', executor, standby } }, { runs: { mode: 'trusted', executor } }, { runs: { mode: 'trusted', executor, standby: [executor] } },
      { runs: { mode: 'trusted', executor, standby: [other, other] } },
      { runs: { mode: 'trusted', executor, standby: ['01', '02', '03', '04'].map(byte => byte.repeat(32)) } },
      { when: { every: 59_999, first: 0 } }, { when: { every: 60_000, first: every.untilMs + 1 } }, { when: { every: 60_000 } },
      { when: { row, atMost: 0, per: 1 } }, { when: { row, atMost: 1, per: 1, every: 60_000 } },
      { reads: Array.from({ length: 17 }, () => row) }, { reads: [{ ...row, log: 'x' }] }, { reads: [{ ...row, domain: 'x' }] }, { reads: [{ ...row, path: [] }] },
      { reads: [{ ...row, path: [1.5] }] }, { fetch: ['a', 'a'] }, { fetch: [''] }, { untilMs: -1 }, { graceMs: 59_999 },
      { act: { most: 65_537, waitMs: 0, lateMs: 1 } }, { act: { most: 1, waitMs: 0, lateMs: 0 } }, { act: { most: 1, waitMs: 0 } },
    ]
    for (const change of bad) expect(() => readTask({ ...every, ...change }), JSON.stringify(change)).toThrow(withCode('invalid_task'))
    for (const name of Object.keys(every)) {
      expect(() => readTask(Object.fromEntries(Object.entries(every).filter(([other]) => other !== name))), `without ${name}`).toThrow(withCode('invalid_task'))
    }
    for (const value of [null, [], 'task', 1]) expect(() => readTask(value)).toThrow(withCode('invalid_task'))
  })

  it('has another id after any change, and boxes bound to all but the work', () => {
    const changes: readonly Partial<StandingTask>[] = [
      { base: '00'.repeat(32) }, { maxFuel: 1 }, { runs: { ...every.runs, standby: [...every.runs.standby].reverse() } }, { when: { every: 60_000, first: 0 } }, { reads: [] },
      { fetch: [] }, { carry: false }, { untilMs: every.untilMs + 1 }, { graceMs: 60_000 }, { act: null }, { sealed: false },
    ]
    const all = [every, ...changes.map(change => ({ ...every, ...change }))]
    expect(new Set(all.map(taskId)).size).toBe(all.length)
    expect(new Set(all.map(taskDraftId)).size).toBe(all.length)
    const moved = { ...every, work: `cas:sha256-${'00'.repeat(32)}` }
    expect(taskId(moved)).not.toBe(taskId(every))
    expect(taskDraftId(moved)).toBe(taskDraftId(every))
  })
})

describe('the run of a slot', () => {
  const { slot } = vectors.slots[0]!
  it('adds one input, and nothing else', () => {
    const before = canonicalJson(vectors.record as unknown as JsonValue)
    expect(recordOf(vectors.record, slot)).toEqual(vectors.slotRecord)
    expect(canonicalJson(vectors.record as unknown as JsonValue)).toBe(before)
  })
  it('refuses a base that has a slot or no names, and a slot of another form', () => {
    for (const inputs of [null, ['a'], { slot: 1 }]) expect(() => recordOf({ ...vectors.record, inputs }, slot)).toThrow(withCode('invalid_slot'))
    for (const change of [{ n: -1 }, { due: 0.5 }, { carry: 'x' }, { receipts: ['x'] }, { rows: [{ root: 'x', path: ['a'], value: null }] }, { more: 1 }]) {
      expect(() => recordOf(vectors.record, { ...slot, ...change }), JSON.stringify(change)).toThrow(withCode('invalid_slot'))
    }
  })
  it('tells apart whatever a slot can have read', () => {
    const row = slot.rows[0]!
    const all: readonly SlotInput[] = [
      slot, { ...slot, rows: [] }, { ...slot, rows: [...slot.rows].reverse() }, { ...slot, rows: [{ ...row, value: null }] }, { ...slot, rows: [{ ...row, path: ['a', 'b'] }] },
      { ...slot, rows: [{ ...row, path: ['a,b'] }] }, { ...slot, receipts: [] }, { ...slot, carry: null },
    ]
    expect(new Set(all.map(read => bytesToHex(freshOf(read)))).size).toBe(all.length)
  })
})

describe('the box', () => {
  const record = vectors.record, work: RunWork = { format: 'chronolog-run-work/v1', record, nodes: [] }
  const runIdOf = (value: unknown): string => createHash('sha256').update(canonicalJson(value as JsonValue)).digest('hex')
  const keys = [1, 2, 3].map(n => generateMlKemKeyPair(new Uint8Array(64).fill(n)))
  const { format: _format, work: _work, base: _base, sealed: _sealed, ...terms } = every
  const seal = async () => {
    const sealed = await sealTaskWork(work, runIdOf(record), terms, keys.map(({ publicKey }) => publicKey))
    return { ...sealed, task: standingTask(sealed.draft, every.work) }
  }

  it('opens for each seat with the same key and work', async () => {
    const { key, box, task } = await seal()
    for (const [seat, { secretKey }] of keys.entries()) expect(await openTaskWork(task, box, seat, secretKey, runIdOf)).toEqual({ key, work })
    expect(openTaskWorkWith(taskWorkKey(key), task, box, runIdOf)).toEqual(work)
  })

  it('opens under no other seat or task, and for nobody else', async () => {
    const { box, task, key } = await seal(), { secretKey } = keys[0]!
    const unreadable = withCode('unreadable')
    await expect(openTaskWork(task, box, 1, secretKey, runIdOf)).rejects.toEqual(unreadable)
    await expect(openTaskWork({ ...task, maxFuel: 1 }, box, 0, secretKey, runIdOf)).rejects.toEqual(unreadable)
    expect(() => openTaskWorkWith(taskWorkKey(key), { ...task, maxFuel: 1 }, box, runIdOf)).toThrow(unreadable)
    await expect(openTaskWork(task, box.subarray(0, 100), 0, secretKey, runIdOf)).rejects.toEqual(unreadable)
    await expect(openTaskWork(task, box, 3, secretKey, runIdOf)).rejects.toThrow(RangeError)
    // The wrap of seat 1 in the place of seat 0, sealed to one and the same server
    const same = await sealTaskWork(work, runIdOf(record), terms, [keys[0]!.publicKey, keys[0]!.publicKey, keys[0]!.publicKey])
    const at = 'chronolog-task-box/v1\0'.length, moved = Uint8Array.from(same.box)
    moved.set(same.box.subarray(at + 1136, at + 2 * 1136), at)
    await expect(openTaskWork(standingTask(same.draft, every.work), moved, 0, secretKey, runIdOf)).rejects.toEqual(unreadable)
  })

  it('refuses a work that isn’t the one of its commitment', async () => {
    const { box, task } = await seal()
    await expect(openTaskWork(task, box, 0, keys[0]!.secretKey, () => '00'.repeat(32))).rejects.toEqual(withCode('other_run'))
  })

  it('shows one slot with its key, and no other', async () => {
    const { key, task } = await seal(), id = taskId(task), [first, second] = [taskSlotKey(key, 1), taskSlotKey(key, 2)]
    const sealed = await sealOutput(second, id, { output: { stdout: 'two' }, nodes: [] })
    expect((await openOutput(second, id, sealed)).output).toEqual({ stdout: 'two' })
    for (const other of [first, taskWorkKey(key)]) await expect(openOutput(other, id, sealed)).rejects.toMatchObject({ code: 'invalid_output' })
    expect(new Set([first, second, taskWorkKey(key), key].map(each => bytesToHex(runSalt(each)))).size).toBe(4)
  })

  it('takes a public task as it is', async () => {
    const text = encodeRunWork(work), task = { ...onChange, base: runIdOf(record) }
    expect(await openTaskWork(task, text, 0, new Uint8Array(64), runIdOf)).toEqual({ key: null, work })
    expect(() => openTaskWorkWith(null, onChange, text, runIdOf)).toThrow(withCode('other_run'))
  })
})
