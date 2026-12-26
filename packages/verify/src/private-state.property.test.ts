/**
 * Private states (docs/PRIVATE_STATE.md) are worked out twice: by the programs that are proved, in Rust, and by the owner and the log, in TypeScript. For random topics
 * both have the same notes, roots and marks, an amount is neither made nor lost, and a run that anything was changed for is refused.
 */
import { readFileSync } from 'node:fs'
import { addNote, bytesToBase64, bytesToHex, NO_NOTES, sha256Sync } from '@chronolog/canonical'
import { runWasiProcessForProof, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { advanceInput, privateHead, privateNote, privateNoteMark, privateNoteOwner, spendInput } from '../../peer-session/src/private-state.js'

const hash = (bytes: Uint8Array) => bytesToHex(sha256Sync(bytes)), of = (...from: number[]) => hash(Uint8Array.from(from))
const amount = (n: bigint) => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, n, true); return out }
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
const module = async (name: string) => casRef((await putBlobDag(cas, new Uint8Array(readFileSync(new URL(`../../peer-session/wasm/${name}.wasm`, import.meta.url))), 'public')).hash)
const programs = { balance: await module('private-balance'), notes: await module('private-notes') }
async function run(program: string, stdin: Uint8Array): Promise<Record<string, unknown> | string> {
  const { output } = await runWasiProcessForProof({
    cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 100_000_000, maxMemoryBytes: 16 * 65536 },
    inputs: { args: [], timeMs: 0, intentId: 'x', stdinBase64: bytesToBase64(stdin) }, context: {}, partition: 'public',
  })
  const { exitCode, stdout, stderr } = output as { exitCode: number; stdout: string; stderr: string }
  return exitCode === 0 ? JSON.parse(stdout) as Record<string, unknown> : stderr
}
const cents = fc.bigInt({ min: 0n, max: 2n ** 40n })

describe('private states, in Rust and in TypeScript', () => {
  it('have the same notes, roots and marks, and keep the sum', async () => {
    await fc.assert(fc.asyncProperty(
      fc.array(cents, { minLength: 1, maxLength: 40 }), fc.array(fc.nat(), { minLength: 1, maxLength: 4 }), fc.array(cents, { maxLength: 4 }), fc.nat(), fc.nat(),
      async (values, picks, parts, over, flip) => {
        const own = (i: number) => ({ secret: of(1, i), key: of(2, i), value: amount(values[i]!) })
        const notes = values.map((_, i) => privateNote({ ...own(i), owner: privateNoteOwner(own(i).secret) })), places = [...new Set(picks.map(p => p % values.length))]
        const tree = notes.reduce((t, note) => addNote(hash, t.tree, note)!, { tree: NO_NOTES, root: '' }), sum = places.reduce((all, p) => all + values[p]!, 0n)
        // What is made takes from the sum as long as there is any, and the rest leaves
        let left = sum
        const makes = parts.map((part, i) => { const takes = part < left ? part : left; left -= takes; return { key: of(3, i), owner: of(4, i), value: amount(takes) } })
        const asks = { notes, spends: places.map(place => ({ ...own(place), place })), makes, asks: amount(left) }, input = spendInput(asks)
        expect(await run(programs.notes, input)).toEqual({
          format: 'chronolog-private-state/v1', root: tree.root, marks: places.map(p => privateNoteMark(own(p).secret, p)), notes: makes.map(privateNote), says: { leaves: String(left) },
        })
        // More comes out than went in
        expect(await run(programs.notes, spendInput({ ...asks, asks: amount(left + 1n + BigInt(over)) }))).toBe('private-notes:sum')
        // One bit of the first note's secret, key, or of the way up to the root
        const changed = input.slice(), inWay = [36, 68, 116][flip % 3]!
        changed[inWay + (flip >> 2) % (inWay === 116 ? 32 * 32 : 32)]! ^= 1 << (flip % 8)
        expect(await run(programs.notes, changed)).toBe('private-state:note')
      }), { numRuns: 25 })
  }, 60_000)

  it('move one head on by what was taken, or not at all', async () => {
    await fc.assert(fc.asyncProperty(cents, cents, fc.nat(255), async (has, takes, i) => {
      const step = { key: of(5, i), state: amount(has), nextKey: of(6, i), asks: amount(takes) }
      expect(await run(programs.balance, advanceInput(step))).toEqual(takes > has ? 'private-balance:too_little'
        : { format: 'chronolog-private-state/v1', was: privateHead(step.key, step.state), is: privateHead(step.nextKey, amount(has - takes)), says: { taken: String(takes) } })
    }), { numRuns: 40 })
  }, 60_000)
})
