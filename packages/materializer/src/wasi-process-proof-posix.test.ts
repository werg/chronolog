/**
 * The proved runs of programs with sockets, shared memory and several processes: receipts of the shared cases in `proofs/wasi/fixtures/cases.json`.
 * What such programs do is compared case by case in `wasi-process-proof.test.ts`.
 */
import { readFileSync } from 'node:fs'
import { hexToBytes } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import type { Case } from './wasi-process-proof-fixture.js'
import { WASI_PROCESS_JET_TRANSLATOR } from './wasi-process-proof-artifact.js'
import { verifyWasiProcessReceipt, type WasiProcessJetBuild } from './wasi-process-proof.js'

const fixtures = new URL('../../../proofs/wasi/fixtures/', import.meta.url)
const cases = JSON.parse(readFileSync(new URL('cases.json', fixtures), 'utf8')) as Case[]

/** The stored receipt in `dir`, and what the runtime says of the case that it proves. */
function proved(name: string, dir: string): { readonly receipt: Uint8Array; readonly journal: Uint8Array; readonly proof: { readonly engine: string; readonly image: string; readonly jet?: WasiProcessJetBuild } } {
  const read = (file: string) => readFileSync(new URL(`proofs/${dir}/${file}`, fixtures))
  return { receipt: new Uint8Array(read('receipt.bin')), journal: hexToBytes(cases.find(c => c.name === name)!.journal!), proof: JSON.parse(read('proof.json').toString()) as ReturnType<typeof proved>['proof'] }
}

describe('receipts of runs with sockets, shared memory and processes', () => {
  // Each on its translated program: the reference engine's proofs of these would take eight hours
  it.todo('posix-passing-forked: the receipt says what the runtime does, under its own image only [receipt proofs/posix-passing-forked-jet]')
  it.each(['posix-shared-memory', 'posix-passing-bytes'])('%s: the receipt says what the runtime does, under its own image only', async name => {
    const { receipt, journal, proof } = proved(name, `${name}-jet`)
    expect([proof.engine, proof.jet?.translator]).toEqual(['jet', WASI_PROCESS_JET_TRANSLATOR])
    const image = hexToBytes(proof.image)
    await expect(verifyWasiProcessReceipt({ receipt, journal, image })).resolves.toBeUndefined()
    await expect(verifyWasiProcessReceipt({ receipt, journal })).rejects.toThrow()
    await expect(verifyWasiProcessReceipt({ receipt, journal: journal.map((byte, i) => i === 31 ? byte ^ 1 : byte), image })).rejects.toThrow()
  })
})
