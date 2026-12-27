/**
 * The proved runs of programs with sockets, shared memory and several processes: receipts of the shared cases in `proofs/wasi/fixtures/cases.json`.
 * What such programs do is compared case by case in `wasi-process-proof.test.ts`.
 */
import { Buffer } from 'node:buffer'
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import type { Case } from './wasi-process-proof-fixture.js'
import { WASI_PROCESS_JET_TRANSLATOR } from './wasi-process-proof-artifact.js'
import { verifyWasiProcessReceipt, type WasiProcessJetBuild } from './wasi-process-proof.js'

const fixtures = new URL('../../../proofs/wasi/fixtures/', import.meta.url)
const cases = JSON.parse(readFileSync(new URL('cases.json', fixtures), 'utf8')) as Case[]

/** The stored receipt in `dir`, and what the runtime says of the case that it proves. */
function proved(name: string, dir: string): { readonly receipt: Uint8Array; readonly journal: string; readonly proof: { readonly engine: string; readonly image: string; readonly jet?: WasiProcessJetBuild } } {
  const read = (file: string) => readFileSync(new URL(`proofs/${dir}/${file}`, fixtures))
  return { receipt: new Uint8Array(read('receipt.bin')), journal: cases.find(c => c.name === name)!.journal!, proof: JSON.parse(read('proof.json').toString()) as ReturnType<typeof proved>['proof'] }
}

describe('receipts of runs with sockets, shared memory and processes', () => {
  const bytes = (text: string) => new TextEncoder().encode(text)

  // Each on its translated program: the reference engine's proofs of these would take eight hours
  it.each(['posix-shared-memory', 'posix-passing-forked', 'posix-passing-bytes'])('%s: the receipt says what the runtime does, under its own image only', async name => {
    const { receipt, journal, proof } = proved(name, `${name}-jet`)
    expect([proof.engine, proof.jet?.translator]).toEqual(['jet', WASI_PROCESS_JET_TRANSLATOR])
    const image = new Uint8Array(Buffer.from(proof.image, 'hex'))
    await expect(verifyWasiProcessReceipt({ receipt, journal: bytes(journal), image })).resolves.toBeUndefined()
    await expect(verifyWasiProcessReceipt({ receipt, journal: bytes(journal) })).rejects.toThrow()
    await expect(verifyWasiProcessReceipt({ receipt, journal: bytes(journal.replace('"exitCode":0', '"exitCode":1')), image })).rejects.toThrow()
  })
})
