import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { parseWasiProcessJournal, runWasiProcessForProof, stableJson, verifyWasiProcessProof, wasiProcessSaltFromHex, WASI_PROCESS_PROOF_FORMAT } from './wasi-process-proof.js'

/**
 * Differential fixtures shared with `proofs/wasi` (the reference engine's
 * `reference_matches_the_runtime_journals` test): each case pins the journal the runtime's run
 * produces, which both proving engines must commit byte for byte.
 */
const fixtures = resolve(dirname(fileURLToPath(import.meta.url)), '../../../proofs/wasi/fixtures')
interface Case { readonly name: string; readonly request: Record<string, JsonValue>; readonly journal?: string; readonly unprovable?: string }
const cases = JSON.parse(readFileSync(resolve(fixtures, 'cases.json'), 'utf8')) as Case[]

async function run(request: Record<string, JsonValue>) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const { hash } = await putBlobDag(cas, new Uint8Array(readFileSync(resolve(fixtures, request.module as string))), 'public')
  const inputs: Record<string, JsonValue> = {}
  for (const key of ['args', 'env', 'cwd', 'stdin', 'stdinBase64', 'timeMs', 'intentId'] as const) {
    if (request[key] !== undefined) inputs[key] = request[key]!
  }
  return runWasiProcessForProof({
    cas, inputs, context: {}, partition: 'public',
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(hash),
      maxFuel: Number(request.maxFuel), maxMemoryBytes: Number(request.maxMemoryBytes),
    },
    ...(typeof request.saltHex === 'string' ? { salt: wasiProcessSaltFromHex(request.saltHex) } : {}),
  })
}

describe('wasi-proc-v3 process proof statements', () => {
  it('covers every outcome the provable profile can commit', () => {
    const outcomes = new Set(cases.filter(c => c.journal !== undefined).map(c => parseWasiProcessJournal(c.journal!).outcome))
    expect([...outcomes].sort()).toEqual(['exit', 'fuel_exhausted', 'module_rejected', 'stack_exhausted', 'trapped'])
    expect(cases.some(c => c.unprovable !== undefined)).toBe(true)
  })

  for (const c of cases) {
    it(`commits the reference journal for ${c.name}`, async () => {
      if (c.unprovable !== undefined) {
        await expect(run(c.request)).rejects.toThrow(/^WASI_PROCESS_NOT_PROVABLE:/u)
        return
      }
      const result = await run(c.request)
      expect(result.journal).toBe(c.journal)
      expect(parseWasiProcessJournal(result.journal)).toEqual(result.statement)
    }, 60_000)
  }

  it('charges the exact fuel the runtime meter consumed', async () => {
    const count = cases.find(c => c.name === 'filter-count')!
    const full = await run(count.request)
    expect(full.statement.outcome).toBe('exit')
    const used = full.statement.fuel.used
    // One unit less than the run needs is exhausted at the limit; the exact amount still exits.
    const exact = await run({ ...count.request, maxFuel: used })
    expect(exact.statement).toMatchObject({ outcome: 'exit', fuel: { limit: used, used } })
    const short = await run({ ...count.request, maxFuel: used - 1 })
    expect(short.statement).toMatchObject({ outcome: 'fuel_exhausted', fuel: { limit: used - 1, used: used - 1 } })
  }, 60_000)

  it('rejects journals that are not in canonical form', () => {
    const journal = cases.find(c => c.name === 'filter-count')!.journal!
    expect(() => parseWasiProcessJournal(journal.replace('{"format"', '{ "format"'))).toThrow()
    expect(() => parseWasiProcessJournal(journal.replace('"exitCode":0', '"exitCode":null'))).toThrow('WASI_PROCESS_JOURNAL_INVALID')
    expect(() => parseWasiProcessJournal(journal.replace(/"used":\d+/u, '"used":1.5'))).toThrow('WASI_PROCESS_JOURNAL_INVALID')
  })

  it('binds a certificate to the receipt check, the disclosed output and the expected invocation', async () => {
    const count = cases.find(c => c.name === 'filter-count')!
    const run1 = await run(count.request)
    const outputJson = stableJson(run1.output)
    const checked: string[] = []
    const verifyReference = (input: { readonly journal: Uint8Array }) => { checked.push(new TextDecoder().decode(input.journal)) }
    const proof = {
      format: WASI_PROCESS_PROOF_FORMAT, journal: run1.journal, outputJson,
      proof: { profile: 'risc0-wasi/v1', engine: 'reference', image: '00'.repeat(32), receipt: 'AQAAAA==' },
    } as const
    const statement = verifyWasiProcessProof(proof, { verifyReference, expect: { module: run1.statement.module, invocation: run1.invocation } })
    expect(statement).toEqual(run1.statement)
    expect(checked).toEqual([run1.journal])
    expect(() => verifyWasiProcessProof({ ...proof, outputJson: outputJson.replace('\\"words\\":6', '\\"words\\":7') }, { verifyReference })).toThrow('WASI_PROCESS_OUTPUT_MISMATCH')
    expect(() => verifyWasiProcessProof(proof, { verifyReference, expect: { invocation: { ...run1.invocation, args: ['chronolog-filter', '--upper'] } } })).toThrow('WASI_PROCESS_INVOCATION_MISMATCH')
    expect(() => verifyWasiProcessProof(proof, { verifyReference: () => { throw new Error('SEQUENCE_PROOF_INVALID') } })).toThrow('SEQUENCE_PROOF_INVALID')
    expect(() => verifyWasiProcessProof({ ...proof, proof: { ...proof.proof, engine: 'jet' } }, { verifyReference })).toThrow('WASI_PROCESS_JET_UNTRUSTED')
  }, 60_000)
})
