import { readFile } from 'node:fs/promises'
import { it, expect } from 'vitest'
import { normalizeSequenceSignatures, verifySequenceSignatures, type SequenceExternalAuthentication } from '../../materializer/src/sequence-external-auth.js'
import { FuelMeter } from '../../materializer/src/wasm-sandbox.js'
import { createSequenceProofVerifier, type SequenceProjection } from '../../materializer/src/sequence-proof.js'
import { putSequenceProof, createSequenceCasProofVerifier } from '../../materializer/src/sequence-proof-cas.js'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'

it('binds independently computed public ML-DSA representatives to exact coverage and rejects altered disclosures', async () => {
  const dir = new URL('../../../proofs/sequence/fixtures/', import.meta.url)
  const statement = JSON.parse(await readFile(new URL('external.expected.json', dir), 'utf8')) as SequenceExternalAuthentication
  const rows = normalizeSequenceSignatures(JSON.parse(await readFile(new URL('external.signatures.json', dir), 'utf8')))
  const meter = new FuelMeter(1000)
  expect(verifySequenceSignatures(statement, rows, meter)).toEqual(statement.authentication)
  expect(meter.used).toBe(20 * rows.length)
  const flip = (s: string) => (s[0] === '0' ? '1' : '0') + s.slice(1)
  for (const key of ['operationId', 'publicKey', 'mu', 'signature'] as const) {
    const changed = rows.map((r,i) => i ? r : {...r, [key]: flip(r[key])})
    expect(() => verifySequenceSignatures(statement, normalizeSequenceSignatures(changed), new FuelMeter(1000))).toThrow()
  }
  expect(() => verifySequenceSignatures(statement, [], new FuelMeter(1000))).toThrow('SEQUENCE_SIGNATURE_COVERAGE_MISMATCH')
  expect(() => normalizeSequenceSignatures([...rows, ...rows])).toThrow('SEQUENCE_SIGNATURE_TABLE_INVALID')
  expect(() => normalizeSequenceSignatures([{...rows[0], unexpected: 1}])).toThrow('SEQUENCE_SIGNATURE_TABLE_INVALID')
  expect(() => verifySequenceSignatures({...statement, bindingsRoot: flip(statement.bindingsRoot)}, rows, new FuelMeter(1000))).toThrow('SEQUENCE_SIGNATURE_BINDINGS_MISMATCH')
  expect(() => verifySequenceSignatures(statement, rows, new FuelMeter(19))).toThrow()
})

it('verifies a real preimage STARK with disclosed signatures, including cold/warm cache and portable CAS checks', async () => {
  const dir=new URL('../../../proofs/sequence/fixtures/',import.meta.url)
  const get=async(name:string)=>({receipt:await readFile(new URL(name+'.receipt',dir)),journal:await readFile(new URL(name+'.journal',dir))})
  const wasm=await readFile(new URL('../../materializer/assets/sequence-verifier.wasm',import.meta.url))
  const projection=await get('attribute'),privateAuth=await get('authenticate'),external=await get('external')
  const signatures=normalizeSequenceSignatures(JSON.parse(await readFile(new URL('external.signatures.json',dir),'utf8')))
  const statement=JSON.parse(new TextDecoder().decode(projection.journal)) as SequenceProjection
  const requirement={source:statement.source,program:statement.program,coverage:statement.coverage}
  const verifier=await createSequenceProofVerifier(wasm)
  const bundle={projection,authentication:[{...external,signatures}]}
  const cold=new FuelMeter(2_000_000),warm=new FuelMeter(2_000_000)
  expect(verifier.verify(bundle,requirement,{fuel:cold}).output).toBe(37)
  expect(verifier.verify(bundle,requirement,{fuel:warm}).output).toBe(37)
  expect(warm.used).toBe(cold.used)
  expect(verifier.verify({projection,authentication:[privateAuth]},requirement).output).toBe(37)
  expect(()=>verifier.verify({projection,authentication:[external]},requirement)).toThrow('SEQUENCE_AUTHENTICATION_KIND_MISMATCH')
  expect(()=>verifier.verify({projection,authentication:[{...privateAuth,signatures}]},requirement)).toThrow('SEQUENCE_AUTHENTICATION_KIND_MISMATCH')
  for(const key of ['operationId','publicKey','mu','signature'] as const) {
    const changed=signatures.map((r,i)=>i?r:{...r,[key]:(r[key][0]==='0'?'1':'0')+r[key].slice(1)})
    expect(()=>verifier.verify({projection,authentication:[{...external,signatures:changed}]},requirement)).toThrow()
  }
  expect(()=>verifier.verify({projection,authentication:[{...external,signatures:[]}]},requirement)).toThrow('SEQUENCE_SIGNATURE_COVERAGE_MISMATCH')
  expect(()=>verifier.verify(bundle,requirement,{fuel:new FuelMeter(cold.used-1)})).toThrow()
  const cas=new ContentAddressedStore({store:new MemoryBytesStore()})
  const refs=await putSequenceProof(cas,bundle)
  expect(refs.authentication[0]?.signaturesRef).toMatch(/^cas:sha256-/u)
  const portable=await createSequenceCasProofVerifier({cas,wasm})
  expect((await portable.verifyEvidence(refs,requirement)).output).toBe(37)
})
