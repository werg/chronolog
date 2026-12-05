import { expect, it } from 'vitest'
import { readFile } from 'node:fs/promises'
import fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { canonicalJson, normalizeJsonValue, type AuthorityQuery } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, casRef } from '@chronolog/records'
import { normalizeObservationCertificate, SEQUENCE_VERIFIER_CAS_REF, createSequenceProofVerifier, type SequenceProjection } from '@chronolog/materializer'
import { createSequenceReceiptVerifier } from '../../materializer/src/sequence-proof-runtime.js'
import { putSequenceProof } from '../../materializer/src/sequence-proof-cas.js'
import { verifyPublicObservation } from '../../materializer/src/observation-verifier.js'

const ref = 'cas:sha256-' + 'a'.repeat(64)
const proof = {profile:'risc0-sequence/v1',verifierRef:SEQUENCE_VERIFIER_CAS_REF,
  projection:{receiptRef:ref,journalRef:ref},authentication:[{receiptRef:ref,journalRef:ref}]}
const certificate = (source:string,projection:unknown) => ({format:'chronolog-observation/v1',source,proof,projection,
  coverage:[],result:{present:true,value:true}})

it('rejects historical native authority proof statements in both projection forms before they can influence target policy', () => {
  fc.assert(fc.property(fc.uint8Array({minLength:32,maxLength:32}),bytes => {
    const source = bytesToHex(bytes)
    const query = {kind:'authorized',generation:source,publicKey:'a'.repeat(3904),wrapKey:'b'.repeat(2368),target:source,capability:'member'}
    const program = {profile:{kind:'authority',query},filter:{op:'literal',value:true},output:{kind:'last',value:{op:'field',path:['value']}}}
    for (const projection of [{kind:'authority',query},{kind:'sequence',program}]) {
      expect(()=>normalizeObservationCertificate(certificate(source,projection))).toThrow(
        projection.kind === 'authority' ? 'OBSERVATION_AUTHORITY_PROOF_UNQUALIFIED' : 'SEQUENCE_PROGRAM_INVALID')
    }
  }),{numRuns:16})
})

it.each(['records','signed-updates'])('retains the qualified %s certificate grammar',kind => {
  const projection = {kind:'sequence',program:{profile:{kind},filter:{op:'literal',value:true},output:{kind:'any'}}}
  expect(normalizeObservationCertificate(certificate('c'.repeat(64),projection)).projection).toEqual(projection)
})

it('rejects a genuine historical authority receipt at the observation verification boundary',async () => {
  const fixture = new URL('../../../proofs/sequence/fixtures/',import.meta.url)
  const get = async (name:string) => ({receipt:await readFile(new URL(name+'.receipt',fixture)),journal:await readFile(new URL(name+'.journal',fixture))})
  const bundle = {projection:await get('authority-authorization'),authentication:[await get('authority-authenticate')]}
  const wasm = await readFile(new URL('../../materializer/assets/sequence-verifier.wasm',import.meta.url))
  const statement = JSON.parse(new TextDecoder().decode(bundle.projection.journal)) as SequenceProjection
  const verifier = await createSequenceProofVerifier(wasm)
  const receiptVerifier = await createSequenceReceiptVerifier(wasm)
  expect(() => receiptVerifier.verify(bundle.projection)).not.toThrow()
  expect(() => verifier.verifyEvidence(bundle, { source: statement.source, program: statement.program })).toThrow('SEQUENCE_PROGRAM_INVALID')
  const historical = statement.program as unknown as { profile: { kind: 'authority'; query: AuthorityQuery } }
  if (historical.profile.kind !== 'authority') throw new Error('Expected the historical authority fixture')
  const cas = new ContentAddressedStore({store:new MemoryBytesStore()})
  expect(casRef(await cas.put(wasm,[],'public'))).toBe(SEQUENCE_VERIFIER_CAS_REF)
  const refs = await putSequenceProof(cas,bundle)
  const raw = {...certificate(statement.source,{kind:'authority',query:historical.profile.query}),
    proof:{...proof,...refs},coverage:statement.coverage,result:{present:true,value:statement.output}}
  // Bypass producer-side validation: the receiver must reject supplied CAS too.
  const links = [SEQUENCE_VERIFIER_CAS_REF,...[refs.projection,...refs.authentication].flatMap(row=>[row.receiptRef,row.journalRef])].map(parseCasRef)
  const stored = casRef(await cas.put(new TextEncoder().encode(canonicalJson(normalizeJsonValue(raw))),links,'public'))
  await expect(verifyPublicObservation({ref:stored,cas,fuelBudget:8_000_000,maxMemoryBytes:32*1024*1024})).rejects.toThrow('OBSERVATION_AUTHORITY_PROOF_UNQUALIFIED')
})
