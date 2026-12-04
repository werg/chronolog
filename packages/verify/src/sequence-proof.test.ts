import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { probe, type ProbeInput } from '../../../test/sequence-proof/probe.js'
import { createSequenceProofVerifier, sequenceSnapshotCommitment } from '../../materializer/src/sequence-proof.js'

const fixture = new URL('../../../proofs/sequence/fixtures/', import.meta.url)
async function input(): Promise<ProbeInput> {
  const get = async (name: string) => ({
    receipt: [...await readFile(new URL(`${name}.receipt`, fixture))],
    journal: [...await readFile(new URL(`${name}.journal`, fixture))],
  })
  const [wasm, metered, authentication, attribute, authorization, snapshot, unresolved, state, witness] = await Promise.all([
    readFile(new URL('../../materializer/assets/sequence-verifier.wasm', import.meta.url)),
    readFile(new URL('../../materializer/assets/sequence-verifier-metered.wasm', import.meta.url)),
    get('authenticate'), get('attribute'), get('authorization'), get('snapshot'),
    readFile(new URL('authenticate-unresolved.receipt', fixture)),
    readFile(new URL('expected-state.json', fixture), 'utf8'), readFile(new URL('snapshot.json', fixture), 'utf8'),
  ])
  const external={...await get('external'),signatures:JSON.parse(await readFile(new URL('external.signatures.json',fixture),'utf8')) as ProbeInput['external']['signatures']}
  const authority:ProbeInput['authority']={
    authentication:await get('authority-authenticate'), authorization:await get('authority-authorization'), snapshot:await get('authority-snapshot'),
    external:{...await get('authority-external'),signatures:JSON.parse(await readFile(new URL('authority-external.signatures.json',fixture),'utf8')) as ProbeInput['external']['signatures']},
    state:JSON.parse(await readFile(new URL('authority-expected-state.json',fixture),'utf8')) as ProbeInput['authority']['state'],
    salt:(JSON.parse(await readFile(new URL('authority-snapshot.json',fixture),'utf8')) as {snapshot_salt:number[]}).snapshot_salt,
  }
  return { wasm: [...wasm], metered: [...metered], authentication, external, attribute, authorization, snapshot,
    authority,
    unresolved: { receipt: [...unresolved], journal: authentication.journal },
    state: JSON.parse(state) as ProbeInput['state'], salt: (JSON.parse(witness) as { snapshot_salt: number[] }).snapshot_salt }
}

describe('Layer 3 — actual linked private sequence proofs', () => {
  it('verifies real authentication, narrow aggregate, authorization and snapshot receipts and rejects substitutions', async () => {
    const result = await probe(await input())
    expect(result.rejected).toBeGreaterThanOrEqual(11)
    expect(result.fuel).toBeGreaterThan(0)
    expect(result.fuel).toBeLessThan(2_000_000)
  })
  it('accepts identical proofs with a statically compiled metered verifier', async () => {
    const data = await input()
    const result = await probe(data, await WebAssembly.compile(Uint8Array.from(data.metered)))
    expect(result.rejected).toBeGreaterThanOrEqual(10)
  })
  it('rejects absent pins and malformed snapshot requirements', async () => {
    await expect(createSequenceProofVerifier(new Uint8Array())).rejects.toThrow('SEQUENCE_PROOF_VERIFIER_MISMATCH')
    expect(() => sequenceSnapshotCommitment({ source: 'ff'.repeat(32), coverage: ['x'], salt: new Uint8Array(32), state: {} })).toThrow()
    expect(() => sequenceSnapshotCommitment({ source: 'ff'.repeat(32), coverage: [], salt: new Uint8Array(31), state: {} })).toThrow()
  })
})


it('pins one coherent receipt fixture bundle and its compiled verifier',async()=>{
  const manifest=JSON.parse(await readFile(new URL('receipt-bundle.json',fixture),'utf8')) as {files:Record<string,string>;verifierSha256:string}
  for(const [name,digest]of Object.entries(manifest.files))expect(createHash('sha256').update(await readFile(new URL(name,fixture))).digest('hex'),name).toBe(digest)
  expect(createHash('sha256').update(await readFile(new URL('../../materializer/assets/sequence-verifier.wasm',import.meta.url))).digest('hex')).toBe(manifest.verifierSha256)
})
