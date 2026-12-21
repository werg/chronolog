import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { encodeUnsignedFactPayload, signFact } from '@chronolog/kernel'
import { replayPageSequence, SEQUENCE_VERIFIER_CAS_REF, type PageSequenceProgram } from '@chronolog/materializer'
import { createAuthorityFact } from './datalog-authority.js'
import { LogAuthorityView } from './log-authority-view.js'
import { genesisRegistersOf } from './log-session-genesis.js'
import { buildLogGenesis, createLogIdentity } from './log-session.js'
import { proofVerifierAt } from './page-observation-registry.js'
import { createPageProofObservation, verifyPageObservation } from './page-observation.js'
import { programRef } from './program-bodies.js'

/**
 * A page proof certificate runs under the verifier its source's registry names (`risc0-sequence`),
 * never a constant: an outsider resolves the entry the genesis seeds, the page resolves it at the
 * certificate's coverage. The certificate must name that ref and the bytes run must be it; a
 * rotation leaves an older certificate resolving to the ref it was proved under.
 *
 * The receipts here are not genuine (the journals are the replay's statement, the receipts are
 * placeholders): every registry check comes before the receipt verifier, which then refuses.
 */
const T0 = 1_000_000
const owner = createLogIdentity()
const { genesis } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: T0, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'] }] })
const PROGRAM: PageSequenceProgram = { profile: { kind: 'signed-updates' }, filter: { op: 'literal', value: true }, output: { kind: 'count' } }
const fact = (t: number) => signFact({ v: 1, author: owner.publicKey, authorTime: t, target: { kind: 'log', logId: genesis.logId }, label: 'public',
  parts: [{ kind: 'command', topic: 'list', command: 'add', input: t }] }, owner.signingSeed)
const ROTATED = programRef(utf8('another build of the sequence verifier'))

/** A packet over facts at `times`, naming `verifierRef` (default: the genesis entry). */
async function packetAt(times: readonly number[], verifierRef?: string) {
  const projection = await replayPageSequence({ source: genesis.logId, label: 'public', program: PROGRAM,
    facts: times.map(fact).map(f => ({ payload: encodeUnsignedFactPayload(f), signature: f.signature })) })
  const bundle = {
    projection: { receipt: Uint8Array.of(1, 2, 3), journal: utf8(JSON.stringify(projection)) },
    authentication: [{ receipt: Uint8Array.of(4, 5, 6), journal: utf8(JSON.stringify(projection.authentication[0])) }],
  }
  return { packet: await createPageProofObservation({ genesis, domain: 'notes', program: PROGRAM, bundle, ...(verifierRef === undefined ? {} : { verifierRef }) }), coverage: projection.coverage }
}
/** The registers after the owner rotates `risc0-sequence` at `T0 + 15` (in force from `T0 + 16`). */
function rotated() {
  const view = new LogAuthorityView(genesis)
  view.ingest([createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: T0 + 15,
    assertions: [{ relation: 'registry_entry', registry: 'proof', name: 'risc0-sequence', ref: ROTATED, profile: 'risc0/v1' }] })])
  return view.latest().registers
}
const verifierWasm = () => readFile(new URL('../../materializer/assets/sequence-verifier.wasm', import.meta.url))

describe('page proof certificates resolve their verifier through the registry', () => {
  it('a certificate under the resolved ref passes every registry check and reaches the receipt verifier', async () => {
    const { packet } = await packetAt([T0 + 10])
    // The genesis seeds the standard entry: a certificate names it by default
    expect(packet.certificate).toMatchObject({ proof: { verifierRef: SEQUENCE_VERIFIER_CAS_REF } })
    expect(proofVerifierAt(genesisRegistersOf(genesis), Number.NEGATIVE_INFINITY).ref).toBe(SEQUENCE_VERIFIER_CAS_REF)
    // The registered bytes are taken, and only the placeholder receipt is refused
    await expect(verifyPageObservation(packet, { verifierWasm: await verifierWasm() })).rejects.toThrow(/^SEQUENCE_PROOF_/u)
    // Other bytes are not the registered verifier
    await expect(verifyPageObservation(packet, { verifierWasm: new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]) })).rejects.toThrow('PAGE_OBSERVATION_VERIFIER_MISMATCH')
  })

  it('refuses a certificate naming a ref the registry does not hold at its coverage, and a name that is not a proof verifier', async () => {
    const wasm = await verifierWasm()
    const { packet } = await packetAt([T0 + 10], ROTATED)
    // An outsider knows only the genesis entry
    await expect(verifyPageObservation(packet, { verifierWasm: wasm })).rejects.toThrow('PAGE_OBSERVATION_VERIFIER_UNREGISTERED')
    // On the page, the rotation is not in force at T0 + 10
    const regs = rotated()
    const at = (coverage: readonly string[]) => proofVerifierAt(regs, coverage.length === 0 ? T0 : T0 + 10)
    await expect(verifyPageObservation(packet, { verifierWasm: wasm, resolveVerifier: at })).rejects.toThrow('PAGE_OBSERVATION_VERIFIER_UNREGISTERED')
    await expect(verifyPageObservation(packet, { verifierWasm: wasm, resolveVerifier: () => ({ registry: 'finality', ref: ROTATED, profile: 'x' }) })).rejects.toThrow('REGISTRY_NAME_UNKNOWN')
    expect(() => proofVerifierAt({ registry: new Map() }, T0)).toThrow('REGISTRY_NAME_UNKNOWN')
  })

  it('after a rotation an older certificate still verifies with its old ref; a newer one needs the rotated verifier', async () => {
    const wasm = await verifierWasm()
    const regs = rotated()
    expect(proofVerifierAt(regs, T0 + 15).ref).toBe(SEQUENCE_VERIFIER_CAS_REF)
    expect(proofVerifierAt(regs, T0 + 16).ref).toBe(ROTATED)
    // Covering facts through T0 + 10: proved under the standard verifier, resolved to it
    const older = await packetAt([T0 + 5, T0 + 10])
    await expect(verifyPageObservation(older.packet, { verifierWasm: wasm, resolveVerifier: () => proofVerifierAt(regs, T0 + 10) })).rejects.toThrow(/^SEQUENCE_PROOF_/u)
    // Covering a fact at T0 + 20: the rotated entry holds; the old ref is no longer registered there,
    // and this client does not run the rotated build
    const newer = await packetAt([T0 + 20])
    await expect(verifyPageObservation(newer.packet, { verifierWasm: wasm, resolveVerifier: () => proofVerifierAt(regs, T0 + 20) })).rejects.toThrow('PAGE_OBSERVATION_VERIFIER_UNREGISTERED')
    const named = await packetAt([T0 + 20], ROTATED)
    await expect(verifyPageObservation(named.packet, { verifierWasm: wasm, resolveVerifier: () => proofVerifierAt(regs, T0 + 20) })).rejects.toThrow('PAGE_OBSERVATION_VERIFIER_UNSUPPORTED')
  })
})
