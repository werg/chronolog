import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { bytesToHex, encodeCanonicalCbor, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  assertValidProofCertV2Node, casRef, ContentAddressedStore, decodeProofCertV2Node,
  encodeProofCertV2Node, MemoryBytesStore, putProofCertV2Node, type ChronologProofCertV2Node,
} from '@chronolog/records'
import { loadCompiledNanodaKernel, runNanodaKernelWasi, verifyCrlProofCertV2 } from './lean.js'

const digest = (s: string) => sha256Sync(utf8(s))
const hex = (s: string) => bytesToHex(digest(s))
const ref = (s: string) => casRef(hex(s))
const store = () => new ContentAddressedStore({ store: new MemoryBytesStore() })

const crl = { kind: 'crl-program', astRef: ref('ast'), astDeclName: 'Chronolog.Verified.test.program',
  semanticsEnvHash: hex('env') } as const
const theorem = { name: 'Chronolog.Verified.test.safe', propositionHash: hex('prop') }
const cert: ChronologProofCertV2Node = {
  format: 'chronolog-proof-cert/v2', target: crl, leanExportRef: ref('export'),
  contractHash: hex('contract'), axioms: [], theorems: [theorem],
}

describe('proof certificate v2', () => {
  it('round-trips both closed targets and retains the export and program in CAS', async () => {
    const js = { kind: 'js-reducer', srcRef: ref('source'), translatorRef: ref('translator'),
      bodyLeanRef: ref('body'), exportName: 'reduce' } as const
    for (const target of [crl, js]) {
      const node = { ...cert, target }
      const bytes = encodeProofCertV2Node(node)
      expect(decodeProofCertV2Node(bytes)).toEqual(node)
      expect(() => decodeProofCertV2Node(utf8(JSON.stringify({ ...node, format: 'chronolog-proof-cert/v1' })))).toThrow()
      // One certificate, one hash: whitespace, key order and duplicate keys are refused
      const text = new TextDecoder().decode(bytes)
      expect(() => decodeProofCertV2Node(utf8(` ${text}`))).toThrow('PROOF_CERT_V2_NOT_CANONICAL')
      expect(() => decodeProofCertV2Node(utf8(JSON.stringify(Object.fromEntries(Object.entries(node).reverse()))))).toThrow('PROOF_CERT_V2_NOT_CANONICAL')
      expect(() => decodeProofCertV2Node(utf8(`{"format":"x",${text.slice(1)}`))).toThrow('PROOF_CERT_V2_NOT_CANONICAL')
    }
    const cas = store()
    const { hash } = await putProofCertV2Node(cas, cert)
    expect((await cas.get(hash, 'public'))?.links).toEqual([hex('ast'), hex('export')].sort())
  })

  it('rejects mixed targets, malformed hashes, duplicate and injected obligations', () => {
    for (const patch of [
      { target: { ...crl, srcRef: ref('source') } }, { target: { ...crl, astRef: hex('ast') } },
      { target: { ...crl, semanticsEnvHash: 'invalid' } }, { contractHash: 'invalid' }, { extra: 1 },
      { theorems: [] }, { theorems: [theorem, theorem] }, { theorems: [{ ...theorem, propositionHash: 'x' }] },
      { axioms: ['a\ninjected'] }, { theorems: [{ ...theorem, name: 'x\ny' }] },
    ]) expect(() => assertValidProofCertV2Node({ ...cert, ...patch })).toThrow()
  })

  it('refuses a certificate-selected proposition before loading its proof', async () => {
    const cas = store()
    const { ref: certRef } = await putProofCertV2Node(cas, cert)
    const verdict = await verifyCrlProofCertV2({ cas, certRef, expectedSemanticsEnvHash: crl.semanticsEnvHash,
      expectedAstRef: crl.astRef, allowedAxioms: [], requiredTheorems: [{ ...theorem, propositionHash: hex('policy') }] })
    expect(verdict).toMatchObject({ ok: false, reason: 'theorem_policy_mismatch' })
    const options = { cas, certRef, expectedSemanticsEnvHash: crl.semanticsEnvHash,
      expectedAstRef: crl.astRef, allowedAxioms: [], requiredTheorems: [theorem] }
    expect((await verifyCrlProofCertV2({ ...options, requiredTheorems: [] })).ok).toBe(false)
    expect((await verifyCrlProofCertV2({ ...options, expectedAstRef: ref('other') })).reason).toBe('ast_ref_mismatch')
    await expect(verifyCrlProofCertV2(options)).rejects.toMatchObject({ code: 'CAS_MISSING_NODE' })
  })

  it('opens a checked constructor tree against independently encoded CBOR and rejects a different deployment', async () => {
    // Minimal NDJSON fixture with Nat and Eq from ledger-v1, three single-constructor
    // types and a proof by rfl of program = Program.mk 1 Ty.bool Ty.bool Expr.accept.
    const leanExportBytes = await readFile(new URL('./fixtures/crl-program.ndjson', import.meta.url))
    const cas = store()
    const bool = new Map<string, string>([['tag', 'bool']])
    const program = (body: string) => encodeCanonicalCbor(['chronolog-crl-ast/v1', 1n, bool, bool, [body]])
    const ast = program('accept')
    const { verdict } = await runNanodaKernelWasi({
      environment: 'trusted',
      cas, leanExportBytes, requiredTheorems: [theorem.name], allowedAxioms: [],
      requiredAstDecl: { name: crl.astDeclName, hash: bytesToHex(sha256Sync(ast)) },
    })
    expect(verdict.ok, JSON.stringify(verdict)).toBe(true)
    const semanticsEnvHash = verdict.envHash!
    const requiredTheorems = [{ name: theorem.name, propositionHash: verdict.theoremTypeDigests![theorem.name]! }]
    const open = async (bytes: Uint8Array, proof: Uint8Array = leanExportBytes) => {
      const leanExportRef = casRef(await cas.put(proof, [], 'public'))
      const astRef = casRef(await cas.put(bytes, [], 'public'))
      const target = { ...crl, astRef, semanticsEnvHash }
      const { ref: certRef } = await putProofCertV2Node(cas, { ...cert, target, leanExportRef, theorems: requiredTheorems })
      return verifyCrlProofCertV2({ cas, certRef, requiredTheorems, allowedAxioms: [],
        expectedAstRef: astRef, expectedSemanticsEnvHash: semanticsEnvHash })
    }
    expect((await open(ast)).ok).toBe(true)
    expect((await open(program('ctxTarget'))).reason).toBe('ast_mismatch:' + crl.astDeclName)
    // Keep the declaration names, the certificate pins and a well-typed proof.
    // Substitute the constructor for the program constant on the left of Eq.
    const source = new TextDecoder().decode(leanExportBytes)
    const weaker = source.replace('"fn":127,"arg":125', '"fn":127,"arg":124')
    expect((await open(ast, utf8(weaker))).reason).toBe('theorem_type_mismatch:' + theorem.name)
    // Change the fixture's evalProgram marker from Nat 1 to Nat.zero.
    const redefined = source.replace('"type":0,"value":120', '"type":0,"value":4')
    expect((await open(ast, utf8(redefined))).reason).toBe('environment_mismatch')
  }, 60_000)

  it('compares checked types and the full environment in both kernel loading modes', async () => {
    const name = 'Chronolog.Verified.ledger.noOverdraft'
    const leanExportBytes = await readFile(new URL('../../../specs/lean/ledger-v1.export', import.meta.url))
    const input = { environment: 'trusted' as const, cas: store(), leanExportBytes, requiredTheorems: [name], requiredTheoremTypes: {} }
    const { verdict } = await runNanodaKernelWasi(input)
    expect(verdict.ok).toBe(true)
    const env = verdict.envHash!, prop = verdict.theoremTypeDigests![name]!
    expect(env).toMatch(/^[a-f0-9]{64}$/)
    expect(prop).toMatch(/^[a-f0-9]{64}$/)
    const pinned = { ...input, requiredTheoremTypes: { [name]: prop }, environment: { hash: env },
      precompiledKernel: await loadCompiledNanodaKernel() }
    expect((await runNanodaKernelWasi(pinned)).verdict.ok).toBe(true)
    expect((await runNanodaKernelWasi({ ...pinned, allowedAxioms: [] })).verdict.reason).toMatch(/^disallowed_axiom:/u)
    const spoof = await runNanodaKernelWasi({ ...input,
      requiredAstDecl: { name: 'Chronolog.Verified.ledger.contractHash', hash: hex('copied') } })
    expect(spoof.verdict.reason).toBe('ast_type_mismatch')
    expect((await runNanodaKernelWasi({ ...pinned, environment: { hash: hex('other') } })).verdict.reason).toBe('environment_mismatch')
    expect((await runNanodaKernelWasi({ ...pinned, requiredTheoremTypes: { [name]: hex('True') } })).verdict.reason)
      .toBe('theorem_type_mismatch:' + name)
  }, 60_000)
})
