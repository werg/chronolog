import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { generateSigningKeyPair, signClaim, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QuickJsSandbox } from '../quickjs-sandbox.js'
import type { ReducerOutcome } from '../reducer-types.js'
import { seedStandardModules } from '../std-modules.js'

const ref = (c: string) => `cas:sha256-${c.repeat(64)}`

/** `chronolog/builders:attestedBuilders` as a page log binds it: grants as data, no kernel in between. */
async function builders(grants: Readonly<Record<string, readonly string[]>>) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const sandbox = new QuickJsSandbox()
  let state: JsonValue = null
  let seq = 0
  return {
    state: () => state,
    dispose: () => sandbox.dispose(),
    async reduce(author: string, payload: JsonValue): Promise<ReducerOutcome> {
      seq++
      const result = await sandbox.invoke({
        imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID },
        moduleSpecifier: 'chronolog/builders', exportName: 'attestedBuilders', method: 'reduce', logId: 'ab'.repeat(32),
        state, payload, topics: {}, authorityGrants: grants,
        tx: { opId: seq.toString(16).padStart(64, '0'), author, authorTimestampMs: 10 * seq, operationId: `op-${seq}` },
        cas, casPartition: 'public', readOnly: false, publicOnly: true, executionState: null,
        maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000,
      })
      if (!result.ok) throw new Error(`${result.code}: ${result.detail ?? ''}`)
      const outcome = result.value as ReducerOutcome
      if (outcome.ok && outcome.keep !== true) state = outcome.state
      return outcome
    },
  }
}

describe('chronolog/builders on a page log', () => {
  it('refuses a step-proof verdict a writer supplies: no kernel verifies proofs for it', async () => {
    const [admin, claimer, writer] = await Promise.all([generateSigningKeyPair(), generateSigningKeyPair(), generateSigningKeyPair()])
    const [adminHex, claimerHex, writerHex] = [admin, claimer, writer].map(k => bytesToHex(k.publicKeyBytes))
    const vm = await builders({ [adminHex!]: ['administrator', 'writer'], [writerHex!]: ['writer'] })
    try {
      expect(await vm.reduce(adminHex!, { builders: [claimerHex!] })).toMatchObject({ ok: true })
      const claim = await signClaim({ kind: 'state', drvRef: ref('1'), outputRef: ref('2'), runtime: 'quickjs-ng@0.32.0', steps: ref('3') }, claimerHex!, claimer.privateKey)
      const forged = {
        action: 'prove', claim: claim as unknown as JsonValue,
        verify: { kind: 'replay-step', proof: { steps: ref('3'), index: 1 }, derivation: { drvRef: ref('1'), outputRef: ref('2'), runtime: 'quickjs-ng@0.32.0' } },
        verified: { status: 'step-invalid' },
      }
      expect(await vm.reduce(writerHex!, forged)).toMatchObject({ ok: false, code: 'admin_required' })
      expect(await vm.reduce(adminHex!, forged)).toMatchObject({ ok: false, code: 'unknown_builders_action' })
      expect((vm.state() as { distrusted: Record<string, unknown> }).distrusted).toEqual({})
      // The quorum path still settles a challenge: one challenge stays open until verifiers vote
      expect(await vm.reduce(writerHex!, { action: 'challenge', claim: claim as unknown as JsonValue, drvRef: ref('1'), claimedOutput: ref('2'), recomputedOutput: ref('4') })).toMatchObject({ ok: true })
    } finally { vm.dispose() }
  })
})
