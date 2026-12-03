import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { createDeviceRegistryProofVerifier, DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED } from '../../packages/materializer/src/device-registry-proof.js'
import { DEVICE_REGISTRY_METERED_VERIFIER_SHA256, DEVICE_REGISTRY_VERIFIER_SHA256 } from '../../packages/materializer/src/device-registry-proof-artifact.js'
import type { DeviceRegistryProjection } from '../../packages/materializer/src/device-registry-proof.js'
import { FuelMeter, hostBytesFuel } from '../../packages/materializer/src/wasm-sandbox.js'

export interface ProofPlatformInput {
  readonly wasm: readonly number[]
  readonly metered: readonly number[]
  readonly fixtures: readonly {
    readonly name: string
    readonly receipt: readonly number[]
    readonly unresolved: readonly number[]
    readonly journal: readonly number[]
    readonly expected: DeviceRegistryProjection
  }[]
}

function require(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message)
}
function rejects(run: () => unknown, code?: string): void {
  try { run() } catch (error) {
    if (code !== undefined) require(error instanceof Error && error.message.includes(code), `Expected ${code}, got ${String(error)}`)
    return
  }
  throw new Error(`Accepted invalid proof case: ${code ?? 'cryptographic rejection'}`)
}
async function rejectsAsync(run: () => Promise<unknown>, code: string): Promise<void> {
  try { await run() } catch (error) {
    require(error instanceof Error && error.message.includes(code), `Expected ${code}, got ${String(error)}`)
    return
  }
  throw new Error(`Accepted invalid verifier: ${code}`)
}

/** Real receipt qualification, also bundled unchanged into Chromium and workerd. */
export async function runProofPlatformProbe(input: ProofPlatformInput, mode: 'dynamic' | 'static', compiled?: WebAssembly.Module) {
  require(DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED === true, 'Qualified public proof profile must remain enabled')
  const raw = Uint8Array.from(input.wasm), metered = Uint8Array.from(input.metered)
  require(bytesToHex(sha256Sync(raw)) === DEVICE_REGISTRY_VERIFIER_SHA256, 'Raw verifier pin mismatch')
  require(bytesToHex(sha256Sync(metered)) === DEVICE_REGISTRY_METERED_VERIFIER_SHA256, 'Metered verifier pin mismatch')
  await rejectsAsync(() => createDeviceRegistryProofVerifier(Uint8Array.of(0)), 'DEVICE_PROOF_VERIFIER_MISMATCH')
  const module = mode === 'static' ? compiled : undefined
  require(mode !== 'static' || module instanceof WebAssembly.Module, 'Static verifier module required')
  const originalCompile = WebAssembly.compile
  let compilationAttempted = false
  if (mode === 'static') WebAssembly.compile = (() => {
    compilationAttempted = true
    throw new Error('Runtime WASM compilation forbidden in the static qualification path')
  })
  try {
    const verifier = await createDeviceRegistryProofVerifier(mode === 'dynamic' ? raw : undefined,
      module === undefined ? {} : { precompiledModules: { [DEVICE_REGISTRY_METERED_VERIFIER_SHA256]: module } })
    const results = []
    for (const fixture of input.fixtures) {
      require(fixture.expected.valid === true, `${fixture.name}: positive qualification requires an authorized device`)
      const proof = { receipt: Uint8Array.from(fixture.receipt), journal: Uint8Array.from(fixture.journal) }
      const fuel = new FuelMeter(2_000_000)
      const actual = verifier.verify(proof, fixture.expected, { fuel, maxMemoryBytes: 16 * 1024 * 1024 })
      require(JSON.stringify(actual) === JSON.stringify(fixture.expected), `${fixture.name}: wrong public statement`)
      require(fuel.used > 100 && !fuel.exhausted, `${fixture.name}: proof verification was not metered`)
      rejects(() => verifier.verify({ ...proof, receipt: Uint8Array.from(fixture.unresolved) }, fixture.expected), 'DEVICE_PROOF_INVALID')
      for (const key of ['source', 'target', 'publicKey', 'wrapKey'] as const) {
        const value = fixture.expected[key]
        const changed = value.slice(0, -1) + (value.endsWith('0') ? '1' : '0')
        rejects(() => verifier.verify(proof, { ...fixture.expected, [key]: changed }), 'DEVICE_PROOF_QUERY_MISMATCH')
      }
      let unknown = '00'.repeat(32)
      while (fixture.expected.coverage.includes(unknown)) unknown = sha256Sync(new TextEncoder().encode(unknown)).reduce((s, b) => s + b.toString(16).padStart(2, '0'), '')
      rejects(() => verifier.verify(proof, { ...fixture.expected, coverage: [...fixture.expected.coverage, unknown] }), 'DEVICE_PROOF_COVERAGE_INCOMPLETE')
      rejects(() => verifier.verify(proof, fixture.expected, { maxMemoryBytes: 8 * 1024 * 1024 }), 'DEVICE_PROOF_MEMORY_LIMIT')
      const exhausted = new FuelMeter(1)
      rejects(() => verifier.verify(proof, fixture.expected, { fuel: exhausted }), 'FUEL_EXHAUSTED')
      require(exhausted.exhausted, 'Exhaustion did not latch')
      // Leave enough fuel to copy the input, then exhaust the instrumented
      // verifier itself. This exercises trap accounting, not just host charging.
      const trapped = new FuelMeter(hostBytesFuel(proof.receipt.length + proof.journal.length) + 1)
      rejects(() => verifier.verify(proof, fixture.expected, { fuel: trapped }), 'FUEL_EXHAUSTED')
      require(trapped.exhausted, 'WASM exhaustion did not latch')
      const altered = { ...fixture.expected, valid: !fixture.expected.valid }
      rejects(() => verifier.verify({ ...proof, journal: new TextEncoder().encode(JSON.stringify(altered)) }, fixture.expected), 'DEVICE_PROOF_INVALID')
      const duplicate = new TextEncoder().encode(new TextDecoder().decode(proof.journal).replace('{', '{"valid":false,'))
      rejects(() => verifier.verify({ ...proof, journal: duplicate }, fixture.expected), 'DEVICE_PROOF_JOURNAL_ENCODING')
      for (const length of [0, 4, 12, Math.floor(proof.receipt.length / 2), proof.receipt.length - 1]) {
        rejects(() => verifier.verify({ ...proof, receipt: proof.receipt.slice(0, length) }, fixture.expected))
      }
      // The bincode enum is a four-byte little-endian tag. Only Succinct (1)
      // is accepted; never silently accept composite, Groth16 or fake receipts.
      require(proof.receipt[0] === 1 && proof.receipt[1] === 0 && proof.receipt[2] === 0 && proof.receipt[3] === 0, 'Not a succinct STARK receipt')
      for (const tag of [0, 2, 3]) {
        const receipt = proof.receipt.slice(); receipt[0] = tag
        rejects(() => verifier.verify({ ...proof, receipt }, fixture.expected), 'DEVICE_PROOF_INVALID')
      }
      const corrupted = proof.receipt.slice(); corrupted[32]! ^= 1
      rejects(() => verifier.verify({ ...proof, receipt: corrupted }, fixture.expected), 'DEVICE_PROOF_INVALID')
      const trailing = new Uint8Array(proof.receipt.length + 1); trailing.set(proof.receipt)
      rejects(() => verifier.verify({ ...proof, receipt: trailing }, fixture.expected), 'DEVICE_PROOF_INVALID')
      // A failed/trapped verification must not poison the next fresh instance.
      const again = new FuelMeter(2_000_000)
      require(JSON.stringify(verifier.verify(proof, fixture.expected, { fuel: again })) === JSON.stringify(actual), 'Recovery after rejection failed')
      require(again.used === fuel.used, 'Fuel use was not deterministic across invocations')
      results.push({ fixture: fixture.name, fuelUsed: fuel.used, receiptBytes: proof.receipt.length,
        journalBytes: proof.journal.length, receiptSha256: bytesToHex(sha256Sync(proof.receipt)),
        journalSha256: bytesToHex(sha256Sync(proof.journal)), statement: actual })
    }
    require(!compilationAttempted, 'Static verifier attempted runtime compilation')
    return { mode, compilationAttempted, results }
  } finally { WebAssembly.compile = originalCompile }
}
