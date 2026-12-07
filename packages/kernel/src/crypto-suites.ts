import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { verifyMLDSA65Sync } from '@chronolog/crypto'
import { PQ_MLS_CIPHERSUITE, verifyMlsCommitDeterministic, type MlsCommit, type MlsPublicGroupState } from './mls-pq.js'

/**
 * 2027-ready PQ Suite Registry (§3.5, §12.1, §12.3).
 *
 * - Statically bundled jets run on Cloudflare Workers, Node and browsers.
 * - On Cloudflare Workers (where dynamic `WebAssembly.compile` is disallowed), requesting an
 *   unsupported `suiteHash` fails loudly (`UNSUPPORTED_SUITE_ON_WORKER:<suiteHash>`).
 * - On Node/browser runtimes, custom pinned WASM suites can be dynamically compiled and verified.
 */
export const SUITE_MLDSA65_HASH = bytesToHex(sha256Sync(utf8('chronolog/suite/sig/ml-dsa-65/v1')))
export const SUITE_TREEKEM_MLKEM768_HASH = bytesToHex(sha256Sync(utf8('chronolog/suite/group/treekem-mlkem768-mldsa65/v1')))
export const SUITE_MLS_PQ_HASH = bytesToHex(sha256Sync(utf8(`chronolog/suite/group/${PQ_MLS_PQ_ID()}/v1`)))

function PQ_MLS_PQ_ID(): string {
  return PQ_MLS_CIPHERSUITE
}

export type RuntimeExecutionTier = 'worker' | 'node' | 'browser'

export class UnsupportedSuiteOnWorkerError extends Error {
  readonly code = 'UNSUPPORTED_SUITE_ON_WORKER' as const
  constructor(readonly suiteHash: string, readonly reason?: string) {
    super(
      `UNSUPPORTED_SUITE_ON_WORKER:${suiteHash}${reason ? ` (${reason})` : ''}: Cloudflare Workers only executes statically bundled jets; route this log to a Node/native service participant.`,
    )
    this.name = 'UnsupportedSuiteOnWorkerError'
  }
}

export interface PinnedSignatureSuite {
  readonly kind: 'signature'
  readonly hash: string
  readonly name: string
  readonly pqLevel: '2027-pq'
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean
}

export interface PinnedGroupSuite {
  readonly kind: 'group'
  readonly hash: string
  readonly name: string
  readonly pqLevel: '2027-pq'
  readonly verifyMlsCommit?: (
    publicState: MlsPublicGroupState,
    commit: MlsCommit,
    options?: {
      readonly excludedIdentityKeys?: ReadonlySet<string>
      readonly authorizeExternalCommit?: (commit: MlsCommit) => boolean
    },
  ) => { readonly ok: true; readonly nextPublicState: MlsPublicGroupState } | { readonly ok: false; readonly reason: string }
}

export type PinnedCryptoSuite = PinnedSignatureSuite | PinnedGroupSuite

export class CryptoSuiteRegistry {
  readonly #tier: RuntimeExecutionTier
  readonly #staticSuites = new Map<string, PinnedCryptoSuite>()
  readonly #dynamicSuites = new Map<string, PinnedCryptoSuite>()

  constructor(tier: RuntimeExecutionTier = 'node') {
    this.#tier = tier
    this.#staticSuites.set(SUITE_MLDSA65_HASH, {
      kind: 'signature',
      hash: SUITE_MLDSA65_HASH,
      name: 'chronolog-ml-dsa-65/v1',
      pqLevel: '2027-pq',
      verify: verifyMLDSA65Sync,
    })
    this.#staticSuites.set(SUITE_TREEKEM_MLKEM768_HASH, {
      kind: 'group',
      hash: SUITE_TREEKEM_MLKEM768_HASH,
      name: 'chronolog-treekem-mlkem768-mldsa65/v1',
      pqLevel: '2027-pq',
    })
    if (tier !== 'worker') {
      // PQ-MLS stays client/Node-only so heavy MLS code stays outside the Cloudflare Worker bundle (§12.1).
      this.#staticSuites.set(SUITE_MLS_PQ_HASH, {
        kind: 'group',
        hash: SUITE_MLS_PQ_HASH,
        name: PQ_MLS_CIPHERSUITE,
        pqLevel: '2027-pq',
        verifyMlsCommit: verifyMlsCommitDeterministic,
      })
    }
  }

  get tier(): RuntimeExecutionTier {
    return this.#tier
  }

  listSupportedHashes(): readonly string[] {
    return [...new Set([...this.#staticSuites.keys(), ...this.#dynamicSuites.keys()])].sort()
  }

  registerDynamicSuite(suite: PinnedCryptoSuite): void {
    if (this.#tier === 'worker') {
      throw new UnsupportedSuiteOnWorkerError(suite.hash, 'dynamic WASM suite registration forbidden on Workers')
    }
    this.#dynamicSuites.set(suite.hash, suite)
  }

  resolve(suiteHash: string): PinnedCryptoSuite {
    const found = this.#staticSuites.get(suiteHash) ?? this.#dynamicSuites.get(suiteHash)
    if (!found) {
      if (this.#tier === 'worker') {
        throw new UnsupportedSuiteOnWorkerError(suiteHash)
      }
      throw new Error(`UNKNOWN_CRYPTO_SUITE:${suiteHash}`)
    }
    return found
  }
}
