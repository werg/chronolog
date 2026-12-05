import { createHash } from 'node:crypto'
import { readFile, realpath, stat } from 'node:fs/promises'
import { isAbsolute } from 'node:path'
import { interpretationCommitment, type DecisionConfiguration, type SigningPrivateKey } from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'
import type { InterpretationKernelOptions, InterpretationStorageBudget } from './interpretation-host.js'

export interface OpenNativeProtocolOptions {
  readonly binary: string
  readonly configuration: DecisionConfiguration
  readonly signingKey: SigningPrivateKey
  readonly trustAnchor: string
  readonly inheritedAssumptions?: readonly string[]
  /** Physical deployment uses NativeBytesStore; memory storage makes no crash-durability claim. */
  readonly store: BytesStore
  readonly kernel: InterpretationKernelOptions
  readonly owner: string
  /** Explicit ownership compare-and-swap, including recovery; never silently steal an identity. */
  readonly expectedFence: number
  /** New identity only. Missing safety storage during recovery is fatal. */
  readonly create?: true
  readonly budget?: InterpretationStorageBudget
  readonly processTimeoutMs?: number
}
/** Local deployment pins the exact native executable, not a mutable PATH lookup. */
export async function nativeProtocolArtifact(binary: string, profile: 'raft' | 'bft', core: string): Promise<{ readonly path: string; readonly binaryHash: string; readonly id: string }> {
  if (!isAbsolute(binary)) throw new Error('NATIVE_PROTOCOL_ABSOLUTE_BINARY_REQUIRED')
  const path = await realpath(binary), metadata = await stat(path)
  if (!metadata.isFile() || metadata.size < 1 || metadata.size > 128 * 1024 * 1024) throw new Error('NATIVE_PROTOCOL_BINARY_INVALID')
  const binaryHash = createHash('sha256').update(await readFile(path)).digest('hex')
  return { path, binaryHash, id: interpretationCommitment('native-' + profile + '-protocol', {
    format: 'chronolog-native-' + profile + '/v1', core, binary: binaryHash,
    wire: 'chronolog-protocol-message/v1', proposal: 'chronolog-protocol-value/v1',
  }) }
}
