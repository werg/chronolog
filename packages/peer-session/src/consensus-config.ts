import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { canonicalJson, interpretationCommitment, isSigningPublicKeyHex, isSignatureHex, signMLDSA65, verifyMLDSA65Sync,
  type JsonValue, type SigningPrivateKey } from '@chronolog/protocol'
import { consensusContractId, normalizeConsensusContract, settlementSigningMessage, type ConsensusContract, type SettlementStatement } from '@chronolog/authority/settlement'
import type { ProtocolEngineProfile } from '@chronolog/materializer/protocol-engine'

export interface ConsensusDriverConfiguration {
  readonly members: readonly string[]
  readonly threshold: number
  readonly driver: { readonly profile: ProtocolEngineProfile; readonly engine: string; readonly faults: number }
}
export interface SettlementSignature { readonly signer: string; readonly signature: string }
export interface SettlementSignatures { readonly signatures: readonly SettlementSignature[] }
export interface ConsensusTransport {
  readonly format: 'chronolog-consensus-transport/v1'
  readonly contract: string
  readonly epoch: number
  readonly sender: string
  /** Null is a signed committee broadcast; one signature and storage batch serve all recipients. */
  readonly recipient: string | null
  readonly slot: string
  readonly kind: 'raft' | 'bft' | 'settlement' | 'read'
  readonly body: JsonValue
}
export interface SignedConsensusTransport { readonly message: ConsensusTransport; readonly signature: string }
const configCache = new WeakMap<ConsensusContract, { readonly id: string; readonly config: ConsensusDriverConfiguration; readonly members: ReadonlySet<string> }>()
function cachedContract(contract: ConsensusContract): { readonly id: string; readonly config: ConsensusDriverConfiguration; readonly members: ReadonlySet<string> } {
  if (Object.isFrozen(contract)) {
    const hit = configCache.get(contract)
    if (hit !== undefined) return hit
  }
  const normalized = normalizeConsensusContract(contract), config = normalized.config as unknown as ConsensusDriverConfiguration
  if (config === null || typeof config !== 'object' || !Array.isArray(config.members) || config.members.length < 1 || config.members.length > 256 ||
      config.members.some((member, index) => !isSigningPublicKeyHex(member) || index > 0 && member <= config.members[index - 1]!) ||
      !Number.isSafeInteger(config.threshold) || config.threshold < 1 || config.threshold > config.members.length ||
      config.driver === null || typeof config.driver !== 'object' || Object.keys(config.driver).length !== 3 ||
      !['raft-cft', 'tendermint-bft'].includes(config.driver.profile) || !/^[0-9a-f]{64}$/u.test(config.driver.engine) ||
      !Number.isSafeInteger(config.driver.faults) || config.driver.faults < 0) throw new Error('CONSENSUS_DRIVER_CONFIGURATION')
  // Raft: a strict majority, tolerating up to floor((n-1)/2) crashes. Tendermint: any n >= 1,
  // tolerating exactly floor((n-1)/3) Byzantine members, with Malachite's own 2f+1 threshold,
  // more than two thirds: floor(2n/3) + 1.
  const count = config.members.length, faults = config.driver.faults
  if (config.driver.profile === 'raft-cft' ? faults > Math.floor((count - 1) / 2) || config.threshold !== Math.floor(count / 2) + 1
    : faults !== Math.floor((count - 1) / 3) || config.threshold !== Math.floor(2 * count / 3) + 1) throw new Error('CONSENSUS_DRIVER_QUORUM')
  const entry = {
    id: consensusContractId(normalized),
    config: Object.freeze({ members: Object.freeze([...(config.members as readonly string[])]), threshold: config.threshold, driver: Object.freeze({ ...config.driver }) }),
    members: new Set(config.members as readonly string[]),
  }
  if (Object.isFrozen(contract)) configCache.set(contract, entry)
  return entry
}
export function consensusDriverConfiguration(contract: ConsensusContract): ConsensusDriverConfiguration {
  return cachedContract(contract).config
}
function transportBytes(value: ConsensusTransport): Uint8Array {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== 8 || value.format !== 'chronolog-consensus-transport/v1' ||
      !/^[0-9a-f]{64}$/u.test(value.contract) || !Number.isSafeInteger(value.epoch) || value.epoch < 0 || !isSigningPublicKeyHex(value.sender) ||
      value.recipient !== null && !isSigningPublicKeyHex(value.recipient) || typeof value.slot !== 'string' || value.slot.length < 1 || value.slot.length > 256 ||
      !['raft', 'bft', 'settlement', 'read'].includes(value.kind)) throw new Error('CONSENSUS_TRANSPORT_INVALID')
  return utf8(canonicalJson(['chronolog/consensus-transport-signature/v1', value] as unknown as JsonValue, { maxBytes: 2 * 1024 * 1024, maxNodes: 300_000, maxDepth: 64 }))
}
export function consensusTransportId(value: ConsensusTransport): string { transportBytes(value); return interpretationCommitment('consensus-transport', value) }
export async function signConsensusTransport(value: ConsensusTransport, key: SigningPrivateKey): Promise<SignedConsensusTransport> {
  const snapshot = structuredClone(value)
  if (snapshot.sender !== bytesToHex(key.publicKey())) throw new Error('CONSENSUS_TRANSPORT_SIGNER')
  return { message: snapshot, signature: bytesToHex(await signMLDSA65(key, transportBytes(snapshot))) }
}
export function verifyConsensusTransport(raw: SignedConsensusTransport, contract: ConsensusContract, recipient: string, checkpoint = false): boolean {
  try {
    const cached = cachedContract(contract), message = raw.message
    return Object.keys(raw).length === 2 && isSignatureHex(raw.signature) && message.contract === cached.id && message.epoch === contract.epoch &&
      cached.members.has(message.sender) && (message.recipient === null || message.recipient === recipient || checkpoint && cached.members.has(message.recipient)) &&
      verifyMLDSA65Sync(hexToBytes(message.sender), transportBytes(message), hexToBytes(raw.signature))
  } catch { return false }
}
export function verifySettlementSignature(statement: SettlementStatement, signature: SettlementSignature, contract: ConsensusContract, phase: 'commit' | 'readiness' = 'commit'): boolean {
  try {
    return Object.keys(signature).length === 2 && cachedContract(contract).members.has(signature.signer) && isSignatureHex(signature.signature) &&
      verifyMLDSA65Sync(hexToBytes(signature.signer), utf8(settlementSigningMessage(statement, phase)), hexToBytes(signature.signature))
  } catch { return false }
}
