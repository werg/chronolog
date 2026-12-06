/** Optional agreement and freshness capabilities; importing the ordinary session loads no engine. */
export { attachConsensusDriver, SessionConsensusDriver,
  type AttachConsensusDriverOptions, type ConsensusDriverStatus, type ConsensusTimer,
  type ConsensusReadRequirement, type ConsensusReadBasis, type ConsensusReadResult } from './consensus-driver.js'
export { consensusDriverConfiguration, consensusTransportId, verifyConsensusTransport,
  type ConsensusDriverConfiguration, type ConsensusTransport, type SignedConsensusTransport, type SettlementSignature, type SettlementSignatures } from './consensus-config.js'
export { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
export { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
export type { ProtocolStepEngine, ProtocolStepInput, ProtocolStepOutput, ProtocolEngineFactory, ProtocolEngineManifest } from '@chronolog/materializer/protocol-engine'
