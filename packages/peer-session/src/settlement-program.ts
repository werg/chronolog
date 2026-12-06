/** Optional sovereign quorum verifier. Engine emission rules remain an explicit provider obligation. */
export const QUORUM_SETTLEMENT_SOURCE = String.raw`
import { verifyMLDSA65, canonicalJson } from 'chronolog:crypto';
const canonical = value => canonicalJson(value, {maxBytes:2097152,maxNodes:65536,maxDepth:32});
export default {
  query(config, input) {
    if (!config || !Array.isArray(config.members) || !Number.isSafeInteger(config.threshold) || config.threshold < 1 ||
        config.threshold > config.members.length || config.members.length > 256 || new Set(config.members).size !== config.members.length) return {valid:false};
    const signatures = input.proof && input.proof.signatures;
    if (!Array.isArray(signatures) || signatures.length > config.members.length) return {valid:false};
    const message = canonical(['chronolog/input-settlement-signature/v1', input.phase, input.statement]);
    const members = new Set(config.members), seen = new Set();
    for (const item of signatures) {
      if (!item || !members.has(item.signer) || seen.has(item.signer) || !verifyMLDSA65(item.signer, message, item.signature)) return {valid:false};
      seen.add(item.signer);
    }
    return {valid:seen.size >= config.threshold};
  }
};`
