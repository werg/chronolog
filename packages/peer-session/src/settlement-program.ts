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
    let message;
    if (config.transactionDomain !== undefined) {
      const proof = input.proof;
      if (input.phase !== 'commit' || typeof config.transactionDomain !== 'string' ||
          proof.domain !== config.transactionDomain || typeof proof.request !== 'string' || proof.request.length < 1 || proof.request.length > 512 ||
          !Array.isArray(proof.statements) || proof.statements.length < 2 || proof.statements.length > 32) return {valid:false};
      const owners = proof.statements.map(statement => statement.logId);
      if (owners.some((owner,index) => typeof owner !== 'string' || index > 0 && owner <= owners[index-1])) return {valid:false};
      let matched = false;
      for (const statement of proof.statements) {
        const transaction = statement.context && statement.context.transaction;
        if (statement.next !== null || !transaction || transaction.domain !== proof.domain || transaction.request !== proof.request ||
            canonical(transaction.owners) !== canonical(owners)) return {valid:false};
        if (statement.logId === input.statement.logId) matched = canonical(statement) === canonical(input.statement);
      }
      if (!matched) return {valid:false};
      message = canonical(['chronolog/input-transaction-signature/v1', proof.domain, proof.request, proof.statements]);
    } else message = canonical(['chronolog/input-settlement-signature/v1', input.phase, input.statement]);
    const members = new Set(config.members), seen = new Set();
    for (const item of signatures) {
      if (!item || !members.has(item.signer) || seen.has(item.signer) || !verifyMLDSA65(item.signer, message, item.signature)) return {valid:false};
      seen.add(item.signer);
    }
    return {valid:seen.size >= config.threshold};
  }
};`
