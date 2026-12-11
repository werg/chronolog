import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { epochKeyCommitment } from '@chronolog/crypto'
import {
  decodeKernelCbor,
  type DomainOrderMode,
  type FactTarget,
  type SettlementContract,
  type DomainSettlementStatement,
} from '@chronolog/kernel'
import { verifyProllyProof, type ProllyProof } from '@chronolog/prolly'
import {
  AUTHORITY_DOMAIN,
  genesisLogId,
  sequencerChainOf,
  statementInChain,
  type SequencerChain,
  type SequencerTakeover,
  type SequencerTakeoverClause,
  type AuthorityGenesis,
} from './datalog-authority.js'
import { groupEpochLookupKey } from './authority-index.js'
import { pseudonymHash } from './log-session-identity.js'
import type { DomainSpec, DomainLogGenesis } from './log-session-types.js'

/**
 * The fork family a log belongs to (REDESIGN §8.5): the root log a copy descends from, or the log
 * itself when it is no copy. A `family`-targeted command fact is valid in every log of the family.
 */
export function familyRootOf(genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): string {
  return genesis.origin?.familyRootLogId ?? genesis.origin?.parentLogId ?? genesis.logId
}

/**
 * Whether a fact's target admits it to this log: its own log, its lineage (this log or the log it
 * was copied from) or its family. Authority facts are always `log`-targeted (`authorityFactTargetOk`).
 */
export function targetMatchesLog(target: FactTarget, genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): boolean {
  if (target.kind === 'log') return target.logId === genesis.logId
  if (target.kind === 'lineage') return target.logId === genesis.logId || target.logId === genesis.origin?.parentLogId
  return target.rootLogId === familyRootOf(genesis)
}

/** One epoch of a key group as its `group_epoch` fact names it: public values derived from the epoch key. */
export interface GroupEpochSpec {
  readonly group: string
  readonly epoch: number
  readonly keyCommitment: string
  /** Sorted pseudonym hashes (`pseudonymHash`) of the epoch's hidden senders. */
  readonly pseudonyms: readonly string[]
}

/**
 * The on-log spec of `group`'s epoch `epoch` under `epochKey`, for `createLog` or a rotation.
 * `pseudonyms` are the public keys of the epoch's hidden senders (one per member, plus any spares
 * for members admitted later); each member's seed goes in its lockbox. The spec lists only their
 * sorted hashes, so the service cannot tell whose is whose.
 */
export function groupEpoch(
  group: string,
  epochKey: Uint8Array,
  epoch = 1,
  pseudonyms: readonly Uint8Array[] = [],
): GroupEpochSpec {
  return {
    group,
    epoch,
    keyCommitment: epochKeyCommitment(epochKey),
    pseudonyms: [...new Set(pseudonyms.map(pseudonymHash))].sort(),
  }
}

/** A log's id: the hash of its whole genesis, so no field can be swapped under the same id. */
export function computeGenesisLogId(genesis: Omit<DomainLogGenesis, 'logId'> | DomainLogGenesis): string {
  return genesisLogId(genesis as unknown as { readonly [field: string]: unknown })
}

/**
 * Check a service's proof of a group epoch (`proveGroupEpoch`) as a thin client: the root is bound
 * to the log by a statement its sequencer signed, and the epoch's key commitment and pseudonyms are
 * in the tree under it. Returns what the log lists for the epoch; throws if any step fails.
 */
export function verifyGroupEpochProof(
  genesis: DomainLogGenesis,
  group: string,
  epoch: number,
  bundle: {
    readonly authorityStatement: DomainSettlementStatement
    readonly authorityRoot: string
    readonly proof: ProllyProof
    readonly takeovers?: readonly SequencerTakeover[]
  },
): { readonly keyCommitment: string; readonly pseudonyms: readonly string[] } {
  const { authorityStatement, authorityRoot, proof } = bundle
  if (!verifyAuthorityBinding(genesis, authorityStatement, authorityRoot, bundle.takeovers)) throw new Error('GROUP_EPOCH_PROOF_UNBOUND')
  const lookupKey = groupEpochLookupKey(group, epoch)
  const verified = verifyProllyProof(authorityRoot, proof, { expectedKey: lookupKey, expectedDomain: 'authority:can' })
  if (!verified.valid || proof.kind !== 'inclusion') throw new Error(`GROUP_EPOCH_NOT_ON_LOG:${group}@${epoch}`)
  const onLog = decodeKernelCbor(proof.value) as { keyCommitment?: unknown; pseudonyms?: unknown }
  if (typeof onLog.keyCommitment !== 'string' || !Array.isArray(onLog.pseudonyms)) {
    throw new Error(`GROUP_EPOCH_NOT_ON_LOG:${group}@${epoch}`)
  }
  return { keyCommitment: onLog.keyCommitment, pseudonyms: onLog.pseudonyms.filter((h): h is string => typeof h === 'string') }
}

/**
 * Check that `authorityRoot` is the can-index root named by a statement of this log's authority
 * domain, signed by the sequencer of its epoch: the genesis sequencer, or one its `takeovers` hand
 * the log to. A thin client checks this before trusting any proof against the root.
 */
export function verifyAuthorityBinding(
  genesis: DomainLogGenesis,
  statement: DomainSettlementStatement,
  authorityRoot: string,
  takeovers: readonly SequencerTakeover[] = [],
): boolean {
  if (computeGenesisLogId(genesis) !== genesis.logId) return false
  if (statement.log !== genesis.logId || statement.domain !== AUTHORITY_DOMAIN) return false
  if (statement.context?.['authorityRoot'] !== authorityRoot) return false
  try {
    return statementInChain(sequencerChainOf(genesis, takeovers, { nowMs: Date.now() }), statement)
  } catch {
    return false
  }
}

/**
 * The authority rules' view of a log. A sequencer the log trusts to attest sign-ins hands that role
 * to its successor at a takeover: the new sequencer attests, and the replaced one (which may have
 * been replaced for being compromised) no longer does.
 */
export function authorityGenesisOf(genesis: DomainLogGenesis, chain?: SequencerChain): AuthorityGenesis {
  const issuers = new Set(genesis.trustedIssuers)
  for (let epoch = 1; chain !== undefined && epoch < chain.epoch; epoch++) {
    const outgoing = chain.sequencers.get(epoch)
    const successor = chain.sequencers.get(epoch + 1)
    if (outgoing !== undefined && successor !== undefined && issuers.delete(outgoing)) issuers.add(successor)
  }
  return {
    logId: genesis.logId,
    creatorPublicKeyHex: genesis.creatorPublicKeyHex,
    ...(genesis.creatorAccountId !== undefined ? { creatorAccountId: genesis.creatorAccountId } : {}),
    admissionPreset: genesis.admissionPreset,
    trustedIssuers: [...issuers],
    defaultSelfAdmitRole: genesis.defaultSelfAdmitRole,
    openRoles: genesis.openRoles,
    maxAttestationSkewMs: genesis.maxAttestationSkewMs,
  }
}

function makeContractId(logId: string, domain: string): string {
  return bytesToHex(sha256Sync(utf8(`chronolog/contract/v3:${logId}:${domain}`)))
}

export function makeSequencerContract(
  logId: string,
  domain: string,
  sequencerHex: string,
  order: DomainOrderMode,
  watermarkLagMs = 0,
  epoch = 1,
  clause: SequencerTakeoverClause | null = null,
): SettlementContract {
  return {
    contractId: makeContractId(logId, domain),
    domain,
    epoch,
    kind: 'sequencer',
    committee: new Set([sequencerHex]),
    threshold: 1,
    order,
    authorityMode: 'linked',
    maxLinkLagMs: 600_000,
    watermarkLagMs,
    closedEnvironment: false,
    faultModel: { kind: 'single-sequencer', conditionalOnNonTakeover: true },
    ...(clause !== null
      ? {
          takeoverClause: {
            governedSigners: new Set(clause.governedSigners),
            governedThreshold: clause.governedThreshold,
            ...(clause.timedStandbys !== undefined ? { timedStandbys: new Set(clause.timedStandbys) } : {}),
            ...(clause.timedDelayMs !== undefined ? { timedDelayMs: clause.timedDelayMs } : {}),
            protectCertifiedPrefix: false,
          },
        }
      : {}),
  }
}

export const AUTHORITY_SPEC: DomainSpec = {
  domain: AUTHORITY_DOMAIN,
  label: 'public',
  isDefaultDomain: true,
  topics: ['authority'],
  order: 'arrival',
}
