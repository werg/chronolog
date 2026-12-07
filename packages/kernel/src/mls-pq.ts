import {
  bytesToHex,
  equalBytes,
  sha256Sync,
  utf8,
} from '@chronolog/canonical'
import {
  generateMlKemKeyPair,
  hmacSha256Sync,
  MLKEM_PUBLIC_KEY_BYTES,
  mlkemOpenBase,
  mlkemPublicKeyFromSeed,
  mlkemSealBase,
  signMLDSA65Sync,
  verifyMLDSA65Sync,
} from '@chronolog/crypto'
import { hkdf } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha256'
import { encodeKernelCbor } from './cbor-helper.js'
import { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES } from './codec.js'

/**
 * 2027-ready Post-Quantum MLS (RFC 9420 TreeKEM + key schedule + external commits)
 * instantiated strictly with:
 *   - KEM:        FIPS 203 ML-KEM-768 (HPKE 0x0041)
 *   - Signatures: FIPS 204 ML-DSA-65
 *   - AEAD:       AES-256-GCM
 *   - KDF / Hash: HKDF-SHA256 / SHA-256
 *
 * ZERO classical-only Ed25519 or X25519 keys or fallbacks are accepted.
 * Verification (`verifyMlsCommitDeterministic`) uses ZERO RNG and ZERO wall-clock imports.
 */
export const PQ_MLS_CIPHERSUITE = 'MLS_256_MLKEM768_AES256GCM_SHA256_MLDSA65' as const

export interface MlsLeafNode {
  readonly leafIndex: number
  readonly identityKey: Uint8Array   // 1,952-byte ML-DSA-65 public key
  readonly encryptionKey: Uint8Array // 1,184-byte ML-KEM-768 public key
  readonly credential: string        // e.g. account/device credential
  readonly signature: Uint8Array     // 3,309-byte ML-DSA-65 leaf signature
}

export interface MlsRatchetTree {
  readonly leaves: ReadonlyArray<MlsLeafNode | null>
  readonly treeHash: string
}

export type MlsProposal =
  | { readonly kind: 'add'; readonly leaf: MlsLeafNode }
  | { readonly kind: 'remove'; readonly removedLeafIndex: number }
  | {
      readonly kind: 'update'
      readonly leafIndex: number
      readonly newEncryptionKey: Uint8Array
      readonly signature: Uint8Array
      /** The member's signature over its leaf with the new key: a leaf is always signed as it stands. */
      readonly leafSignature: Uint8Array
    }

export interface MlsEncryptedPathSecret {
  readonly recipientLeafIndex: number
  readonly encapsulatedKey: Uint8Array
  readonly ciphertext: Uint8Array
}

export interface MlsCommit {
  readonly v: 1
  readonly suite: typeof PQ_MLS_CIPHERSUITE
  readonly groupId: string
  readonly epoch: number
  readonly prevTreeHash: string
  readonly nextTreeHash: string
  readonly senderLeafIndex: number | null // null for External Commit
  readonly senderIdentityKey: Uint8Array  // 1,952-byte ML-DSA-65 public key
  readonly externalCommitAuth?: {
    readonly credentialKind: 'keyring' | 'recovery' | 'invite'
    readonly proofHash: string
  }
  readonly proposals: readonly MlsProposal[]
  readonly encryptedPathSecrets: readonly MlsEncryptedPathSecret[]
  /** Optional Welcome boxes sealing `joinerSecret` to newly added leaves so they can join without prior `initSecret`. */
  readonly welcomes?: readonly MlsEncryptedPathSecret[]
  readonly confirmationTag: Uint8Array // 32-byte HMAC-SHA256 confirmation tag
  readonly signature: Uint8Array       // 3,309-byte ML-DSA-65 signature
}

export interface MlsGroupState {
  readonly suite: typeof PQ_MLS_CIPHERSUITE
  readonly groupId: string
  readonly epoch: number
  readonly tree: MlsRatchetTree
  readonly initSecret: Uint8Array        // 32-byte secret (zeroed on public-only verifier state)
  readonly epochSecret: Uint8Array       // 32-byte secret (zeroed on public-only verifier state)
  readonly applicationSecret: Uint8Array // 32-byte secret
  readonly confirmationKey: Uint8Array   // 32-byte key
  readonly transcriptHash: string
}

export interface MlsPublicGroupState {
  readonly suite: typeof PQ_MLS_CIPHERSUITE
  readonly groupId: string
  readonly epoch: number
  readonly tree: MlsRatchetTree
  readonly transcriptHash: string
}

const LEAF_SIGN_DOMAIN = utf8('chronolog/pq-mls/leaf/v1')
const COMMIT_SIGN_DOMAIN = utf8('chronolog/pq-mls/commit/v1')
const UPDATE_SIGN_DOMAIN = utf8('chronolog/pq-mls/update/v1')
const EMPTY_TREE_HASH = bytesToHex(sha256Sync(utf8('chronolog/pq-mls/empty-tree/v1')))
const JOINER_INFO = utf8('chronolog/pq-mls/joiner/v1')
const EPOCH_INFO = utf8('chronolog/pq-mls/epoch/v1')
const INIT_INFO = utf8('chronolog/pq-mls/init/v1')
const APP_INFO = utf8('chronolog/pq-mls/app/v1')
const CONFIRM_INFO = utf8('chronolog/pq-mls/confirm/v1')
const PATH_SECRET_INFO = utf8('chronolog/pq-mls/path-secret/v1')
const WELCOME_SECRET_INFO = utf8('chronolog/pq-mls/welcome-secret/v1')

const LEAF_HASH_CACHE = new WeakMap<MlsLeafNode, { readonly index: number; readonly hash: Uint8Array }>()
const BLANK_LEAF_HASH_CACHE = new Map<number, Uint8Array>()

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

function assertPqLeafKeys(identityKey: Uint8Array, encryptionKey: Uint8Array): void {
  if (!(identityKey instanceof Uint8Array) || identityKey.length !== MLDSA65_PUBLIC_KEY_BYTES) {
    throw new Error('PQ_MLS_INVALID_IDENTITY_KEY: requires 1952-byte ML-DSA-65 public key (no classical keys)')
  }
  if (!(encryptionKey instanceof Uint8Array) || encryptionKey.length !== MLKEM_PUBLIC_KEY_BYTES) {
    throw new Error('PQ_MLS_INVALID_ENCRYPTION_KEY: requires 1184-byte ML-KEM-768 public key (no classical keys)')
  }
}

export function createMlsLeafNode(params: {
  readonly leafIndex: number
  readonly identityKey: Uint8Array
  readonly signingSeed: Uint8Array
  readonly encryptionKey: Uint8Array
  readonly credential: string
}): MlsLeafNode {
  assertPqLeafKeys(params.identityKey, params.encryptionKey)
  const payload = encodeKernelCbor({
    suite: PQ_MLS_CIPHERSUITE,
    leafIndex: params.leafIndex,
    identityKey: params.identityKey,
    encryptionKey: params.encryptionKey,
    credential: params.credential,
  })
  const signature = signMLDSA65Sync(params.signingSeed, concatBytes(LEAF_SIGN_DOMAIN, payload))
  return {
    leafIndex: params.leafIndex,
    identityKey: params.identityKey,
    encryptionKey: params.encryptionKey,
    credential: params.credential,
    signature,
  }
}

export function verifyMlsLeafNode(leaf: MlsLeafNode): boolean {
  try {
    assertPqLeafKeys(leaf.identityKey, leaf.encryptionKey)
    if (leaf.signature.length !== MLDSA65_SIGNATURE_BYTES) return false
    const payload = encodeKernelCbor({
      suite: PQ_MLS_CIPHERSUITE,
      leafIndex: leaf.leafIndex,
      identityKey: leaf.identityKey,
      encryptionKey: leaf.encryptionKey,
      credential: leaf.credential,
    })
    return verifyMLDSA65Sync(leaf.identityKey, concatBytes(LEAF_SIGN_DOMAIN, payload), leaf.signature)
  } catch {
    return false
  }
}

/** Deterministic RFC 9420-style binary Merkle ratchet tree hash (zero RNG). */
export function computeRatchetTreeHash(leaves: ReadonlyArray<MlsLeafNode | null>): string {
  if (leaves.length === 0) {
    return EMPTY_TREE_HASH
  }
  const leafHashes: Uint8Array[] = new Array<Uint8Array>(leaves.length)
  for (let index = 0; index < leaves.length; index++) {
    const leaf = leaves[index]
    if (leaf === null || leaf === undefined) {
      let blankHash = BLANK_LEAF_HASH_CACHE.get(index)
      if (blankHash === undefined) {
        blankHash = sha256Sync(encodeKernelCbor({ kind: 'blank', index }))
        if (BLANK_LEAF_HASH_CACHE.size < 4096) BLANK_LEAF_HASH_CACHE.set(index, blankHash)
      }
      leafHashes[index] = blankHash
    } else {
      const cached = LEAF_HASH_CACHE.get(leaf)
      if (cached !== undefined && cached.index === index) {
        leafHashes[index] = cached.hash
      } else {
        const hash = sha256Sync(
          encodeKernelCbor({
            kind: 'leaf',
            index,
            identityKey: leaf.identityKey,
            encryptionKey: leaf.encryptionKey,
            credential: leaf.credential,
            signature: leaf.signature,
          }),
        )
        LEAF_HASH_CACHE.set(leaf, { index, hash })
        leafHashes[index] = hash
      }
    }
  }
  let level = leafHashes
  while (level.length > 1) {
    const next: Uint8Array[] = []
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!
      const right = level[i + 1]
      if (right === undefined) {
        next.push(left)
      } else {
        next.push(sha256Sync(encodeKernelCbor({ kind: 'parent', left, right })))
      }
    }
    level = next
  }
  return bytesToHex(level[0]!)
}

function deriveEpochSecrets(
  groupId: string,
  epoch: number,
  initSecret: Uint8Array,
  commitSecret: Uint8Array,
  transcriptHash: string,
): {
  readonly joinerSecret: Uint8Array
  readonly nextInitSecret: Uint8Array
  readonly epochSecret: Uint8Array
  readonly applicationSecret: Uint8Array
  readonly confirmationKey: Uint8Array
} {
  const context = encodeKernelCbor({ suite: PQ_MLS_CIPHERSUITE, groupId, epoch, transcriptHash })
  const joinerSecret = Uint8Array.from(hkdf(sha256, commitSecret, initSecret, JOINER_INFO, 32))
  const epochSecret = Uint8Array.from(hkdf(sha256, joinerSecret, context, EPOCH_INFO, 32))
  const nextInitSecret = Uint8Array.from(hkdf(sha256, epochSecret, context, INIT_INFO, 32))
  const applicationSecret = Uint8Array.from(hkdf(sha256, epochSecret, context, APP_INFO, 32))
  const confirmationKey = Uint8Array.from(hkdf(sha256, epochSecret, context, CONFIRM_INFO, 32))
  return { joinerSecret, nextInitSecret, epochSecret, applicationSecret, confirmationKey }
}

function deriveEpochSecretsFromJoiner(
  groupId: string,
  epoch: number,
  joinerSecret: Uint8Array,
  transcriptHash: string,
): {
  readonly nextInitSecret: Uint8Array
  readonly epochSecret: Uint8Array
  readonly applicationSecret: Uint8Array
  readonly confirmationKey: Uint8Array
} {
  const context = encodeKernelCbor({ suite: PQ_MLS_CIPHERSUITE, groupId, epoch, transcriptHash })
  const epochSecret = Uint8Array.from(hkdf(sha256, joinerSecret, context, EPOCH_INFO, 32))
  const nextInitSecret = Uint8Array.from(hkdf(sha256, epochSecret, context, INIT_INFO, 32))
  const applicationSecret = Uint8Array.from(hkdf(sha256, epochSecret, context, APP_INFO, 32))
  const confirmationKey = Uint8Array.from(hkdf(sha256, epochSecret, context, CONFIRM_INFO, 32))
  return { nextInitSecret, epochSecret, applicationSecret, confirmationKey }
}

/** Construct a group- and epoch-bound ML-KEM-768 leaf key rotation proposal (for PCS). */
export function createMlsUpdateProposal(params: {
  readonly groupId: string
  readonly nextEpoch: number
  readonly leafIndex: number
  readonly identityKey: Uint8Array
  readonly signingSeed: Uint8Array
  readonly credential: string
  readonly newKemSeed?: Uint8Array
}): { readonly proposal: Extract<MlsProposal, { readonly kind: 'update' }>; readonly newKemSeed: Uint8Array } {
  const kemPair = params.newKemSeed
    ? { publicKey: mlkemPublicKeyFromSeed(params.newKemSeed), secretKey: params.newKemSeed }
    : generateMlKemKeyPair()
  const updatedLeaf = createMlsLeafNode({
    leafIndex: params.leafIndex,
    identityKey: params.identityKey,
    signingSeed: params.signingSeed,
    encryptionKey: kemPair.publicKey,
    credential: params.credential,
  })
  const boundPayload = encodeKernelCbor({
    suite: PQ_MLS_CIPHERSUITE,
    groupId: params.groupId,
    epoch: params.nextEpoch,
    leafIndex: params.leafIndex,
    newEncryptionKey: kemPair.publicKey,
  })
  const signature = signMLDSA65Sync(params.signingSeed, concatBytes(UPDATE_SIGN_DOMAIN, boundPayload))
  return {
    proposal: {
      kind: 'update',
      leafIndex: params.leafIndex,
      newEncryptionKey: kemPair.publicKey,
      leafSignature: updatedLeaf.signature,
      signature,
    },
    newKemSeed: kemPair.secretKey,
  }
}

/** Create epoch 0 of a PQ-MLS group (uses CSPRNG outside deterministic verification). */
export function createPqMlsGroup(params: {
  readonly groupId: string
  readonly creatorIdentityKey: Uint8Array
  readonly creatorSigningSeed: Uint8Array
  readonly creatorCredential: string
  readonly kemSeed?: Uint8Array
  readonly initialEntropy?: Uint8Array
}): {
  readonly state: MlsGroupState
  readonly kemSeed: Uint8Array
} {
  const kemPair = generateMlKemKeyPair(params.kemSeed)
  const leaf = createMlsLeafNode({
    leafIndex: 0,
    identityKey: params.creatorIdentityKey,
    signingSeed: params.creatorSigningSeed,
    encryptionKey: kemPair.publicKey,
    credential: params.creatorCredential,
  })
  const leaves: Array<MlsLeafNode | null> = [leaf]
  const treeHash = computeRatchetTreeHash(leaves)
  const transcriptHash = bytesToHex(
    sha256Sync(encodeKernelCbor({ suite: PQ_MLS_CIPHERSUITE, groupId: params.groupId, epoch: 0, treeHash })),
  )
  const seed = params.initialEntropy ?? globalThis.crypto.getRandomValues(new Uint8Array(32))
  const secrets = deriveEpochSecrets(params.groupId, 0, new Uint8Array(32), seed, transcriptHash)
  return {
    state: {
      suite: PQ_MLS_CIPHERSUITE,
      groupId: params.groupId,
      epoch: 0,
      tree: { leaves, treeHash },
      initSecret: secrets.nextInitSecret,
      epochSecret: secrets.epochSecret,
      applicationSecret: secrets.applicationSecret,
      confirmationKey: secrets.confirmationKey,
      transcriptHash,
    },
    kemSeed: kemPair.secretKey,
  }
}

function applyProposalsToTree(
  leaves: ReadonlyArray<MlsLeafNode | null>,
  proposals: readonly MlsProposal[],
  context?: { readonly groupId: string; readonly epoch: number },
): Array<MlsLeafNode | null> {
  const next = [...leaves]
  for (const proposal of proposals) {
    if (proposal.kind === 'add') {
      if (!verifyMlsLeafNode(proposal.leaf)) {
        throw new Error('PQ_MLS_INVALID_ADD_LEAF')
      }
      const idx = proposal.leaf.leafIndex
      if (idx < next.length) {
        if (next[idx] !== null) throw new Error('PQ_MLS_LEAF_SLOT_OCCUPIED')
        next[idx] = proposal.leaf
      } else if (idx === next.length) {
        next.push(proposal.leaf)
      } else {
        throw new Error('PQ_MLS_LEAF_INDEX_OUT_OF_BOUNDS')
      }
    } else if (proposal.kind === 'remove') {
      if (proposal.removedLeafIndex < 0 || proposal.removedLeafIndex >= next.length || next[proposal.removedLeafIndex] === null) {
        throw new Error('PQ_MLS_REMOVE_MISSING_LEAF')
      }
      next[proposal.removedLeafIndex] = null
    } else if (proposal.kind === 'update') {
      const existing = next[proposal.leafIndex]
      if (!existing) throw new Error('PQ_MLS_UPDATE_MISSING_LEAF')
      assertPqLeafKeys(existing.identityKey, proposal.newEncryptionKey)
      // Bind update signature to groupId & epoch to prevent cross-epoch/cross-group downgrade replay.
      const boundPayload = encodeKernelCbor({
        suite: PQ_MLS_CIPHERSUITE,
        groupId: context?.groupId ?? '',
        epoch: context?.epoch ?? 0,
        leafIndex: proposal.leafIndex,
        newEncryptionKey: proposal.newEncryptionKey,
      })
      if (!verifyMLDSA65Sync(existing.identityKey, concatBytes(UPDATE_SIGN_DOMAIN, boundPayload), proposal.signature)) {
        throw new Error('PQ_MLS_UPDATE_BAD_SIGNATURE')
      }
      const updatedLeaf: MlsLeafNode = {
        ...existing,
        encryptionKey: proposal.newEncryptionKey,
        signature: proposal.leafSignature,
      }
      if (!verifyMlsLeafNode(updatedLeaf)) {
        throw new Error('PQ_MLS_UPDATE_BAD_LEAF_SIGNATURE')
      }
      next[proposal.leafIndex] = updatedLeaf
    }
  }
  return next
}

function commitSigningBytes(commit: Omit<MlsCommit, 'signature'>): Uint8Array {
  return concatBytes(
    COMMIT_SIGN_DOMAIN,
    encodeKernelCbor({
      v: commit.v,
      suite: commit.suite,
      groupId: commit.groupId,
      epoch: commit.epoch,
      prevTreeHash: commit.prevTreeHash,
      nextTreeHash: commit.nextTreeHash,
      senderLeafIndex: commit.senderLeafIndex,
      senderIdentityKey: commit.senderIdentityKey,
      externalCommitAuth: commit.externalCommitAuth ?? null,
      proposals: commit.proposals,
      encryptedPathSecrets: commit.encryptedPathSecrets,
      ...(commit.welcomes !== undefined ? { welcomes: commit.welcomes } : {}),
      confirmationTag: commit.confirmationTag,
    }),
  )
}

/**
 * Author an ordered PQ-MLS Commit (or External Commit for long-offline rejoin via keyring/recovery).
 * Seals the fresh epoch commit secret to every remaining active leaf via pure ML-KEM-768 HPKE.
 */
export async function createPqMlsCommit(params: {
  readonly state: MlsGroupState | MlsPublicGroupState
  readonly senderLeafIndex: number | null
  readonly senderIdentityKey: Uint8Array
  readonly senderSigningSeed: Uint8Array
  readonly proposals: readonly MlsProposal[]
  readonly externalCommitAuth?: { readonly credentialKind: 'keyring' | 'recovery' | 'invite'; readonly proofHash: string }
  readonly commitSecret?: Uint8Array
}): Promise<{ readonly commit: MlsCommit; readonly nextState: MlsGroupState }> {
  if (params.senderLeafIndex === null && params.externalCommitAuth === undefined) {
    throw new Error('PQ_MLS_EXTERNAL_COMMIT_REQUIRES_AUTH')
  }
  if (params.senderLeafIndex !== null) {
    const senderLeaf = params.state.tree.leaves[params.senderLeafIndex]
    if (!senderLeaf || !equalBytes(senderLeaf.identityKey, params.senderIdentityKey)) {
      throw new Error('PQ_MLS_SENDER_NOT_IN_TREE')
    }
  }
  const nextEpoch = params.state.epoch + 1
  const nextLeaves = applyProposalsToTree(params.state.tree.leaves, params.proposals, {
    groupId: params.state.groupId,
    epoch: nextEpoch,
  })
  const nextTreeHash = computeRatchetTreeHash(nextLeaves)
  const commitSecret = params.commitSecret ?? globalThis.crypto.getRandomValues(new Uint8Array(32))
  const aad = encodeKernelCbor({
    suite: PQ_MLS_CIPHERSUITE,
    groupId: params.state.groupId,
    epoch: nextEpoch,
    nextTreeHash,
  })
  const sealTasks: Promise<MlsEncryptedPathSecret>[] = []
  for (let i = 0; i < nextLeaves.length; i++) {
    const leaf = nextLeaves[i]
    if (!leaf) continue
    sealTasks.push(
      mlkemSealBase(leaf.encryptionKey, commitSecret, PATH_SECRET_INFO, aad).then(sealed => ({
        recipientLeafIndex: i,
        encapsulatedKey: sealed.encapsulatedKey,
        ciphertext: sealed.ciphertext,
      })),
    )
  }
  const encryptedPathSecrets: MlsEncryptedPathSecret[] = await Promise.all(sealTasks)
  const nextTranscriptHash = bytesToHex(
    sha256Sync(
      encodeKernelCbor({
        prevTranscriptHash: params.state.transcriptHash,
        epoch: nextEpoch,
        nextTreeHash,
        senderLeafIndex: params.senderLeafIndex,
        senderIdentityKey: params.senderIdentityKey,
        externalCommitAuth: params.externalCommitAuth ?? null,
        proposals: params.proposals,
        encryptedPathSecrets,
      }),
    ),
  )
  const baseInitSecret =
    params.senderLeafIndex === null
      ? new Uint8Array(32)
      : 'initSecret' in params.state
        ? params.state.initSecret
        : new Uint8Array(32)
  const secrets = deriveEpochSecrets(params.state.groupId, nextEpoch, baseInitSecret, commitSecret, nextTranscriptHash)
  const addedIndices = new Set<number>()
  for (const p of params.proposals) {
    if (p.kind === 'add') addedIndices.add(p.leaf.leafIndex)
  }
  const welcomeTasks: Promise<MlsEncryptedPathSecret>[] = []
  for (const idx of [...addedIndices].sort((a, b) => a - b)) {
    const leaf = nextLeaves[idx]
    if (!leaf) continue
    welcomeTasks.push(
      mlkemSealBase(leaf.encryptionKey, secrets.joinerSecret, WELCOME_SECRET_INFO, aad).then(sealed => ({
        recipientLeafIndex: idx,
        encapsulatedKey: sealed.encapsulatedKey,
        ciphertext: sealed.ciphertext,
      })),
    )
  }
  const welcomes = welcomeTasks.length > 0 ? await Promise.all(welcomeTasks) : undefined
  const confirmationTag = hmacSha256Sync(secrets.confirmationKey, utf8(nextTranscriptHash))
  const unsigned: Omit<MlsCommit, 'signature'> = {
    v: 1,
    suite: PQ_MLS_CIPHERSUITE,
    groupId: params.state.groupId,
    epoch: nextEpoch,
    prevTreeHash: params.state.tree.treeHash,
    nextTreeHash,
    senderLeafIndex: params.senderLeafIndex,
    senderIdentityKey: params.senderIdentityKey,
    ...(params.externalCommitAuth !== undefined ? { externalCommitAuth: params.externalCommitAuth } : {}),
    proposals: params.proposals,
    encryptedPathSecrets,
    ...(welcomes !== undefined ? { welcomes } : {}),
    confirmationTag,
  }
  const signature = signMLDSA65Sync(params.senderSigningSeed, commitSigningBytes(unsigned))
  const commit: MlsCommit = { ...unsigned, signature }
  return {
    commit,
    nextState: {
      suite: PQ_MLS_CIPHERSUITE,
      groupId: params.state.groupId,
      epoch: nextEpoch,
      tree: { leaves: nextLeaves, treeHash: nextTreeHash },
      initSecret: secrets.nextInitSecret,
      epochSecret: secrets.epochSecret,
      applicationSecret: secrets.applicationSecret,
      confirmationKey: secrets.confirmationKey,
      transcriptHash: nextTranscriptHash,
    },
  }
}

/**
 * Pure deterministic, zero-RNG, zero-clock PQ-MLS Commit verifier (§3.5, §5.5).
 * Runs identically in blind verifiers, WASM modules, and group members to validate
 * tree transitions, ML-DSA-65 signatures, external-commit authorization, and post-removal exclusion!
 */
export function verifyMlsCommitDeterministic(
  publicState: MlsPublicGroupState,
  commit: MlsCommit,
  options?: {
    readonly excludedIdentityKeys?: ReadonlySet<string>
    readonly authorizeExternalCommit?: (commit: MlsCommit) => boolean
  },
): { readonly ok: true; readonly nextPublicState: MlsPublicGroupState } | { readonly ok: false; readonly reason: string } {
  try {
    if (commit.v !== 1 || commit.suite !== PQ_MLS_CIPHERSUITE) {
      return { ok: false, reason: 'PQ_MLS_UNSUPPORTED_SUITE' }
    }
    if (commit.groupId !== publicState.groupId) {
      return { ok: false, reason: 'PQ_MLS_GROUP_MISMATCH' }
    }
    if (commit.epoch !== publicState.epoch + 1) {
      return { ok: false, reason: 'PQ_MLS_EPOCH_MISMATCH' }
    }
    if (commit.prevTreeHash !== publicState.tree.treeHash) {
      return { ok: false, reason: 'PQ_MLS_PREV_TREE_MISMATCH' }
    }
    if (commit.senderIdentityKey.length !== MLDSA65_PUBLIC_KEY_BYTES || commit.signature.length !== MLDSA65_SIGNATURE_BYTES) {
      return { ok: false, reason: 'PQ_MLS_INVALID_PQ_SIGNATURE_ENCODING' }
    }
    if (commit.senderLeafIndex === null) {
      if (commit.externalCommitAuth === undefined) {
        return { ok: false, reason: 'PQ_MLS_EXTERNAL_COMMIT_UNAUTHORIZED' }
      }
      // Fail closed: External Commits require an explicit authorization policy callback!
      if (!options?.authorizeExternalCommit) {
        return { ok: false, reason: 'PQ_MLS_EXTERNAL_COMMIT_POLICY_REQUIRED' }
      }
      if (!options.authorizeExternalCommit(commit)) {
        return { ok: false, reason: 'PQ_MLS_EXTERNAL_COMMIT_REJECTED_BY_POLICY' }
      }
    } else {
      const senderLeaf = publicState.tree.leaves[commit.senderLeafIndex]
      if (!senderLeaf || !equalBytes(senderLeaf.identityKey, commit.senderIdentityKey)) {
        return { ok: false, reason: 'PQ_MLS_UNKNOWN_SENDER_LEAF' }
      }
    }
    const { signature, ...unsigned } = commit
    if (!verifyMLDSA65Sync(commit.senderIdentityKey, commitSigningBytes(unsigned), signature)) {
      return { ok: false, reason: 'PQ_MLS_INVALID_COMMIT_SIGNATURE' }
    }
    const nextLeaves = applyProposalsToTree(publicState.tree.leaves, commit.proposals, {
      groupId: publicState.groupId,
      epoch: commit.epoch,
    })
    const computedTreeHash = computeRatchetTreeHash(nextLeaves)
    if (computedTreeHash !== commit.nextTreeHash) {
      return { ok: false, reason: 'PQ_MLS_TREE_HASH_MISMATCH' }
    }
    // Verify encrypted path secrets cover ONLY active non-excluded leaves (zero duplicates, zero removed members!).
    const excluded = options?.excludedIdentityKeys
    const checkExcluded = excluded !== undefined && excluded.size > 0
    if (checkExcluded && excluded.has(bytesToHex(commit.senderIdentityKey))) {
      return { ok: false, reason: 'PQ_MLS_EXCLUDED_SENDER_FORBIDDEN' }
    }
    const activeLeafIndices = new Set<number>()
    for (let i = 0; i < nextLeaves.length; i++) {
      const leaf = nextLeaves[i]
      if (!leaf) continue
      if (checkExcluded && excluded.has(bytesToHex(leaf.identityKey))) {
        return { ok: false, reason: 'PQ_MLS_EXCLUDED_MEMBER_STILL_IN_TREE' }
      }
      activeLeafIndices.add(i)
    }
    const coveredIndices = new Set<number>()
    for (const secret of commit.encryptedPathSecrets) {
      if (!activeLeafIndices.has(secret.recipientLeafIndex)) {
        return { ok: false, reason: 'PQ_MLS_PATH_SECRET_FOR_REMOVED_OR_UNKNOWN_LEAF' }
      }
      if (coveredIndices.has(secret.recipientLeafIndex)) {
        return { ok: false, reason: 'PQ_MLS_DUPLICATE_PATH_SECRET' }
      }
      coveredIndices.add(secret.recipientLeafIndex)
    }
    if (coveredIndices.size !== activeLeafIndices.size) {
      return { ok: false, reason: 'PQ_MLS_INCOMPLETE_PATH_SECRETS' }
    }
    const nextTranscriptHash = bytesToHex(
      sha256Sync(
        encodeKernelCbor({
          prevTranscriptHash: publicState.transcriptHash,
          epoch: commit.epoch,
          nextTreeHash: commit.nextTreeHash,
          senderLeafIndex: commit.senderLeafIndex,
          senderIdentityKey: commit.senderIdentityKey,
          externalCommitAuth: commit.externalCommitAuth ?? null,
          proposals: commit.proposals,
          encryptedPathSecrets: commit.encryptedPathSecrets,
        }),
      ),
    )
    return {
      ok: true,
      nextPublicState: {
        suite: PQ_MLS_CIPHERSUITE,
        groupId: publicState.groupId,
        epoch: commit.epoch,
        tree: { leaves: nextLeaves, treeHash: computedTreeHash },
        transcriptHash: nextTranscriptHash,
      },
    }
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : 'PQ_MLS_VERIFY_ERROR' }
  }
}

/** Member processes a verified PQ-MLS Commit using their own ML-KEM-768 64-byte seed. */
export async function processPqMlsCommit(params: {
  readonly state: MlsGroupState
  readonly commit: MlsCommit
  readonly myLeafIndex: number
  readonly myKemSeed: Uint8Array
  readonly excludedIdentityKeys?: ReadonlySet<string>
  readonly authorizeExternalCommit?: (commit: MlsCommit) => boolean
}): Promise<MlsGroupState> {
  const verified = verifyMlsCommitDeterministic(params.state, params.commit, {
    ...(params.excludedIdentityKeys !== undefined ? { excludedIdentityKeys: params.excludedIdentityKeys } : {}),
    ...(params.authorizeExternalCommit !== undefined ? { authorizeExternalCommit: params.authorizeExternalCommit } : {}),
  })
  if (!verified.ok) throw new Error(verified.reason)
  const myBox = params.commit.encryptedPathSecrets.find(entry => entry.recipientLeafIndex === params.myLeafIndex)
  if (!myBox) throw new Error('PQ_MLS_MEMBER_REMOVED_OR_MISSING_BOX')
  const myLeaf = verified.nextPublicState.tree.leaves[params.myLeafIndex]
  const myPub = mlkemPublicKeyFromSeed(params.myKemSeed)
  if (!myLeaf || !equalBytes(myLeaf.encryptionKey, myPub)) {
    throw new Error('PQ_MLS_KEM_KEY_MISMATCH')
  }
  const aad = encodeKernelCbor({
    suite: PQ_MLS_CIPHERSUITE,
    groupId: params.state.groupId,
    epoch: params.commit.epoch,
    nextTreeHash: params.commit.nextTreeHash,
  })
  const commitSecret = await mlkemOpenBase(
    params.myKemSeed,
    myBox.encapsulatedKey,
    myBox.ciphertext,
    PATH_SECRET_INFO,
    aad,
  )
  const baseInitSecret = params.commit.senderLeafIndex === null ? new Uint8Array(32) : params.state.initSecret
  const secrets = deriveEpochSecrets(
    params.state.groupId,
    params.commit.epoch,
    baseInitSecret,
    commitSecret,
    verified.nextPublicState.transcriptHash,
  )
  const expectedTag = hmacSha256Sync(secrets.confirmationKey, utf8(verified.nextPublicState.transcriptHash))
  if (!equalBytes(expectedTag, params.commit.confirmationTag)) {
    throw new Error('PQ_MLS_CONFIRMATION_TAG_MISMATCH')
  }
  return {
    ...verified.nextPublicState,
    initSecret: secrets.nextInitSecret,
    epochSecret: secrets.epochSecret,
    applicationSecret: secrets.applicationSecret,
    confirmationKey: secrets.confirmationKey,
  }
}

/** Newly added member joins a PQ-MLS group from public pre-commit state + Commit Welcome box (no prior `initSecret` needed). */
export async function joinPqMlsGroupFromWelcome(params: {
  readonly preCommitPublicState: MlsPublicGroupState
  readonly commit: MlsCommit
  readonly myLeafIndex: number
  readonly myKemSeed: Uint8Array
  readonly excludedIdentityKeys?: ReadonlySet<string>
  readonly authorizeExternalCommit?: (commit: MlsCommit) => boolean
}): Promise<MlsGroupState> {
  const verified = verifyMlsCommitDeterministic(params.preCommitPublicState, params.commit, {
    ...(params.excludedIdentityKeys !== undefined ? { excludedIdentityKeys: params.excludedIdentityKeys } : {}),
    ...(params.authorizeExternalCommit !== undefined ? { authorizeExternalCommit: params.authorizeExternalCommit } : {}),
  })
  if (!verified.ok) throw new Error(verified.reason)
  const welcomeBox = params.commit.welcomes?.find(entry => entry.recipientLeafIndex === params.myLeafIndex)
  if (!welcomeBox) throw new Error('PQ_MLS_WELCOME_MISSING_FOR_LEAF')
  const myLeaf = verified.nextPublicState.tree.leaves[params.myLeafIndex]
  const myPub = mlkemPublicKeyFromSeed(params.myKemSeed)
  if (!myLeaf || !equalBytes(myLeaf.encryptionKey, myPub)) {
    throw new Error('PQ_MLS_KEM_KEY_MISMATCH')
  }
  const aad = encodeKernelCbor({
    suite: PQ_MLS_CIPHERSUITE,
    groupId: params.preCommitPublicState.groupId,
    epoch: params.commit.epoch,
    nextTreeHash: params.commit.nextTreeHash,
  })
  const joinerSecret = await mlkemOpenBase(
    params.myKemSeed,
    welcomeBox.encapsulatedKey,
    welcomeBox.ciphertext,
    WELCOME_SECRET_INFO,
    aad,
  )
  const secrets = deriveEpochSecretsFromJoiner(
    params.preCommitPublicState.groupId,
    params.commit.epoch,
    joinerSecret,
    verified.nextPublicState.transcriptHash,
  )
  const expectedTag = hmacSha256Sync(secrets.confirmationKey, utf8(verified.nextPublicState.transcriptHash))
  if (!equalBytes(expectedTag, params.commit.confirmationTag)) {
    throw new Error('PQ_MLS_CONFIRMATION_TAG_MISMATCH')
  }
  return {
    ...verified.nextPublicState,
    initSecret: secrets.nextInitSecret,
    epochSecret: secrets.epochSecret,
    applicationSecret: secrets.applicationSecret,
    confirmationKey: secrets.confirmationKey,
  }
}
