import { bytesToHex } from '@chronolog/canonical'
import type { AdmissionEvidence, SigningIdentity } from '@chronolog/authority'
import type { QuickJsSandboxOptions } from '@chronolog/materializer'
import { decodeEncryptedEnvelope, encryptedEnvelopeDigest } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession, SessionCasNode } from './session.js'
import { standardModuleHashes } from './standard-modules.js'
import { importWrapPrivateKey, type PqWrapKeyPair, type WrapKeyPair } from './wrap-keys.js'

export interface HostedEncryptedEnvelopeExport {
  readonly digest: string
  readonly epoch: number
  readonly author: string
  readonly raw: Uint8Array
}

export interface HostedSealedCasItem {
  readonly hash: string
  readonly sealed: Uint8Array
}

export interface RunEphemeralHostedSessionOptions {
  readonly genesisBytes: Uint8Array
  readonly signer: SigningIdentity
  /**
   * The hosted identity's X25519 wrap key (PKCS#8 private bytes). With it the runner opens the
   * identity's `$keys` lockboxes itself (flat boxes and Key-Tagged TreeKEM paths, every group
   * and epoch addressed to it), so the host never unwraps epoch keys. The runner works on a copy
   * and zeroes it, and every key it opened, before returning.
   */
  readonly wrapKey?: WrapKeyPair
  /** The hosted identity's hybrid X-Wing wrap key, for lockboxes sealed under `hpke-xwing-aes256gcm`. */
  readonly pqWrapKey?: PqWrapKeyPair
  /** Default-group epoch keys the caller already holds (e.g. a creator's epoch-0 key); optional with `wrapKey`. */
  readonly epochKeys?: ReadonlyMap<number, Uint8Array>
  readonly publicOps: readonly Uint8Array[]
  readonly encryptedEnvelopes: readonly Uint8Array[]
  readonly publicCasNodes: readonly { readonly hash: string; readonly bytes: Uint8Array }[]
  readonly sealedPrivateCas?: readonly HostedSealedCasItem[]
  readonly evidence?: readonly AdmissionEvidence[]
  readonly materializedSnapshot?: Uint8Array
  readonly casMirrors?: readonly string[]
  readonly wasmModule?: QuickJsSandboxOptions['wasmModule']
  readonly sqliteWasmModule?: WebAssembly.Module
  readonly maxSnapshotBytes?: number
  readonly unsealPrivateCas?: (hash: string, sealed: Uint8Array) => Promise<Uint8Array | null>
  readonly sealPrivateCas?: (hash: string, plain: Uint8Array) => Promise<Uint8Array>
}

export interface EphemeralHostedSessionDelta {
  readonly newEnvelopes: readonly HostedEncryptedEnvelopeExport[]
  readonly newPublicOps: readonly Uint8Array[]
  readonly newPublicCasNodes: readonly { readonly hash: string; readonly bytes: Uint8Array }[]
  readonly newSealedPrivateCas: readonly HostedSealedCasItem[]
  readonly prunedPrivateCasHashes: readonly string[]
  readonly snapshot: Uint8Array | null
}

/**
 * Stateless, zero-plaintext-at-rest Chronolog session runner for Cloudflare Workers,
 * hosted MCP gateways, and serverless webhooks.
 *
 * Hydrates an ephemeral `MemoryBytesStore` `ApplicationSession` using the caller-supplied
 * RAM-only `signer` and its `wrapKey`/`pqWrapKey` (the session opens its own lockboxes; optional
 * pre-opened `epochKeys`), executes `work(session)`, exports only encrypted
 * delta envelopes, newly sealed private CAS nodes, pruned private CAS hashes, and an
 * opaque epoch-AEAD materialized snapshot, and zeroes/discards RAM keys in `finally`.
 *
 * The delta is tracked from the session's `onFacts` notifications during `work` (no re-export of
 * the whole log per request). `materializedSnapshot` must be a bundle this host produced itself
 * (a previous run's `delta.snapshot`): it is adopted without replaying the history it covers.
 */
export async function runEphemeralHostedSession<T>(
  options: RunEphemeralHostedSessionOptions,
  work: (session: ApplicationSession) => Promise<T>,
): Promise<{ readonly value: T; readonly delta: EphemeralHostedSessionDelta }> {
  const epochKeys = new Map<number, Uint8Array>()
  for (const [epoch, key] of options.epochKeys ?? []) epochKeys.set(epoch, key.slice())
  // RAM copies of the wrap secrets; zeroed in `finally` with everything else.
  const wrapPkcs8 = options.wrapKey?.privateKey.slice()
  const pqSecret = options.pqWrapKey?.secretKey.slice()

  const memStore = new MemoryBytesStore()
  let device: Awaited<ReturnType<typeof openApplicationDevice>>
  try {
    device = await openApplicationDevice({
      store: memStore,
      managedSigner: options.signer,
      ...(options.wrapKey === undefined || wrapPkcs8 === undefined ? {} : {
        managedWrapKey: { publicKey: options.wrapKey.publicKey, privateKey: await importWrapPrivateKey(wrapPkcs8) },
      }),
      ...(options.pqWrapKey === undefined || pqSecret === undefined ? {} : {
        managedPqWrapKey: { publicKey: options.pqWrapKey.publicKey, secretKey: pqSecret },
      }),
      create: true,
    })
  } catch (error) {
    wrapPkcs8?.fill(0); pqSecret?.fill(0)
    for (const key of epochKeys.values()) key.fill(0)
    throw error
  }
  // The device made its own copy of the PQ seed; the PKCS#8 bytes now live only in a non-extractable CryptoKey.
  wrapPkcs8?.fill(0); pqSecret?.fill(0)

  const hydratedPubHashes = new Set<string>(standardModuleHashes())
  for (const n of options.publicCasNodes) hydratedPubHashes.add(n.hash)
  const casNodes: SessionCasNode[] = options.publicCasNodes.map(n => ({
    hash: n.hash,
    bytes: n.bytes,
    partition: 'public',
  }))
  const hydratedPrivHashes = new Set<string>()
  if (options.sealedPrivateCas !== undefined && options.unsealPrivateCas !== undefined) {
    for (const item of options.sealedPrivateCas) {
      const opened = await options.unsealPrivateCas(item.hash, item.sealed)
      if (opened !== null) {
        casNodes.push({ hash: item.hash, bytes: opened, partition: 'private' })
        hydratedPrivHashes.add(item.hash)
      }
    }
  }

  const hydratedEnvDigests = new Set<string>()
  for (const raw of options.encryptedEnvelopes) {
    hydratedEnvDigests.add(bytesToHex(encryptedEnvelopeDigest(raw)))
  }

  const session = await createApplicationSession({
    device,
    genesis: options.genesisBytes,
    casNodes,
    epochKeys,
    ...(options.materializedSnapshot === undefined ? {} : { materializedSnapshot: options.materializedSnapshot }),
    ...(options.casMirrors === undefined ? {} : { casMirrors: options.casMirrors }),
    ...(options.wasmModule === undefined ? {} : { wasmModule: options.wasmModule }),
    ...(options.sqliteWasmModule === undefined ? {} : { sqliteWasmModule: options.sqliteWasmModule }),
  })

  const maxSnapshotBytes = options.maxSnapshotBytes ?? 1024 * 1024
  let value!: T
  const newEnvelopes: HostedEncryptedEnvelopeExport[] = []
  const newPublicOps: Uint8Array[] = []
  const newPublicCasNodes: { readonly hash: string; readonly bytes: Uint8Array }[] = []
  const newSealedPrivateCas: HostedSealedCasItem[] = []
  const prunedPrivateCasHashes: string[] = []
  let snapshot: Uint8Array | null = null

  // Facts the session learns after hydration (authored by `work`, rewrapped, or merged by it).
  const touched = { public: new Set<string>(), private: new Set<string>() }
  let stopTracking: (() => void) | undefined
  try {
    if (options.publicOps.length > 0 || options.encryptedEnvelopes.length > 0 || (options.evidence?.length ?? 0) > 0) {
      await session.mergeFacts({
        publicOps: [...options.publicOps],
        encryptedEnvelopes: [...options.encryptedEnvelopes],
        casNodes: [],
        retentions: [],
        evidence: [...(options.evidence ?? [])],
      })
    }
    stopTracking = session.onFacts(delta => {
      for (const item of delta.items) touched[item.scope].add(item.id)
    })
    value = await work(session)
    // Flush pending background materialization so SQLite pages and execution-state nodes appear in the CAS delta!
    const flushedView = await session.readView()
    flushedView.release()
    stopTracking()
    stopTracking = undefined

    const privateFacts = await session.exportFactsById('private', [...touched.private].filter(d => !hydratedEnvDigests.has(d)))
    for (const rawEnv of privateFacts.encryptedEnvelopes) {
      const digest = bytesToHex(encryptedEnvelopeDigest(rawEnv))
      const decoded = decodeEncryptedEnvelope(rawEnv)
      newEnvelopes.push({ digest, epoch: decoded.epoch, author: bytesToHex(decoded.author), raw: rawEnv })
      hydratedEnvDigests.add(digest)
    }
    // Ids in the public scope are op ids and evidence digests; hydrated public ops were merged
    // before tracking started, so every public op here is new.
    newPublicOps.push(...(await session.exportFactsById('public', [...touched.public])).publicOps)

    await session.cas.indexAll()
    for (const hash of session.cas.listKnownHashes('public')) {
      if (hydratedPubHashes.has(hash)) continue
      const bytes = await session.cas.getRaw(hash, 'public')
      if (bytes !== null) newPublicCasNodes.push({ hash, bytes })
      hydratedPubHashes.add(hash)
    }
    // Private CAS is diffed against what the session's CAS still holds (not against an export,
    // which omits private nodes for non-reader runners and would prune everything).
    const activePrivHashes = new Set(session.cas.listKnownHashes('private'))
    for (const hash of activePrivHashes) {
      if (hydratedPrivHashes.has(hash) || options.sealPrivateCas === undefined) continue
      const bytes = await session.cas.getRaw(hash, 'private')
      if (bytes === null) continue
      newSealedPrivateCas.push({ hash, sealed: await options.sealPrivateCas(hash, bytes) })
      hydratedPrivHashes.add(hash)
    }
    for (const oldHash of hydratedPrivHashes) {
      if (!activePrivHashes.has(oldHash)) prunedPrivateCasHashes.push(oldHash)
    }

    const exportedSnap = await session.exportMaterializedSnapshot()
    if (exportedSnap !== null && exportedSnap.byteLength <= maxSnapshotBytes) {
      snapshot = exportedSnap
    }
  } finally {
    stopTracking?.()
    // Zero every key the session opened or was given (key-group epoch keys, TreeKEM seeds) and
    // their persisted copies, close, then drop the rest of the RAM store (device wrap keys).
    try { await session.wipeSecrets({ purgeStore: true }) } catch { /* ignore */ }
    try { await session.close() } catch { /* ignore */ }
    device.pqWrapKey?.secretKey.fill(0)
    try {
      const keys: string[] = []
      for await (const entry of memStore.iterateEntries()) { entry.value.fill(0); keys.push(entry.key) }
      await memStore.deleteMany(keys)
    } catch { /* ignore */ }
    for (const key of epochKeys.values()) key.fill(0)
    epochKeys.clear()
  }

  return {
    value,
    delta: {
      newEnvelopes,
      newPublicOps,
      newPublicCasNodes,
      newSealedPrivateCas,
      prunedPrivateCasHashes,
      snapshot,
    },
  }
}
