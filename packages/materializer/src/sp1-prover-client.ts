/**
 * Live TypeScript HTTP/HTTPS client for a warm `wasi-sp1-prover serve [--gpu] [--aggregator <elf>] [--compiler <elf>] [--quantum <elf>] [--max-queue-depth <N>] [--bearer-token <token>] [--tls-cert <cert.pem> --tls-key <key.pem> [--tls-client-ca <ca.pem>]]` worker.
 *
 * Supports both `http://` and `https://` (TLS and mTLS) worker endpoints:
 * - `GET /health`
 * - `GET /metrics` (open JSON telemetry)
 * - `POST /vk` (stamp + cached SP1 VK derivation)
 * - `POST /prove` (single or recursive `--deferred` `chronolog_proc.zk_verify` proving)
 * - `POST /prove-batch` (recursive N-to-1 `wasi-sp1-aggregator` batch folding)
 * - `POST /prove-chain` (recursive multi-quantum `wasi-sp1-aggregator` chain folding)
 * - `POST /prove-compile` (proof-carrying Mode B compilation via `wasi-sp1-compiler`)
 * - `POST /prove-quantum-step` (bounded Merkle-paged continuation quantum via `wasi-sp1-quantum`)
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import type { ContentAddressedStore } from '@chronolog/records'
import {
  parseWasiProcessBatchJournal,
  parseWasiProcessChainJournal,
  parseWasiProcessJournal,
  parseWasiSp1CompileJournal,
  putWasiProcessBatchProof,
  putWasiProcessProof,
  type WasiProcessBatchProof,
  type WasiProcessProof,
  type WasiProcessProofInput,
  type WasiProcessRun,
  type WasiProcessSp1Build,
} from './wasi-process-proof.js'

export interface Sp1ProverHealth {
  readonly ok: boolean
  readonly baseHost: string
  readonly hasAggregator?: boolean
  readonly hasCompiler?: boolean
  readonly hasQuantum?: boolean
  readonly maxQueueDepth?: number
  readonly tls?: boolean
  readonly mtls?: boolean
}

export interface Sp1ProverMetrics {
  readonly requestsTotal: number
  readonly requestsInFlight: number
  readonly requestsRejected503: number
  readonly requestsCancelled: number
  readonly proveCount: number
  readonly proveMsTotal: number
  readonly vkCacheEntries: number
  readonly maxQueueDepth: number
  readonly uptimeSecs: number
}

export interface Sp1ProverVkResponse {
  readonly vkHash: string
  readonly stampedElfSha256: string
  readonly baseHost: string
  readonly modules: readonly string[]
  readonly compileMs: number
  readonly setupMs: number
}

export interface Sp1DeferredProofInput {
  readonly receiptHex: string
  readonly vkFullHex: string
}

export interface Sp1ProverProveResponse {
  readonly proof: {
    readonly profile: 'sp1-rv64-wasi/v1'
    readonly engine: 'aot'
    readonly image: string
    readonly compressed: boolean
    readonly sp1: WasiProcessSp1Build & { readonly stampedElfSha256?: string }
  }
  readonly vkHex: string
  readonly vkFullHex?: string
  readonly journal: string
  readonly receipt: Uint8Array
}

export interface Sp1BatchItemInput {
  readonly receiptHex: string
  readonly vkFullHex: string
  readonly journal: string
}

export interface Sp1ProverBatchResponse {
  readonly aggregatorVk: string
  readonly journal: string
  readonly receipt: Uint8Array
}

export interface Sp1ProverCompileResponse {
  readonly compilerVk: string
  readonly journal: string
  readonly receipt: Uint8Array
  readonly stampedElfSha256: string
  readonly vkHash: string
}

export interface Sp1QuantumStepRequest {
  readonly maxMemoryBytes: number
  readonly stepIndex: number
  readonly maxStepFuel: number
  readonly moduleBase64: string
  readonly prevRamBase64?: string
  readonly prevCheckpointBase64?: string
  readonly stdinBase64?: string
}

export interface Sp1QuantumStepResponse {
  readonly quantumVk: string
  readonly vkFullHex: string
  readonly journal: string
  readonly receipt: Uint8Array
  readonly nextRamBase64: string
  readonly nextCheckpointBase64: string
  readonly halted: boolean
  readonly fuelUsed: number
}

export interface Sp1ProverClientOptions {
  /**
   * Custom `fetch` implementation (defaults to global `fetch`).
   *
   * When connecting to an `https://` worker with a private/self-signed CA or mutual TLS (`--tls-client-ca`),
   * Node.js callers can inject a `fetch` bound to a custom `undici` `Agent` dispatcher:
   *
   * ```ts
   * import { Agent, fetch as undiciFetch } from 'undici'
   *
   * const dispatcher = new Agent({
   *   connect: {
   *     ca: caPem,       // private/self-signed server CA
   *     cert: clientPem, // optional client certificate for mTLS
   *     key: clientKey,  // optional client private key for mTLS
   *   },
   * })
   * const client = createSp1ProverClient('https://prover.internal:7199', {
   *   fetch: (input, init) => undiciFetch(input as any, { ...(init as any), dispatcher }) as unknown as Promise<Response>,
   * })
   * ```
   */
  readonly fetch?: typeof fetch
  /** Request timeout in milliseconds (default `600_000` for GPU/CPU proving). */
  readonly timeoutMs?: number
  /** Optional bearer token sent as `Authorization: Bearer <token>` on `POST` requests. */
  readonly bearerToken?: string
}

export interface Sp1ProverClient {
  readonly baseUrl: string
  health(): Promise<Sp1ProverHealth>
  metrics(): Promise<Sp1ProverMetrics>
  vk(input: WasiProcessProofInput): Promise<Sp1ProverVkResponse>
  prove(input: WasiProcessProofInput, options?: { readonly deferred?: readonly Sp1DeferredProofInput[] }): Promise<Sp1ProverProveResponse>
  proveBatch(items: readonly Sp1BatchItemInput[]): Promise<Sp1ProverBatchResponse>
  proveChain(items: readonly Sp1BatchItemInput[]): Promise<Sp1ProverBatchResponse>
  proveCompile(input: WasiProcessProofInput): Promise<Sp1ProverCompileResponse>
  proveQuantumStep(req: Sp1QuantumStepRequest): Promise<Sp1QuantumStepResponse>
  /**
   * Prove a `runWasiProcessForProof` run against the warm worker, check that the proved journal
   * matches `run.journal` byte-for-byte, and store a ready-to-adopt `WasiProcessProof` in `cas`.
   */
  proveRun(
    cas: ContentAddressedStore,
    run: WasiProcessRun,
    options?: { readonly deferred?: readonly Sp1DeferredProofInput[] },
  ): Promise<{
    readonly certificate: WasiProcessProof
    readonly vkHex: string
    readonly vkFullHex?: string
    readonly receiptHex: string
    readonly sp1: WasiProcessSp1Build
  }>
  /**
   * Prove `N` (`1..=64`) runs on the warm worker, fold them into ONE recursive `WasiProcessBatchProof`
   * via `POST /prove-batch`, and store all blobs in `cas`.
   */
  proveRunsBatch(cas: ContentAddressedStore, runs: readonly WasiProcessRun[]): Promise<WasiProcessBatchProof>
}

async function requestJson<T>(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<T> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetchFn(url, { ...init, signal: controller.signal })
    const text = await res.text()
    let parsed: unknown
    try { parsed = JSON.parse(text) } catch {
      throw new Error(`SP1_PROVER_HTTP_${res.status}: ${text.slice(0, 200)}`)
    }
    if (!res.ok) {
      const msg = parsed !== null && typeof parsed === 'object' && 'error' in parsed ? String(parsed.error) : text.slice(0, 200)
      throw new Error(`SP1_PROVER_HTTP_${res.status}: ${msg}`)
    }
    return parsed as T
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Create an HTTP/HTTPS client for a warm `wasi-sp1-prover serve` worker.
 *
 * Accepts both `http://` and `https://` base URLs (trailing slashes are normalized).
 * For self-signed server CAs or mTLS client certificates in Node.js, pass a custom `options.fetch`
 * backed by an `undici` `Agent` dispatcher (see {@link Sp1ProverClientOptions.fetch}).
 */
export function createSp1ProverClient(baseUrl: string, options: Sp1ProverClientOptions = {}): Sp1ProverClient {
  const cleanUrl = baseUrl.trim().replace(/\/+$/u, '')
  const fetchFn = options.fetch ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? 600_000
  if (typeof fetchFn !== 'function') throw new Error('SP1_PROVER_FETCH_UNAVAILABLE')
  const postHeaders: Record<string, string> = {
    'content-type': 'application/json',
    ...(options.bearerToken !== undefined && options.bearerToken.length > 0
      ? { Authorization: `Bearer ${options.bearerToken}` }
      : {}),
  }

  const health = (): Promise<Sp1ProverHealth> =>
    requestJson<Sp1ProverHealth>(fetchFn, `${cleanUrl}/health`, { method: 'GET' }, Math.min(timeoutMs, 15_000))

  const metrics = (): Promise<Sp1ProverMetrics> =>
    requestJson<Sp1ProverMetrics>(fetchFn, `${cleanUrl}/metrics`, { method: 'GET' }, Math.min(timeoutMs, 15_000))

  const vk = (input: WasiProcessProofInput): Promise<Sp1ProverVkResponse> =>
    requestJson<Sp1ProverVkResponse>(
      fetchFn,
      `${cleanUrl}/vk`,
      { method: 'POST', headers: postHeaders, body: JSON.stringify(input) },
      timeoutMs,
    )

  const prove = async (
    input: WasiProcessProofInput,
    proveOptions?: { readonly deferred?: readonly Sp1DeferredProofInput[] },
  ): Promise<Sp1ProverProveResponse> => {
    const body = proveOptions?.deferred !== undefined && proveOptions.deferred.length > 0
      ? { input, deferred: proveOptions.deferred }
      : input
    const raw = await requestJson<{
      readonly proof: Sp1ProverProveResponse['proof']
      readonly vkHex: string
      readonly vkFullHex?: string
      readonly journal: string
      readonly receiptHex: string
    }>(
      fetchFn,
      `${cleanUrl}/prove`,
      { method: 'POST', headers: postHeaders, body: JSON.stringify(body) },
      timeoutMs,
    )
    parseWasiProcessJournal(raw.journal)
    return {
      proof: raw.proof,
      vkHex: raw.vkHex,
      ...(raw.vkFullHex === undefined ? {} : { vkFullHex: raw.vkFullHex }),
      journal: raw.journal,
      receipt: hexToBytes(raw.receiptHex),
    }
  }

  const proveBatch = async (items: readonly Sp1BatchItemInput[]): Promise<Sp1ProverBatchResponse> => {
    if (items.length === 0 || items.length > 64) throw new Error('WASI_PROCESS_BATCH_MISMATCH')
    const raw = await requestJson<{
      readonly aggregatorVk: string
      readonly journal: string
      readonly receiptHex: string
    }>(
      fetchFn,
      `${cleanUrl}/prove-batch`,
      { method: 'POST', headers: postHeaders, body: JSON.stringify({ items }) },
      timeoutMs,
    )
    parseWasiProcessBatchJournal(new TextEncoder().encode(raw.journal))
    return {
      aggregatorVk: raw.aggregatorVk,
      journal: raw.journal,
      receipt: hexToBytes(raw.receiptHex),
    }
  }

  const proveChain = async (items: readonly Sp1BatchItemInput[]): Promise<Sp1ProverBatchResponse> => {
    if (items.length === 0 || items.length > 64) throw new Error('WASI_PROCESS_CHAIN_MISMATCH')
    const raw = await requestJson<{
      readonly aggregatorVk: string
      readonly journal: string
      readonly receiptHex: string
    }>(
      fetchFn,
      `${cleanUrl}/prove-chain`,
      { method: 'POST', headers: postHeaders, body: JSON.stringify({ items }) },
      timeoutMs,
    )
    parseWasiProcessChainJournal(new TextEncoder().encode(raw.journal))
    return {
      aggregatorVk: raw.aggregatorVk,
      journal: raw.journal,
      receipt: hexToBytes(raw.receiptHex),
    }
  }

  const proveCompile = async (input: WasiProcessProofInput): Promise<Sp1ProverCompileResponse> => {
    const raw = await requestJson<{
      readonly compilerVk: string
      readonly journal: string
      readonly receiptHex: string
      readonly stampedElfSha256: string
      readonly vkHash: string
    }>(
      fetchFn,
      `${cleanUrl}/prove-compile`,
      { method: 'POST', headers: postHeaders, body: JSON.stringify({ input }) },
      timeoutMs,
    )
    parseWasiSp1CompileJournal(raw.journal)
    return {
      compilerVk: raw.compilerVk,
      journal: raw.journal,
      receipt: hexToBytes(raw.receiptHex),
      stampedElfSha256: raw.stampedElfSha256,
      vkHash: raw.vkHash,
    }
  }

  const proveQuantumStep = async (req: Sp1QuantumStepRequest): Promise<Sp1QuantumStepResponse> => {
    const raw = await requestJson<{
      readonly quantumVk: string
      readonly vkFullHex: string
      readonly journal: string
      readonly receiptHex: string
      readonly nextRamBase64: string
      readonly nextCheckpointBase64: string
      readonly halted: boolean
      readonly fuelUsed: number
    }>(
      fetchFn,
      `${cleanUrl}/prove-quantum-step`,
      { method: 'POST', headers: postHeaders, body: JSON.stringify(req) },
      timeoutMs,
    )
    return {
      quantumVk: raw.quantumVk,
      vkFullHex: raw.vkFullHex,
      journal: raw.journal,
      receipt: hexToBytes(raw.receiptHex),
      nextRamBase64: raw.nextRamBase64,
      nextCheckpointBase64: raw.nextCheckpointBase64,
      halted: raw.halted,
      fuelUsed: raw.fuelUsed,
    }
  }

  const proveRun = async (
    cas: ContentAddressedStore,
    run: WasiProcessRun,
    proveOptions?: { readonly deferred?: readonly Sp1DeferredProofInput[] },
  ) => {
    const proved = await prove(run.input, proveOptions)
    if (proved.journal !== run.journal) throw new Error('SP1_PROVER_JOURNAL_MISMATCH')
    const certificate = await putWasiProcessProof(cas, {
      profile: 'sp1-rv64-wasi/v1',
      engine: 'aot',
      image: proved.vkHex,
      sp1: proved.proof.sp1,
      receipt: proved.receipt,
      journal: proved.journal,
      executables: run.invocation.executables,
      output: run.output,
      reads: run.observed,
    })
    return {
      certificate,
      vkHex: proved.vkHex,
      ...(proved.vkFullHex === undefined ? {} : { vkFullHex: proved.vkFullHex }),
      receiptHex: bytesToHex(proved.receipt),
      sp1: proved.proof.sp1,
    }
  }

  const proveRunsBatch = async (cas: ContentAddressedStore, runs: readonly WasiProcessRun[]): Promise<WasiProcessBatchProof> => {
    const provedItems: {
      readonly run: WasiProcessRun
      readonly vkHex: string
      readonly vkFullHex: string
      readonly receiptHex: string
      readonly sp1: WasiProcessSp1Build
    }[] = []
    for (const run of runs) {
      const p = await prove(run.input)
      if (p.journal !== run.journal) throw new Error('SP1_PROVER_JOURNAL_MISMATCH')
      if (p.vkFullHex === undefined) throw new Error('SP1_PROVER_MISSING_VK_FULL')
      provedItems.push({
        run,
        vkHex: p.vkHex,
        vkFullHex: p.vkFullHex,
        receiptHex: bytesToHex(p.receipt),
        sp1: p.proof.sp1,
      })
    }
    const batch = await proveBatch(provedItems.map(p => ({
      receiptHex: p.receiptHex,
      vkFullHex: p.vkFullHex,
      journal: p.run.journal,
    })))
    return putWasiProcessBatchProof(cas, {
      receipt: batch.receipt,
      batchJournal: batch.journal,
      aggregatorVk: batch.aggregatorVk,
      entries: provedItems.map(p => ({
        engine: 'aot' as const,
        image: p.vkHex,
        journal: p.run.journal,
        executables: p.run.invocation.executables,
        output: p.run.output,
        reads: p.run.observed,
        sp1: p.sp1,
      })),
    })
  }

  return {
    baseUrl: cleanUrl,
    health,
    metrics,
    vk,
    prove,
    proveBatch,
    proveChain,
    proveCompile,
    proveQuantumStep,
    proveRun,
    proveRunsBatch,
  }
}
