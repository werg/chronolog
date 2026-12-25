/**
 * Live TypeScript HTTP client for a warm `wasi-sp1-prover serve [--gpu]` worker.
 *
 * Connects `tools/wasi-process-proof.ts` and application provers directly to an SP1 Hypercube
 * v6.10.0 worker with automatic VK caching, canonical journal verification, and CAS certificate
 * assembly (`putWasiProcessProof`).
 */
import { hexToBytes } from '@chronolog/canonical'
import type { ContentAddressedStore } from '@chronolog/records'
import {
  parseWasiProcessJournal,
  putWasiProcessProof,
  type WasiProcessProof,
  type WasiProcessProofInput,
  type WasiProcessRun,
  type WasiProcessSp1Build,
} from './wasi-process-proof.js'

export interface Sp1ProverHealth {
  readonly ok: boolean
  readonly baseHost: string
}

export interface Sp1ProverVkResponse {
  readonly vkHash: string
  readonly stampedElfSha256: string
  readonly baseHost: string
  readonly modules: readonly string[]
  readonly compileMs: number
  readonly setupMs: number
}

export interface Sp1ProverProveResponse {
  readonly proof: {
    readonly profile: 'sp1-rv64-wasi/v1'
    readonly engine: 'aot'
    readonly image: string
    readonly compressed: boolean
    readonly sp1: WasiProcessSp1Build
  }
  readonly vkHex: string
  readonly journal: string
  readonly receipt: Uint8Array
}

export interface Sp1ProverClientOptions {
  /** Custom `fetch` implementation (defaults to global `fetch`). */
  readonly fetch?: typeof fetch
  /** Request timeout in milliseconds (default `600_000` for GPU/CPU proving). */
  readonly timeoutMs?: number
}

export interface Sp1ProverClient {
  readonly baseUrl: string
  health(): Promise<Sp1ProverHealth>
  vk(input: WasiProcessProofInput): Promise<Sp1ProverVkResponse>
  prove(input: WasiProcessProofInput): Promise<Sp1ProverProveResponse>
  /**
   * Prove a `runWasiProcessForProof` run against the warm worker, check that the proved journal
   * matches `run.journal` byte-for-byte, and store a ready-to-adopt `WasiProcessProof` in `cas`.
   */
  proveRun(cas: ContentAddressedStore, run: WasiProcessRun): Promise<{
    readonly certificate: WasiProcessProof
    readonly vkHex: string
    readonly sp1: WasiProcessSp1Build
  }>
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

export function createSp1ProverClient(baseUrl: string, options: Sp1ProverClientOptions = {}): Sp1ProverClient {
  const cleanUrl = baseUrl.replace(/\/+$/u, '')
  const fetchFn = options.fetch ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? 600_000
  if (typeof fetchFn !== 'function') throw new Error('SP1_PROVER_FETCH_UNAVAILABLE')

  const health = (): Promise<Sp1ProverHealth> =>
    requestJson<Sp1ProverHealth>(fetchFn, `${cleanUrl}/health`, { method: 'GET' }, Math.min(timeoutMs, 15_000))

  const vk = (input: WasiProcessProofInput): Promise<Sp1ProverVkResponse> =>
    requestJson<Sp1ProverVkResponse>(
      fetchFn,
      `${cleanUrl}/vk`,
      { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) },
      timeoutMs,
    )

  const prove = async (input: WasiProcessProofInput): Promise<Sp1ProverProveResponse> => {
    const raw = await requestJson<{
      readonly proof: Sp1ProverProveResponse['proof']
      readonly vkHex: string
      readonly journal: string
      readonly receiptHex: string
    }>(
      fetchFn,
      `${cleanUrl}/prove`,
      { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) },
      timeoutMs,
    )
    parseWasiProcessJournal(raw.journal)
    return {
      proof: raw.proof,
      vkHex: raw.vkHex,
      journal: raw.journal,
      receipt: hexToBytes(raw.receiptHex),
    }
  }

  const proveRun = async (cas: ContentAddressedStore, run: WasiProcessRun) => {
    const proved = await prove(run.input)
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
    return { certificate, vkHex: proved.vkHex, sp1: proved.proof.sp1 }
  }

  return { baseUrl: cleanUrl, health, vk, prove, proveRun }
}
