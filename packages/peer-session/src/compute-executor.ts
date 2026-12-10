import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession, type LogApplicationStatus, type OpenLogApplicationOptions } from './log-application.js'
import type { DerivationEvidence } from './log-session.js'

/** Provision these locally. A log command never selects an endpoint or signing identity. */
export type ComputeTarget = Pick<OpenLogApplicationOptions, 'genesis' | 'identity' | 'host'> &
  Partial<Pick<OpenLogApplicationOptions, 'store' | 'resolveService'>>

export interface ComputeExecutorOptions {
  /** One worker slot per public log. Each principal needs permission to publish claims. */
  readonly targets: readonly ComputeTarget[]
  /** Use zero for a bounded batch driven by sync(). Otherwise prefer host push with polling fallback. */
  readonly syncIntervalMs?: number
  /** Bypass local jets and pure memo hits for canonical execution. */
  readonly auditMode?: boolean
  readonly jetRegistry?: OpenLogApplicationOptions['jetRegistry']
  readonly checkpointTrust?: 'admins' | 'none'
}

export interface ComputeStatus {
  readonly logId: string
  readonly signer: string
  readonly status: LogApplicationStatus
  readonly evidence: readonly DerivationEvidence[]
  readonly jets: ReturnType<LogApplicationSession['jetDiagnostics']>
}

export interface ComputeExecutor {
  /** Catch up all independent logs concurrently. Inspect each status for blocked work or refusals. */
  sync(): Promise<readonly ComputeStatus[]>
  status(): readonly ComputeStatus[]
  close(): Promise<void>
}

/**
 * Follow deferred execution as an ordinary participant. Each slot executes the settled
 * fold and lets the session publish ML-DSA-65 claims with their actual input and read
 * roots. No worker ever signs a supplied result. A single log stays in fold order.
 */
export async function createComputeExecutor(options: ComputeExecutorOptions): Promise<ComputeExecutor> {
  const { targets, syncIntervalMs = 2000, auditMode = false, checkpointTrust = 'admins', jetRegistry } = options
  if (!Number.isSafeInteger(syncIntervalMs) || syncIntervalMs < 0 || syncIntervalMs > 2_147_483_647) {
    throw new Error('COMPUTE_INVALID_INTERVAL')
  }
  const logs = new Set<string>()
  if (!targets.length) throw new Error('COMPUTE_EMPTY_POOL')
  for (const { genesis } of targets) {
    if (logs.has(genesis.logId)) throw new Error('COMPUTE_DUPLICATE_LOG')
    // Derivation claims and referenced outputs currently use the public CAS.
    if (genesis.domains.some(domain => domain.label !== 'public')) throw new Error('COMPUTE_PRIVATE_DOMAIN_UNSUPPORTED')
    logs.add(genesis.logId)
  }
  const opened = await Promise.allSettled(targets.map(({ genesis, identity, host, store, resolveService }) =>
    LogApplicationSession.open({
      genesis, identity, host, store: store ?? new MemoryBytesStore(),
      ...(resolveService === undefined ? {} : { resolveService }),
      ...(jetRegistry === undefined ? {} : { jetRegistry }),
      auditMode, syncIntervalMs, prefetch: false,
      checkpoints: { trust: checkpointTrust, publishEvery: 0 },
      derive: { policy: { mode: 'execute' }, attest: 'deferred' },
    })))
  const slots = opened.flatMap(result => result.status === 'fulfilled' ? [result.value] : [])
  const failure = opened.find(result => result.status === 'rejected')
  if (failure !== undefined) {
    await Promise.allSettled(slots.map(app => app.close()))
    throw failure.reason
  }
  let closing: Promise<void> | undefined
  const status = (): readonly ComputeStatus[] => slots.map(app => ({
    logId: app.logId, signer: app.publicKeyHex, status: app.status,
    evidence: app.session.derivationEvidence, jets: app.jetDiagnostics(),
  }))
  return {
    status,
    async sync() {
      if (closing !== undefined) throw new Error('COMPUTE_CLOSED')
      await Promise.all(slots.map(app => app.sync()))
      return status()
    },
    close() {
      return closing ??= Promise.all(slots.map(app => app.close())).then(() => undefined)
    },
  }
}
