/**
 * Attribution of ML-DSA-65 signatures and verifications to call sites, for `bench/checks`.
 *
 * `vitest.bench.config.ts` instruments both signing paths and the verification entry point of
 * `@chronolog/protocol/primitives` to call `globalThis.__chronologSigTrace`. Each event records:
 *  - the call site: the first frame outside the primitives (`packages/<pkg>/src/<file>.ts:<line>`),
 *  - the actor: `service` when the nearest frame in a known file is the log service, `client` for a
 *    member's session, application, signals or peer code (the in-process stand-ins for two machines),
 *  - for a verification, whether the memo answered it (`mldsa65.memo`) or it ran the arithmetic, and
 *    a digest of (key, signature, message) to find the same signature checked more than once.
 *
 * A signature a member and the service both verify is two verifications in a deployment (two
 * processes), even though this process's memo answers the second: `deployed` counts one per
 * (actor, signature). `redundant` counts requests for a signature the same actor already checked.
 */
import { perfCounters, sha256Sync, bytesToHex } from '../../packages/canonical/src/index.js'

export type Actor = 'service' | 'client' | 'other'

export interface SigEvent {
  readonly kind: 'sign' | 'verify'
  readonly site: string
  readonly caller: string
  readonly actor: Actor
  /** Signed or verified message bytes. */
  readonly bytes: number
  /** Verifications: a digest of the key, signature and message. */
  readonly key?: string
  /** Verifications: the memo answered (no arithmetic in this process). */
  readonly memo?: boolean
}

export interface SigSiteRow {
  readonly kind: 'sign' | 'verify'
  readonly actor: Actor
  readonly site: string
  readonly caller: string
  readonly calls: number
  /** Verifications that ran the arithmetic here. */
  readonly full: number
  readonly memo: number
  /** Requests for a signature this actor had already checked. */
  readonly redundant: number
  readonly bytes: number
}

export interface SigSummary {
  readonly signs: number
  readonly signedBytes: number
  readonly verifyRequests: number
  /** Arithmetic verifications in this process. */
  readonly verifiesFull: number
  readonly verifiesMemo: number
  /** Verifications a deployment does: one per distinct (actor, signature). */
  readonly verifiesDeployed: number
  readonly redundant: number
  readonly byActor: Record<Actor, { readonly signs: number; readonly verifiesDeployed: number; readonly redundant: number }>
  readonly sites: readonly SigSiteRow[]
}

const SKIP = [/packages\/protocol\/src\/primitives\.ts/u, /packages\/crypto\/src\//u, /bench\/checks\/sig-trace\.ts/u, /node:internal/u, /node_modules/u]
const SERVICE = /packages\/peer-session\/src\/(log-service[^/]*|worker-[^/]*)\.ts/u
const CLIENT = /packages\/peer-session\/src\/(log-session[^/]*|log-application[^/]*|log-signals|log-peer[^/]*|log-rtc[^/]*|log-owner|log-presence[^/]*)\.ts/u

interface Frame { readonly fn: string; readonly file: string; readonly line: number }

function frames(stack: string): Frame[] {
  const out: Frame[] = []
  for (const raw of stack.split('\n').slice(1)) {
    const m = /at (?:async )?(?:(.+?) \()?(.+?):(\d+):\d+\)?$/u.exec(raw.trim())
    if (m === null) continue
    const file = m[2]!.replace(/^file:\/\//u, '').replace(/\\/gu, '/')
    out.push({ fn: m[1] ?? '<anonymous>', file, line: Number(m[3]) })
  }
  return out
}

const short = (f: Frame | undefined): string => {
  if (f === undefined) return '?'
  const i = f.file.indexOf('/packages/')
  const j = f.file.indexOf('/bench/')
  const path = i >= 0 ? f.file.slice(i + 1) : j >= 0 ? f.file.slice(j + 1) : f.file
  const fn = f.fn.replace(/^(new |Object\.|async )/u, '').replace(/^.*\./u, '')
  return `${path.replace(/^packages\//u, '')}:${f.line} ${fn}`
}

function attribute(stack: string): { site: string; caller: string; actor: Actor } {
  const fs = frames(stack).filter(f => !SKIP.some(r => r.test(f.file)))
  let actor: Actor = 'other'
  for (const f of fs) {
    if (SERVICE.test(f.file)) { actor = 'service'; break }
    if (CLIENT.test(f.file)) { actor = 'client'; break }
  }
  return { site: short(fs[0]), caller: short(fs[1]), actor }
}

export class SigTrace {
  readonly events: SigEvent[] = []
  #on = true

  constructor() {
    const self = this
    ;(globalThis as { __chronologSigTrace?: unknown }).__chronologSigTrace = {
      sign(message: Uint8Array) {
        if (!self.#on) return
        const where = attribute(new Error().stack ?? '')
        self.events.push({ kind: 'sign', ...where, bytes: message.length })
      },
      verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array) {
        if (!self.#on) return () => {}
        const where = attribute(new Error().stack ?? '')
        const before = perfCounters()['mldsa65.memo'] ?? 0
        const key = bytesToHex(sha256Sync(new Uint8Array([...sha256Sync(publicKey), ...sha256Sync(signature), ...sha256Sync(message)]))).slice(0, 32)
        return () => {
          const memo = (perfCounters()['mldsa65.memo'] ?? 0) > before
          self.events.push({ kind: 'verify', ...where, bytes: message.length, key, memo })
        }
      },
    }
    // The instrumentation must be live: a run without it would report zero signatures
    if (!installed()) throw new Error('SIG_TRACE_NOT_INSTALLED: run bench checks with vitest.bench.config.ts')
  }

  reset(): void { this.events.length = 0 }
  pause(): void { this.#on = false }
  resume(): void { this.#on = true }
  stop(): void { delete (globalThis as { __chronologSigTrace?: unknown }).__chronologSigTrace }

  /** Run `fn` and summarize only the events it caused. */
  async measure<T>(fn: () => Promise<T>): Promise<{ readonly value: T; readonly sig: SigSummary }> {
    const from = this.events.length
    const value = await fn()
    return { value, sig: summarize(this.events.slice(from)) }
  }

  summary(): SigSummary { return summarize(this.events) }
}

/** Whether the vite transform reached the primitives (the instrumented module marks itself). */
function installed(): boolean {
  return (globalThis as { __chronologSigTraceInstalled?: boolean }).__chronologSigTraceInstalled === true
}

export function summarize(events: readonly SigEvent[]): SigSummary {
  const rows = new Map<string, { kind: 'sign' | 'verify'; actor: Actor; site: string; caller: string; calls: number; full: number; memo: number; redundant: number; bytes: number }>()
  const seen = new Set<string>()
  const byActor: Record<Actor, { signs: number; verifiesDeployed: number; redundant: number }> = {
    service: { signs: 0, verifiesDeployed: 0, redundant: 0 }, client: { signs: 0, verifiesDeployed: 0, redundant: 0 }, other: { signs: 0, verifiesDeployed: 0, redundant: 0 },
  }
  let signs = 0, signedBytes = 0, verifyRequests = 0, verifiesFull = 0, verifiesMemo = 0, verifiesDeployed = 0, redundant = 0
  for (const e of events) {
    const id = `${e.kind}|${e.actor}|${e.site}|${e.caller}`
    const row = rows.get(id) ?? { kind: e.kind, actor: e.actor, site: e.site, caller: e.caller, calls: 0, full: 0, memo: 0, redundant: 0, bytes: 0 }
    row.calls += 1
    row.bytes += e.bytes
    if (e.kind === 'sign') {
      signs += 1
      signedBytes += e.bytes
      byActor[e.actor].signs += 1
    } else {
      verifyRequests += 1
      if (e.memo === true) { row.memo += 1; verifiesMemo += 1 } else { row.full += 1; verifiesFull += 1 }
      const k = `${e.actor}|${e.key}`
      if (seen.has(k)) { row.redundant += 1; redundant += 1; byActor[e.actor].redundant += 1 } else { seen.add(k); verifiesDeployed += 1; byActor[e.actor].verifiesDeployed += 1 }
    }
    rows.set(id, row)
  }
  const sites = [...rows.values()].sort((a, b) => b.calls - a.calls)
  return { signs, signedBytes, verifyRequests, verifiesFull, verifiesMemo, verifiesDeployed, redundant, byActor, sites }
}

/** A Markdown table of the rows (for the report and docs/PERFORMANCE.md). */
export function siteTable(sig: SigSummary, per = 1): string {
  const f = (n: number) => (Math.round((n / per) * 100) / 100).toString()
  const lines = ['| kind | actor | call site | caller | calls | full | memo | same-actor repeat |', '|---|---|---|---|---:|---:|---:|---:|']
  for (const r of sig.sites) lines.push(`| ${r.kind} | ${r.actor} | \`${r.site}\` | \`${r.caller}\` | ${f(r.calls)} | ${f(r.full)} | ${f(r.memo)} | ${f(r.redundant)} |`)
  return lines.join('\n')
}
