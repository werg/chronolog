import {
  computeStatementHash,
  signStatement,
  type DomainSettlementStatement,
  type SettlementStatementBody,
} from '@chronolog/kernel'
import { createEmptyProllyTree } from '@chronolog/prolly'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, signHostRequest, sequencerKeyHash, type SequencerTakeover } from './datalog-authority.js'
import { encodeLogWire } from './log-wire.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type {
  DomainLogGenesis,
  StoredLogEntry,
  AdoptionStep,
  RestoreStep,
  LogExportPage,
} from './log-session-types.js'
import { RESTORE_PAGE_STATEMENTS, RESTORE_PAGE_ENTRIES, LOG_BATCH_BYTES } from './log-session-wire-limits.js'
import type { LogServiceApi } from './log-service-runtime.js'

/**
 * Where `restoreLog` reads a log's history from: a full replica (`LogSession.restoreHost` builds one
 * from its device store). Every domain (the authority's under `authority`) is held from height 0.
 */
export interface LogHistorySource {
  readonly genesis: DomainLogGenesis
  readonly takeovers: readonly SequencerTakeover[]
  /** The height of the last statement held of `domain`. */
  tipHeight(domain: string): number
  /** The statements of `domain` from `fromHeight` through `toHeight`, in height order. */
  statements(domain: string, fromHeight: number, toHeight: number): Promise<readonly DomainSettlementStatement[]>
  /** The entries of `domain` at positions `fromPosition` through `toPosition`, in position order, as `pullAfter` served them. */
  entries(domain: string, fromPosition: number, toPosition: number): Promise<readonly StoredLogEntry[]>
}

/**
 * Give a log's history back to its sequencer after the service lost the log (its store, or a
 * `deleteLog`) but kept its identity: begin, send each domain's statements and entries page by page
 * (the authority's first), then open it (`LogService.beginRestore`, `restoreRecords`,
 * `completeRestore`). `signer` must be an admin of the log. A restore that stopped part way resumes
 * from what the service staged; a service already holding more of the history keeps it.
 */
export async function restoreLog(params: {
  readonly service: LogServiceApi
  readonly history: LogHistorySource
  readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
  /** The service's time, which requests are signed in (defaults to this clock). */
  readonly now?: () => number
}): Promise<{ readonly statements: number; readonly entries: number }> {
  const { service, history, signer } = params
  const { genesis } = history
  const logId = genesis.logId
  const now = params.now ?? Date.now
  const request = (step: RestoreStep) => signHostRequest({ action: 'restore_log', logId, body: { step }, issuedAtMs: now(), signer })
  let progress = await service.beginRestore({ genesis, takeovers: history.takeovers, request: request('begin') })
  let statements = 0
  let entries = 0
  for (const domain of [AUTHORITY_DOMAIN, ...genesis.domains.map(d => d.domain)]) {
    const tipHeight = history.tipHeight(domain)
    let page: { statements: DomainSettlementStatement[]; entries: StoredLogEntry[]; bytes: number } = { statements: [], entries: [], bytes: 0 }
    const send = async () => {
      if (page.statements.length === 0) return
      progress = await service.restoreRecords(logId, { domain, statements: page.statements, entries: page.entries }, request('records'))
      statements += page.statements.length
      entries += page.entries.length
      page = { statements: [], entries: [], bytes: 0 }
    }
    let lastTo = progress[domain]?.to ?? 0
    for (let next = (progress[domain]?.height ?? -1) + 1; next <= tipHeight; ) {
      const batch = await history.statements(domain, next, Math.min(tipHeight, next + 63))
      if (batch.length === 0) throw new Error(`RESTORE_HISTORY_MISSING:${domain}@${next}`)
      for (const st of batch) {
        if (st.height !== next) throw new Error(`RESTORE_HISTORY_MISSING:${domain}@${next}`)
        const settled = st.from === lastTo + 1 && st.to >= st.from ? await history.entries(domain, st.from, st.to) : []
        const bytes = encodeLogWire(st).length + settled.reduce((n, e) => n + encodeLogWire(e).length, 0)
        const full =
          page.statements.length >= RESTORE_PAGE_STATEMENTS ||
          page.entries.length + settled.length > RESTORE_PAGE_ENTRIES ||
          page.bytes + bytes > LOG_BATCH_BYTES
        if (full) await send()
        page.statements.push(st)
        page.entries.push(...settled)
        page.bytes += bytes
        lastTo = st.to
        next += 1
      }
    }
    await send()
  }
  await service.completeRestore(logId, request('complete'))
  return { statements, entries }
}

/**
 * Hand a log from one service to another, page by page, however long it is: export the first page
 * (which freezes the log at its anchor), make the takeover from it (`takeover`, say
 * `createTakeover` signed by the governed signers), stage every page and every CAS node at the
 * successor, open it there (`completeAdoption`), and tell the outgoing service (`noteTakeovers`),
 * which may be gone (`notified: false`). `exporter` signs the export requests: a governed signer,
 * timed standby or admin of the log; it also signs every step at the successor, which accepts
 * only a principal of the log's takeover clause (or the successor service itself). Run it again
 * after a failure: the successor resumes.
 */
export async function transferLog(params: {
  readonly from: LogServiceApi
  readonly to: LogServiceApi
  readonly logId: string
  readonly exporter: LogPrincipalIdentity
  readonly takeover: (from: {
    readonly anchor: DomainSettlementStatement
    readonly domainTips: LogExportPage['domainTips']
    readonly takeovers: readonly SequencerTakeover[]
    readonly successorHex: string
  }) => Promise<SequencerTakeover> | SequencerTakeover
  readonly onProgress?: (progress: { readonly records: number; readonly casNodes: number }) => void
}): Promise<{ readonly genesis: DomainLogGenesis; readonly takeovers: readonly SequencerTakeover[]; readonly notified: boolean }> {
  const { from, to, logId, exporter } = params
  // Sign against the outgoing service's clock, which checks each request's freshness
  const skew = (await from.info()).nowMs - Date.now()
  const request = <B>(action: 'export_log', body: B) => signHostRequest({ action, logId, body, issuedAtMs: Date.now() + skew, signer: exporter })

  // Until the successor completes, a failure ends the export, so the log takes writes again
  let page: LogExportPage
  let genesis: DomainLogGenesis
  let takeovers: SequencerTakeover[]
  try {
    page = await from.exportLog(request('export_log', {}))
    const anchorHash = computeStatementHash(page.anchor)
    const successorInfo = await to.info()
    const successorHex = successorInfo.sequencerPublicKeyHex
    // Each handover step at the successor is signed against its clock
    const toSkew = successorInfo.nowMs - Date.now()
    const adopt = (step: AdoptionStep) => signHostRequest({ action: 'adopt_log', logId, body: { step }, issuedAtMs: Date.now() + toSkew, signer: exporter })
    takeovers = [...page.takeovers, await params.takeover({ anchor: page.anchor, domainTips: page.domainTips, takeovers: page.takeovers, successorHex })]
    await to.beginAdoption({ genesis: page.genesis, takeovers, request: adopt('begin') })

    let records = 0
    for (;;) {
      await to.adoptRecords(logId, page.records, adopt('records'))
      records += page.records.length
      params.onProgress?.({ records, casNodes: 0 })
      if (page.next === null) break
      page = await from.exportLog(request('export_log', { after: page.next, anchorHash }))
    }

    // Walk the CAS DAG down from the roots, fetching what the successor lacks a batch at a time; what
    // the outgoing service never held is skipped, and a root it never held is not retained
    let casNodes = 0
    const absent = new Set<string>()
    let want = [...(await to.adoptCasNodes(logId, [], page.roots, adopt('cas'))).missing]
    while (want.length > 0) {
      const batch = await from.exportCasNodes(request('export_log', { hashes: want.slice(0, 1024), encodings: ['deflate-raw'] }))
      for (const h of batch.absent) absent.add(h)
      if (batch.nodes.length === 0 && batch.absent.length === 0) throw new Error('TRANSFER_CAS_STALLED')
      const res = batch.nodes.length > 0 ? await to.adoptCasNodes(logId, batch.nodes, [], adopt('cas')) : { missing: [] }
      casNodes += batch.nodes.length
      params.onProgress?.({ records, casNodes })
      const done = new Set([...batch.nodes.map(n => n.hash), ...batch.absent])
      want = [...new Set([...want.filter(h => !done.has(h)), ...res.missing.filter(h => !absent.has(h))])]
    }

    genesis = await to.completeAdoption(logId, { roots: page.roots.filter(r => !absent.has(r)), notices: page.notices }, adopt('complete'))
  } catch (err) {
    await Promise.resolve(from.abortExport(request('export_log', { abort: true as const }))).catch(() => undefined)
    throw err
  }
  let notified = true
  try {
    await from.noteTakeovers(logId, takeovers)
  } catch {
    notified = false
  }
  return { genesis, takeovers, notified }
}

/**
 * Hand a log to `successorHex` as its next sequencer: an authority statement one epoch on from the
 * transfer's anchor (`LogService.exportLog`), carrying on its authority root and naming each
 * domain's tip, signed by `signers`: enough of the genesis's governed signers (`kind: 'governed'`),
 * or the standby that takes over (`'timed'`). More signers can add theirs (`signTakeover`). Give
 * it with the transfer to the successor's `adoptLog`; readers follow it with `sequencerChainOf`.
 */
export async function createTakeover(params: {
  readonly transfer: Pick<LogExportPage, 'anchor' | 'domainTips'>
  readonly successorHex: string
  readonly kind?: 'governed' | 'timed'
  readonly signers: readonly { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }[]
  /** When the takeover is signed; defaults to now. A timed one must be its delay after the anchor. */
  readonly timeMs?: number
  readonly reason?: string
  /** Where readers reach the successor (its log service URL): sessions with `resolveService` follow it. */
  readonly successorEndpoint?: string
}): Promise<SequencerTakeover> {
  const anchor = params.transfer.anchor
  const anchorHash = computeStatementHash(anchor)
  // The takeover settles no facts: its delta is the empty tree
  const emptyDelta = await createEmptyProllyTree(new ContentAddressedStore({ store: new MemoryBytesStore() }), {
    keyMode: 'hash-keyed',
    domain: `delta:${AUTHORITY_DOMAIN}`,
  })
  const timeMs = params.timeMs ?? Date.now()
  const body: SettlementStatementBody = {
    v: 1,
    log: anchor.log,
    domain: AUTHORITY_DOMAIN,
    contract: anchor.contract,
    epoch: anchor.epoch + 1,
    height: anchor.height + 1,
    predecessor: anchorHash,
    from: anchor.to,
    to: anchor.to,
    throughMs: timeMs,
    delta: emptyDelta,
    time: timeMs,
    context: {
      authorityRoot: anchor.context?.['authorityRoot'],
      domainTips: params.transfer.domainTips,
      successorKey: params.successorHex,
      ...(params.successorEndpoint !== undefined ? { successorEndpoint: params.successorEndpoint } : {}),
    },
    links: { authorityHeight: anchor.height, authorityStatementHash: anchorHash },
    recoveryFence: anchor.recoveryFence,
    takeover: {
      kind: params.kind ?? 'governed',
      anchorHeight: anchor.height,
      preTakeoverEpoch: anchor.epoch,
      ...(params.reason !== undefined ? { reason: params.reason } : {}),
    },
    successor: sequencerKeyHash(params.successorHex),
  }
  return { anchor, statement: { ...body, signatures: params.signers.map(s => signStatement(body, s.publicKey, s.signingSeed)) } }
}

/** Add `signer`'s signature to a takeover (`createTakeover`), for signers who sign one at a time. */
export function signTakeover(
  takeover: SequencerTakeover,
  signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array },
): SequencerTakeover {
  const { signatures, ...body } = takeover.statement
  return { anchor: takeover.anchor, statement: { ...body, signatures: [...signatures, signStatement(body, signer.publicKey, signer.signingSeed)] } }
}
