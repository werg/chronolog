import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  computeFactId,
  encodeKernelCbor,
  verifyEnvelopeOuter,
  verifySignedFact,
  type DomainSettlementStatement,
} from '@chronolog/kernel'
import { buildProllyTree } from '@chronolog/prolly'
import type { ContentAddressedStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, statementInChain, type SequencerChain } from './datalog-authority.js'
import { targetMatchesLog } from './log-session-genesis.js'
import type { DomainSpec, DomainLogGenesis, StoredLogEntry } from './log-session-types.js'

/**
 * The id a stored entry is sequenced under, derived from its content: a public fact's own id; an
 * envelope's notice header fact hash (checked against the fact once decrypted), else the hash of
 * the envelope. A reader takes no id from the service.
 */
export function entryFactId(e: Pick<StoredLogEntry, 'publicFact' | 'encryptedEnvelope'>): string | null {
  if (e.publicFact !== undefined) return computeFactId(e.publicFact)
  const env = e.encryptedEnvelope
  if (env === undefined) return null
  return env.outerNoticeHeader !== undefined ? env.outerNoticeHeader.factHash : bytesToHex(sha256Sync(encodeKernelCbor(env)))
}

/**
 * Why an entry of a settled statement is not one the service could have sequenced at `position`
 * (`null` when it is): its domain, label and id must be those its content gives, a public fact
 * must verify and a named-author envelope must carry its author's signature, as when it was first
 * submitted. A hidden-author envelope's pseudonym is checked against the authority by whoever holds it.
 */
function historyEntryProblem(genesis: DomainLogGenesis, spec: DomainSpec, e: StoredLogEntry, position: number): string | null {
  if (e.position !== position) return 'position'
  if (e.domain !== spec.domain || e.label !== spec.label) return 'domain'
  if (e.publicFact !== undefined && e.encryptedEnvelope !== undefined) return 'body'
  // A withdrawn fact's entry, its body dropped: whoever takes it checks the log withdrew it
  if (e.publicFact === undefined && e.encryptedEnvelope === undefined) return spec.domain === AUTHORITY_DOMAIN ? 'body' : null
  if (e.factId !== entryFactId(e)) return 'fact_id'
  if (e.publicFact !== undefined) {
    const f = e.publicFact
    if (f.label !== spec.label || !targetMatchesLog(f.target, genesis) || !verifySignedFact(f)) return 'fact'
    if (e.authorTime !== (f.authorTime ?? 0)) return 'author_time'
  } else {
    const env = e.encryptedEnvelope!
    if (env.label !== spec.label || !targetMatchesLog(env.target, genesis)) return 'envelope'
    if (e.authorTime !== (env.authorTime ?? 0)) return 'author_time'
    if (env.author !== null && !verifyEnvelopeOuter(env).ok) return 'envelope_signature'
  }
  return null
}

/** Where a domain's chain stands before a statement: its height, hash and last settled position. */
export interface HistoryChainPlace {
  readonly height: number
  readonly hash: string | null
  readonly to: number
}

/** The place before a domain's height-0 statement. */
export const HISTORY_CHAIN_START: HistoryChainPlace = { height: -1, hash: null, to: 0 }

/** What is wrong with a settled statement and its entries (`checkHistoryStatement`). */
type HistoryStatementProblem =
  | { readonly problem: 'out_of_order' | 'unsigned' | 'predecessor' | 'positions' | 'entries' | 'delta' | 'link' }
  | { readonly problem: 'entry'; readonly position: number; readonly why: string }

/**
 * Check one statement of a domain's chain with the entries it settles, as the service sequenced
 * them: of this log and domain, signed in the sequencer chain, naming the statement before it
 * (`prev`, `HISTORY_CHAIN_START` before height 0) and settling the positions that follow on from
 * it, or none; each entry valid (`historyEntryProblem`) and together committing to its delta root
 * (an exported view's statement commits its view root instead). An authority statement links its
 * own predecessor. Without `prev` (a statement checked on its own) only what the statement itself
 * shows is checked: the entries given then decide whether it settles any. `entries` are the
 * statement's, in position order. Gives the delta root it rebuilt in `cas` (`null`: a view root).
 */
export async function checkHistoryStatement(params: {
  readonly genesis: DomainLogGenesis
  readonly chain: SequencerChain
  readonly spec: DomainSpec
  readonly prev: HistoryChainPlace | null
  readonly statement: DomainSettlementStatement
  readonly entries: readonly StoredLogEntry[]
  readonly cas: ContentAddressedStore
}): Promise<HistoryStatementProblem | { readonly delta: string | null }> {
  const { genesis, chain, spec, prev, statement: st, entries, cas } = params
  const domain = spec.domain
  const isAuthority = domain === AUTHORITY_DOMAIN
  if (st.log !== genesis.logId || st.domain !== domain || !Number.isSafeInteger(st.height) || st.height < 0) return { problem: 'out_of_order' }
  if (prev !== null && st.height !== prev.height + 1) return { problem: 'out_of_order' }
  if (!statementInChain(chain, st)) return { problem: 'unsigned' }
  if (prev !== null ? st.predecessor !== prev.hash : (st.height === 0) !== (st.predecessor === null)) return { problem: 'predecessor' }
  let carries: boolean
  if (prev !== null) {
    carries = st.from === prev.to + 1 && st.to >= st.from
    if (!carries && !(st.from === prev.to && st.to === prev.to)) return { problem: 'positions' }
  } else {
    carries = entries.length > 0
    if (!carries && st.from !== st.to) return { problem: 'entries' }
  }
  if (entries.length !== (carries ? st.to - st.from + 1 : 0)) return { problem: 'entries' }
  for (const [i, e] of entries.entries()) {
    if (e.statementHeight !== st.height) return { problem: 'entries' }
    const why = historyEntryProblem(genesis, spec, e, st.from + i)
    if (why !== null) return { problem: 'entry', position: e.position, why }
  }
  // The delta root: rebuilt from the entries; an exported view's statement commits the view root instead
  let delta: string | null
  const views: readonly { readonly height: number; readonly viewRoot: string }[] = Object.values(st.links?.localViews ?? {})
  if (carries) {
    delta = await buildProllyTree(cas, entries.map(deltaEntryOf), { keyMode: 'hash-keyed', domain: `delta:${domain}` })
    if (delta !== st.delta) return { problem: 'delta' }
  } else if (!isAuthority && views.length > 0) {
    if (!views.some(v => v.viewRoot === st.delta && v.height === st.height)) return { problem: 'delta' }
    delta = null
  } else {
    delta = await buildProllyTree(cas, [], { keyMode: 'hash-keyed', domain: `delta:${domain}` })
    if (delta !== st.delta) return { problem: 'delta' }
  }
  // The authority's statement links its own predecessor
  if (isAuthority && (st.links.authorityHeight !== Math.max(0, st.height - 1) || st.links.authorityStatementHash !== (st.predecessor ?? genesis.logId))) {
    return { problem: 'link' }
  }
  return { delta }
}

/** An entry's leaf in its statement's delta tree: anyone holding the entries recomputes the root. */
export function deltaEntryOf(e: Pick<StoredLogEntry, 'position' | 'factId' | 'label' | 'authorTime'>): { key: Uint8Array; value: Uint8Array } {
  return { key: utf8(e.factId), value: encodeKernelCbor({ position: e.position, factId: e.factId, label: e.label, authorTime: e.authorTime }) }
}
