/** Walking a log's commands: a page of them (`LogApplicationSession.history`), and all of one author's taken back (`withdrawBy`). Loaded with the first one. */
import { domainsOf } from './domain-records.js'
import type { LogApplicationSession, LogHistoryCommand, LogHistoryPage } from './log-application.js'
import type { SettledCommand } from './log-session.js'

type HistoryPlaces = Record<string, { readonly authorTimeMs: number; readonly factId: string }>

function encodeHistoryCursor(places: HistoryPlaces): string {
  return btoa(JSON.stringify(Object.fromEntries(Object.entries(places).map(([d, p]) => [d, [p.authorTimeMs, p.factId]]))))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function decodeHistoryCursor(cursor: string | undefined): HistoryPlaces {
  if (cursor === undefined || cursor === '') return {}
  let raw: unknown
  try { raw = JSON.parse(atob(cursor.replace(/-/g, '+').replace(/_/g, '/'))) } catch { raw = null }
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw Object.assign(new Error('HISTORY_CURSOR_INVALID'), { code: 'HISTORY_CURSOR_INVALID' })
  const places: HistoryPlaces = {}
  for (const [domain, place] of Object.entries(raw as Record<string, unknown>)) {
    const pair: unknown[] = Array.isArray(place) ? (place as unknown[]) : []
    const [authorTimeMs, factId] = pair
    if (pair.length !== 2 || typeof authorTimeMs !== 'number' || typeof factId !== 'string'
      || !Number.isSafeInteger(authorTimeMs) || authorTimeMs < 0 || !/^[0-9a-f]{64}$/u.test(factId)) {
      throw Object.assign(new Error('HISTORY_CURSOR_INVALID'), { code: 'HISTORY_CURSOR_INVALID' })
    }
    places[domain] = { authorTimeMs, factId }
  }
  return places
}

type HistoryLog = Pick<LogApplicationSession, 'genesis' | 'session'>

export async function historyPage(log: HistoryLog, wanted: ReadonlySet<string> | null, { cursor, max, finalOnly, tail }: { readonly cursor: string | undefined; readonly max: number; readonly finalOnly: boolean; readonly tail: boolean }): Promise<LogHistoryPage> {
  if (tail) return historyTail(log, wanted, max, finalOnly)
  const places = decodeHistoryCursor(cursor)
  const merged: LogHistoryCommand[] = []
  /** Per domain, the last command scanned: matched or skipped, everything up to it was considered. */
  const scanned: Record<string, { authorTimeMs: number; factId: string }> = {}
  const byPlace = (a: { readonly authorTimeMs: number | null; readonly factId: string }, b: { readonly authorTimeMs: number | null; readonly factId: string }) =>
    (a.authorTimeMs ?? 0) - (b.authorTimeMs ?? 0) || (a.factId < b.factId ? -1 : a.factId > b.factId ? 1 : 0)
  for (const { domain } of domainsOf(log.genesis).records) {
    let after = places[domain]
    let taken = 0
    if ((after?.authorTimeMs ?? 0) <= log.session.startsAfter(domain)) await log.session.holdEarlier(domain)
    // Scan in pages: commands of other topics are skipped but still move the place on
    const take = (command: SettledCommand, final: boolean): boolean => {
      scanned[domain] = { authorTimeMs: command.authorTimeMs ?? 0, factId: command.factId }
      if (wanted === null || command.parts.some(part => wanted.has(part.topic))) { merged.push({ ...command, final }); taken += 1 }
      // One past the page: whether there is more
      return taken > max
    }
    let full = false
    for (;;) {
      const page = log.session.finalCommands(domain, { ...(after !== undefined ? { after } : {}), limit: 256 })
      for (const command of page) if ((full = take(command, true))) break
      if (page.length < 256 || full) break
      const last = page[page.length - 1]!
      after = { authorTimeMs: last.authorTimeMs ?? 0, factId: last.factId }
    }
    if (finalOnly || full) continue
    // Provisional commands go after the final ones of their domain (any behind the final cut
    // are about to be refused late; they still show where they were authored)
    const start = places[domain]
    for (const command of log.session.provisionalCommands(domain, start !== undefined ? { after: start } : {})) {
      if (take(command, false)) break
    }
  }
  merged.sort((a, b) => byPlace(a, b) || (a.domain < b.domain ? -1 : a.domain > b.domain ? 1 : 0))
  const commands = merged.slice(0, max)
  // A domain moves to the last command it returned when some of its matches did not fit, else
  // past everything it scanned: the next page never rescans commands the filter skipped
  const cut = new Set(merged.slice(max).map(c => c.domain))
  const next = { ...places }
  for (const [domain, place] of Object.entries(scanned)) if (!cut.has(domain)) next[domain] = place
  for (const c of commands) if (cut.has(c.domain)) next[c.domain] = { authorTimeMs: c.authorTimeMs ?? 0, factId: c.factId }
  return { commands, next: encodeHistoryCursor(next), more: merged.length > max }
}

async function historyTail(log: HistoryLog, wanted: ReadonlySet<string> | null, max: number, finalOnly: boolean): Promise<LogHistoryPage> {
  const placeOf = (c: SettledCommand) => ({ authorTimeMs: c.authorTimeMs ?? 0, factId: c.factId })
  const matches = (c: SettledCommand) => wanted === null || c.parts.some(part => wanted.has(part.topic))
  const found: LogHistoryCommand[] = []
  const ends: HistoryPlaces = {}
  for (const { domain } of domainsOf(log.genesis).records) {
    // Newest first: provisional commands sort after the final ones of their domain
    const mine: LogHistoryCommand[] = []
    if (!finalOnly) {
      const provisional = log.session.provisionalCommands(domain)
      if (provisional.length > 0) ends[domain] = placeOf(provisional[provisional.length - 1]!)
      for (let i = provisional.length - 1; i >= 0 && mine.length <= max; i--) if (matches(provisional[i]!)) mine.push({ ...provisional[i]!, final: false })
    }
    let before: { authorTimeMs: number; factId: string } | undefined
    while (mine.length <= max) {
      const page = log.session.finalCommands(domain, { ...(before !== undefined ? { before } : {}), limit: 256, last: true })
      if (page.length === 0) {
        // The end of what is held here: earlier ones may lie in the store
        if (!log.session.lacksEarlier(domain)) break
        await log.session.holdEarlier(domain)
        continue
      }
      ends[domain] ??= placeOf(page[page.length - 1]!)
      for (let i = page.length - 1; i >= 0 && mine.length <= max; i--) if (matches(page[i]!)) mine.push({ ...page[i]!, final: true })
      before = placeOf(page[0]!)
    }
    found.push(...mine)
  }
  found.sort((a, b) => (a.authorTimeMs ?? 0) - (b.authorTimeMs ?? 0) || (a.factId < b.factId ? -1 : a.factId > b.factId ? 1 : 0) ||
    (a.domain < b.domain ? -1 : a.domain > b.domain ? 1 : 0))
  return { commands: found.slice(-max), next: encodeHistoryCursor(ends), more: found.length > max }
}

export async function withdrawBy(log: Pick<LogApplicationSession, 'genesis' | 'session' | 'withdraw' | 'hide'>, who: string, options: { readonly sinceMs?: number; readonly provisional?: boolean }): Promise<readonly string[]> {
  const account = who.startsWith('acct:') ? who.slice('acct:'.length) : null
  if (account === null && !who.startsWith('pid:')) throw new Error('WITHDRAW_SUBJECT_INVALID: a key, its id or acct:<id>')
  const since = options.sinceMs ?? Number.NEGATIVE_INFINITY
  const withdrawn = new Set<string>(), hidden = new Set<string>()
  const take = (c: SettledCommand) => {
    if (c.hidden === true || (c.authorTimeMs ?? 0) < since) return
    if (account !== null ? c.credentialAccount === account : `pid:${c.authorHex}` === who) (log.session.settlesBatches(c.domain) ? hidden : withdrawn).add(c.factId)
  }
  for (const { domain } of domainsOf(log.genesis).records) {
    if (since <= log.session.startsAfter(domain)) await log.session.holdEarlier(domain)
    let after: { authorTimeMs: number; factId: string } | undefined
    for (;;) {
      const page = log.session.finalCommands(domain, { ...(after !== undefined ? { after } : {}), limit: 256 })
      for (const c of page) take(c)
      if (page.length < 256) break
      after = { authorTimeMs: page[page.length - 1]!.authorTimeMs ?? 0, factId: page[page.length - 1]!.factId }
    }
    if (options.provisional === true && !log.session.settlesBatches(domain)) for (const c of log.session.provisionalCommands(domain)) take(c)
  }
  if (withdrawn.size > 0) await log.withdraw([...withdrawn])
  if (hidden.size > 0) await log.hide([...hidden])
  return [...withdrawn, ...hidden].sort()
}
