/**
 * How a device or a service that has two logs tells the one what it goes by in the other (docs/SHOWN.md §1): the newest state of the other's
 * authority that enough of its signers signed, and from it somebody's seat, or whoever lost a right since. It loads with first use.
 */
import { fromOf, NEVER } from '@chronolog/authority'
import { bytesToHex, NO_STEP, type PrincipalId, type StepName, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { ShownRow, VoteOut } from '@chronolog/kernel'
import type { EarlyVote, SourceRecord } from '@chronolog/state-tree/shown'
import { personOf } from './authority-members.js'
import { heardOf, logOf } from './authority-sources.js'
import { heardLongAgo, removedPath } from './source-rules.js'
import { deviceSubjectOf } from './authority-values.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { AuthorityRegisters } from './authority-registers.js'
import { type EarlyAccess, earlyAuthority } from './early-word.js'
import type { ShownWithKeys } from './log-session-types.js'
import { audiencesOf, earlyGrounds, earlyNews, ownSeat, seatNews } from './seat-news.js'
import { showRows, type ShowRowsAccess } from './show-rows.js'
import type { LogSigners, ShownEntry } from './signed-root.js'

/** A state of the authority with the word of enough of the log's signers. */
export interface SignedAuthority { readonly throughMs: number; readonly votes: readonly ShownEntry[]; readonly registers: AuthorityRegisters }
/** A state of the authority by one key's word, newer than what enough signers signed: who took a right away there needs none of them. */
export interface EarlyAuthority { readonly throughMs: number; readonly by: PrincipalId; readonly vote: ShownEntry; readonly registers: AuthorityRegisters; readonly out?: VoteOut }
/** What one entry of the reading log says, and shows for it. */
export interface SaidWithRows { readonly says: readonly AuthorityAssertion[]; readonly shown: ShownWithKeys }

/** So many steps may lie between the last one a log has seen of its source and the present one: then it is told of them, long before it would know none of the last ones. */
const STEPS_BEHIND = 8

const show = async (there: ShowRowsAccess, { votes, registers }: { readonly votes: readonly ShownEntry[] | EarlyVote; readonly registers: AuthorityRegisters }, as: string, from: StepName | undefined, rows: readonly ShownRow[]): Promise<ShownWithKeys> =>
  showRows(there, { domain: AUTHORITY_DOMAIN, votes }, { registers }, rows, { as, ...(from === undefined ? {} : { from }) })

/** The seat of `device` for a log that calls this one `source`. `from`: the last step of this one it knows. Null: this device is in none of the audiences. */
export async function showSeat(there: ShowRowsAccess, signed: SignedAuthority, source: string, audiences: readonly string[], device: PrincipalId, from?: StepName): Promise<SaidWithRows | null> {
  const seat = ownSeat(source, audiences, there.treeOf(signed.registers), device, signed.throughMs)
  return seat === null ? null : { says: seat.says, shown: await show(there, signed, source, from, seat.rows) }
}

/** The same by a proof's early word: for the place of a device that it bars (`BarredDevice`). Null: it bars none in this seat. */
export async function showPlace(there: ShowRowsAccess, { vote, registers, throughMs, out }: EarlyAuthority, source: string, audiences: readonly string[], device: PrincipalId, from?: StepName): Promise<SaidWithRows | null> {
  const seat = ownSeat(source, audiences, there.treeOf(registers), device, throughMs)
  const named = out?.devices.map(bytesToHex) ?? [], barred = Object.keys(registers.signers.devices).filter(id => named.includes(id) && registers.revoked.has(id as PrincipalId)).sort()
  if (seat === null || barred.length === 0 || out!.place === null || bytesToHex(out!.place) !== device) return null
  return { says: seat.says, shown: await show(there, { votes: { vote, opens: [] }, registers }, source, from, [...seat.rows, ...barred.map(id => ({ path: removedPath(id), taker: null }))]) }
}

/**
 * The same for a device that took this log over by its person's sign-in alone. No log goes by that step, so with this it asks there to be let in, in the place of its
 * person's lost devices (`JoinRequest.signIn`). It is shown the whole way: `signed` is this device's own word.
 */
export async function showSignIn(there: ShowRowsAccess, signed: SignedAuthority, source: string, audiences: readonly string[], device: PrincipalId): Promise<SaidWithRows | null> {
  const seat = ownSeat(source, audiences, there.treeOf(signed.registers), device, signed.throughMs), vote = signed.votes.find(v => bytesToHex(v.head.by) === device)
  return seat === null || vote === undefined ? null : { says: seat.says, shown: await show(there, { votes: { vote, opens: [] }, registers: signed.registers }, source, NO_STEP, seat.rows) }
}

/** The names under which a log goes by the authority of `log`. */
export const namesOf = (here: AuthorityRegisters, log: string): readonly string[] =>
  [...here.sources].filter(([, { record }]) => logOf(record) === `${log}/${AUTHORITY_DOMAIN}`).map(([name]) => name).sort()

/** What was said early of `there` that puts somebody out in `here`: by a key that may, as far as `here` can see. `device`: and that this one is in the place of one it bars. */
export async function earlyBetween(here: AuthorityRegisters, there: ShowRowsAccess, signed: SignedAuthority | null, early: readonly EarlyAuthority[], device?: PrincipalId): Promise<readonly SaidWithRows[]> {
  const { signers } = there.registers(), devices = Object.keys(signers.devices).sort(), out: SaidWithRows[] = []
  for (const name of namesOf(here, there.logId)) {
    const { record } = here.sources.get(name)!, { steps, ended, rule } = record as SourceRecord, heard = heardOf(record) ?? 0
    if (ended !== null) continue
    const seen = steps.findLast(s => there.registers().signerSteps.get(String(s.number))?.hash === s.hash) ?? NO_STEP
    for (const { throughMs, by, vote, registers, out: puts } of early) {
      if (throughMs <= Math.max(heard, signed?.throughMs ?? 0)) continue
      const proof = by in signers.proofs
      // Any other key goes by the newest root that `here` knows. Has it heard more than this device, somebody else tells it
      const grounds = proof || signed === null || signed.throughMs < heard ? null : earlyGrounds(there.treeOf(signed.registers), by, devices, throughMs)
      if (!proof && grounds === null) continue
      const bars = proof && rule.at.some(([first, ...rest]) => first === 'registers' && rest.length === 0) ? devices.filter(d => puts?.devices.some(id => bytesToHex(id) === d)) : null
      for (const { says, rows } of earlyNews(here, name, there.treeOf(registers), throughMs, grounds?.mayTake ?? ((_, keys) => keys.length > 0 && keys.every(key => puts!.devices.some(id => bytesToHex(id) === key))), bars)) {
        const under = grounds === null ? null : await show(there, signed!, name, seen, grounds.rows)
        const said = await show(there, { votes: { vote, opens: grounds?.opens ?? [] }, registers }, name, under === null ? seen : signers.step, rows)
        out.push({ says, shown: { rows: [...under?.rows ?? [], ...said.rows], keys: [...new Map([...under?.keys ?? [], ...said.keys].map(key => [bytesToHex(key[1]), key])).values()] } })
      }
      const free = Object.values(here.sources.get(name)!.barred).find(b => b.atMs === throughMs && b.place === null && b.seat !== null)
      if (out.length === 0 && bars !== null && device !== undefined && free !== undefined) {
        const own = [...here.groupMembers.values()].flatMap(m => (m.member === deviceSubjectOf(device) ? [fromOf(m.group)] : [])).flatMap(f => (f?.source === name ? [f.audience] : []))
        const seat = await showPlace(there, { throughMs, by, vote, registers, ...(puts === undefined ? {} : { out: puts }) }, name, Object.keys(free.held).filter(a => !own.includes(a)).sort(), device, seen)
        if (seat !== null && seat.says.some(s => s.relation === 'seated' && s.people.some(p => p.seat === free.seat))) out.push(seat)
      }
      // The next one is looked at once this one is in
      if (out.length > 0) return out
    }
  }
  return out
}

/** What `here` hasn't heard yet of `there`, each part an entry of its own; `device`: and that this one is in an audience it isn't in there yet. */
export async function newsBetween(here: AuthorityRegisters, there: ShowRowsAccess, signed: SignedAuthority, device?: PrincipalId): Promise<readonly SaidWithRows[]> {
  const out: SaidWithRows[] = []
  for (const name of namesOf(here, there.logId)) {
    const { record, out: barred } = here.sources.get(name)!, { steps, ended } = record as SourceRecord, tree = there.treeOf(signed.registers)
    if (ended !== null) continue
    // The last one both know: the other log may have gone back over some
    const seen = steps.findLast(s => there.registers().signerSteps.get(String(s.number))?.hash === s.hash) ?? NO_STEP
    const news: { says: readonly AuthorityAssertion[]; rows: readonly ShownRow[] }[] = [...seatNews(here, name, tree, signed.throughMs)]
    if (device !== undefined && here.devices.has(device)) {
      const person = personOf(here, deviceSubjectOf(device)), own = [...here.groupMembers.values()].flatMap(m => { const from = m.member === person ? fromOf(m.group) : null; return from?.source === name ? [{ audience: from.audience, over: (m.untilMs ?? NEVER) <= signed.throughMs }] : [] })
      const seat = ownSeat(name, audiencesOf(here, name).filter(a => !own.some(o => o.audience === a && !o.over)), tree, device, signed.throughMs)
      if (seat !== null && !seat.says.some(s => s.people.some(p => barred.includes(p.seat)))) {
        // Whose time here is over says that first: until then they may say nothing about others
        if (own.some(o => o.over)) return [{ says: seat.says, shown: await show(there, signed, name, seen, seat.rows) }]
        news.push(seat)
      }
    }
    if (news.length === 0 && (signed.registers.signers.step.number - seen.number >= STEPS_BEHIND || heardLongAgo(record, signed.throughMs))) news.push({ says: [], rows: [] })
    for (const { says, rows } of news) out.push({ says, shown: await show(there, signed, name, seen, rows) })
  }
  return out
}

/** `LogSession.seatFor`. `signers`: who signs for the log by its last step known. */
export async function seatFor(own: EarlyAccess, there: ShowRowsAccess, { signers: { step, proofs } }: LogSigners, signed: SignedAuthority | null, source: string, audiences: readonly string[], whole: boolean): Promise<SaidWithRows | null> {
  const device = own.identity.id, from = whole ? NO_STEP : step
  // What they signed may be of a time before that step
  if (signed !== null && [...own.view!.latest().registers.takeovers.values()].some(t => t.device === device)) return showSignIn(there, signed, source, audiences, device)
  const seat = signed === null ? null : await showSeat(there, signed, source, audiences, device, from)
  if (seat !== null) return seat
  const word = (await earlyAuthority(own, signed?.throughMs ?? 0)).find(({ by }) => by in proofs)
  return word === undefined ? null : showPlace(there, word, source, audiences, device, from)
}

/** `LogSession.newsFor`: what enough signers signed, else what one key said since. */
export async function newsFor(here: AuthorityRegisters, own: EarlyAccess, there: ShowRowsAccess, signed: SignedAuthority | null, device?: PrincipalId): Promise<readonly SaidWithRows[]> {
  if (namesOf(here, own.logId).length === 0) return []
  const news = signed === null ? [] : await newsBetween(here, there, signed, device)
  return news.length > 0 ? news : earlyBetween(here, there, signed, await earlyAuthority(own, signed?.throughMs ?? 0), device)
}
