/**
 * What one place of a log rests on that lies at another (docs/POWERS.md §3.2): the topic where the voices on its rules stand, a domain of this same log that it
 * goes by as a source, and the topic where a release line stands. Whoever governs there could decide for it by another program, so a change of that ground takes
 * who governs the place that relies on it, too. All of it is read from the registers, and none is there for it.
 */
import { agreesOf, governsItself, wayTo, type Place, type RowId } from '@chronolog/authority'
import { holdsAt, placeKey } from '@chronolog/authority/rights'
import { bytesToHex } from '@chronolog/canonical'
import { inPlaces, ownOf, rulesAt, rulesOnTheWay, targetOf } from './authority-acts.js'
import { authorityStateOf, type AuthorityState } from './authority-rights.js'
import { partyOf, wordOf } from './authority-rows.js'
import { votersOf } from './authority-voters.js'
import { domainSourceKey, type AuthorityGenesis, type AuthorityRegisters } from './datalog-authority.js'
import { equal } from './domain-records.js'
import { keysChanged, layersNow, sameLayers } from './layered-map.js'
import { decisionTopic, votesTopics } from './votes-binding.js'

/** `by` rests on what runs at `topic`, and on what is set there. */
export interface Relied { readonly by: Place; readonly topic: string; readonly why: 'votes' | 'source' | 'release' }

const SOURCES = ['rules', 'bindings', 'sources', 'domainSources'] as const
/** From one entry to the next this hardly ever changes, and a log of many places has many rules. */
let last: { readonly logId: string | undefined; readonly of: readonly unknown[]; readonly relied: readonly Relied[] } | undefined

/** What the places of this log rest on. Which sources are of this log itself takes its id: without one, only the topics of votes are told. */
export function relied(regs: AuthorityRegisters, logId?: string): readonly Relied[] {
  if (last !== undefined && last.logId === logId && SOURCES.every((name, i) => sameLayers(regs[name] as ReadonlyMap<string, unknown>, last!.of[i]))) return last.relied
  const out = new Map<string, Relied>(), add = (by: Place, topic: string, why: Relied['why']) => { out.set(JSON.stringify([by, topic, why]), { by, topic, why }) }
  for (const rule of regs.rules.values()) for (const { votes } of agreesOf(rule)) if (votes !== undefined) add(rule.at, votes, 'votes')
  if (logId !== undefined) {
    for (const { record } of regs.sources.values()) for (const topic of topicsOf((record as { readonly rule: unknown }).rule, logId)) add('/', topic, 'source')
    for (const { topics, domain, follows } of regs.bindings.values()) {
      const source = follows === undefined ? undefined : regs.domainSources.get(domainSourceKey(domain, follows.source)) ?? (regs.sources.get(follows.source)?.record as { readonly rule: unknown } | undefined)?.rule
      if (source === undefined || domainIn(source, logId) === null || follows!.path[0] !== 'topic' || typeof follows!.path[1] !== 'string') continue
      for (const topic of topics) add(topic, follows!.path[1], 'release')
    }
  }
  const made = [...out.values()]
  last = { logId, of: SOURCES.map(name => layersNow(regs[name] as ReadonlyMap<string, unknown>)), relied: made }
  return made
}
/** The domain of this log that a source is, or null: it is another log's. */
function domainIn(rule: unknown, logId: string): string | null {
  const [log, domain] = (rule as { readonly of: readonly [string | Uint8Array, string] }).of
  return (typeof log === 'string' ? log : bytesToHex(log)) === logId ? domain : null
}
/** The topics that a source of this log reads, or its whole domain. */
function topicsOf(rule: unknown, logId: string): readonly string[] {
  const domain = domainIn(rule, logId), { at = [] } = rule as { readonly at?: readonly (readonly unknown[])[] }
  if (domain === null) return []
  const topics = at.map(path => (path[0] === 'topic' && typeof path[1] === 'string' ? path[1] : domain))
  return topics.length === 0 ? [domain] : [...new Set(topics)]
}

/** What runs where somebody relies on it, and what is set there. */
function groundOf(regs: AuthorityRegisters, { topic, why }: Relied): unknown {
  const names: readonly string[] = why === 'votes' ? votesTopics(topic) : [topic], domain = regs.domainOf(names[0]!)
  const programs = why === 'source' && topic === domain ? [...regs.bindings.values()].filter(bound => bound.domain === domain) : names.map(name => regs.bindingOf(name))
  const finality = regs.domainFinality.get(domain)?.at(-1)
  return [
    domain, programs.map(bound => (bound === undefined ? null : [bound.topics, bound.programHash, bound.revision])), finality?.verifier ?? null, finality?.rulesMs ?? null,
    regs.domainPrivacy.get(domain)?.at(-1)?.privacy ?? null, regs.domainUses.get(domain)?.at(-1)?.uses ?? null, regs.domains.get(domain)?.limits ?? null,
  ]
}

/** The domains that an entry set up otherwise. What is set at one topic can count for all below it, so then it may be any. */
function touched(was: AuthorityRegisters, is: AuthorityRegisters): ReadonlySet<string> | 'all' {
  if (!sameLayers(is.settings, layersNow(was.settings))) return 'all'
  const bound = [...keysChanged(was.bindings, is.bindings)].flatMap(topic => [was.bindings.get(topic)?.domain, is.bindings.get(topic)?.domain].filter(domain => domain !== undefined))
  return new Set([...bound, ...keysChanged(was.domainFinality, is.domainFinality), ...keysChanged(was.domainPrivacy, is.domainPrivacy), ...keysChanged(was.domainUses, is.domainUses)])
}

/** The rules about writing where the voices of a vote below `votes` stand. */
const writingRules = (regs: AuthorityRegisters, at: Place): readonly RowId[] => rulesOnTheWay(regs, at).filter(({ to, may }) => to === undefined && (may.includes('write') || may.includes('*'))).map(({ id }) => id)
/** How deep on this way somebody, or whoever is in a set, was given `write` that they have now; -1: nowhere. */
function writesAt({ rights }: AuthorityState, who: string, way: readonly Place[], atMs: number): number {
  const there = new Set(rights.given(partyOf(who), wordOf('write')).filter(({ until }) => holdsAt(until, atMs)).map(({ place }) => place))
  return way.findLastIndex(place => there.has(placeKey(place)))
}
/** Whether an entry took from anybody what lets them write at one of these places. What ends by the clock is nobody's doing. */
function tookWriting(before: AuthorityState, is: AuthorityRegisters, way: readonly Place[]): boolean {
  const { regs: was } = before, targets = new Set(way.map(targetOf)), writes = (role: string): boolean => was.roleDefs.get(role)?.caps.includes('write') === true
  const less = (old: { readonly untilMs?: number } | undefined, now: { readonly untilMs?: number } | undefined): boolean => old !== undefined && (now === undefined || (now.untilMs ?? Infinity) < (old.untilMs ?? Infinity))
  for (const role of keysChanged(was.roleDefs, is.roleDefs)) if (writes(role) && is.roleDefs.get(role)?.caps.includes('write') !== true) return true
  for (const key of keysChanged(was.grants, is.grants)) { const old = was.grants.get(key); if (less(old, is.grants.get(key)) && writes(old!.role) && targets.has(old!.target)) return true }
  for (const key of keysChanged(was.groupMembers, is.groupMembers)) {
    const old = was.groupMembers.get(key)
    if (less(old, is.groupMembers.get(key)) && writesAt(before, old!.group, way, was.timeMs) >= 0) return true
  }
  return false
}
/** Whether somebody who counts by a rule, and still does, was kept from writing where its voices stand, or has that only from further up. */
function keptOut(genesis: AuthorityGenesis, was: AuthorityRegisters, is: AuthorityRegisters, { by, topic }: Relied): boolean {
  const before = authorityStateOf(genesis, was), at = `${decisionTopic(topic, '0'.repeat(64))}/0`, way = wayTo(at), had = new Set(writingRules(was, at))
  if (writingRules(is, at).some(id => !had.has(id))) return true
  if (!tookWriting(before, is, way)) return false
  const after = authorityStateOf(genesis, is), nowMs = is.timeMs
  return rulesAt(was, by).some(rule => agreesOf(rule).some(enough => {
    if (enough.votes !== topic) return false
    const still = new Set(votersOf(after, rule, enough, nowMs))
    return votersOf(before, rule, enough, nowMs).some(who => still.has(who) && writesAt(after, who, way, nowMs) < writesAt(before, who, way, nowMs))
  }))
}

/** The rules about `govern` of each place whose ground an entry moved, from `/` down. Whether its author meets one of them by themselves says the rights module, as for any other rule. */
export function reliedAsks(genesis: AuthorityGenesis, was: AuthorityRegisters, is: AuthorityRegisters): readonly RowId[] {
  const out = new Set<RowId>()
  const moved = touched(was, is), wrote = [was.grants, was.groupMembers, was.roleDefs, was.rules].some((map, i) => !sameLayers([is.grants, is.groupMembers, is.roleDefs, is.rules][i]!, layersNow(map)))
  if (moved !== 'all' && moved.size === 0 && !wrote) return []
  for (const on of relied(was, genesis.logId)) {
    const ground = moved === 'all' || moved.has(was.domainOf(on.why === 'votes' ? votesTopics(on.topic)[0] : on.topic))
    if (!ground && !(wrote && on.why === 'votes')) continue
    const asks = rulesAt(was, ownOf(was, on.by)).filter(governsItself).map(({ id }) => id)
    if (asks.every(id => out.has(id))) continue
    if ((ground && !equal(groundOf(was, on), groundOf(is, on))) || (on.why === 'votes' && keptOut(genesis, was, is, on))) for (const id of asks) out.add(id)
  }
  return inPlaces(was.rules, out)
}
