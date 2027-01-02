/** What stands at a place: programs, releases, settings, registries and laws. One of the four judges of what an entry of the authority says (`authority-fold.ts`). */
import { isAtOrBelow, lowestAbove, MAX_MADE, nearestName, PAGE, placeOfName, type Made, type Place } from '@chronolog/authority'
import type { Via } from '@chronolog/authority/rights'
import { isTemplate, principalOf, templateOf, type PrincipalId } from '@chronolog/canonical'
import { FoldInterruptedError } from '@chronolog/kernel'
import type { Acting } from './authority-acting.js'
import { ownOf, placeOfDomain, takenBy, targetOf } from './authority-acts.js'
import { introducing } from './authority-credentials.js'
import { finalityRefusal, inlineBodyRefusal, interpreterRefusal, registryAt, registryKey, resolveBindingBuiltins, settlesSingly } from './authority-names.js'
import {
  earlierBindings, lawCommitKey, lawPolicyAt, lawShownAt, placeOfShown, reject, sameNames, sameValue, shownAt, shownKey, type AuthorityRejected,
  type BindRegister, type LawSaid,
} from './authority-registers.js'
import type { Said } from './authority-relations.js'
import { actsAs, isBindSealed, subjectsOf } from './authority-rights.js'
import { nameOf } from './authority-rows.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { deviceSubjectOf } from './authority-values.js'
import { withSegment } from './domain-records.js'
import { isLaw, lawCommit, lawId, lemmaProgramId, MAX_BIND_LAWS, shownId, verifyLawClaim, verifyLawRefutation, type LawPolicy } from './laws.js'
import { bindingProgramHash, releaseDigest } from './named-bytes.js'
import { PROGRAM_INLINE_MAX_BYTES } from './program-bodies.js'
import { DEFAULT_INTERPRETER } from './program-registry.js'
import { notReleased, releaseNeeds, type FollowedLine, type SaidRelease } from './release-lines.js'
import type { TakenSources } from './source-rules.js'

/** How a statement is done: the line of powers for each thing that it takes, where its author has the word themselves, and not by a rule alone. */
interface Done { readonly made: Made; readonly lines: readonly Via[] }
/**
 * By which lines the author does what `a` takes, once `act.takes` let them: of several the first that `fits`, in the order in which rights are used (docs/POWERS.md §4.2).
 * Where others don't fit, `act.takes` may have let them by one of those, so what is asked there is asked of the one that fits. Null: they have the word by some, and none of these fits.
 */
function doneBy(act: Acting, a: Said, fits: (line: Via) => boolean = () => true): Done | null {
  const lines: Via[] = []
  for (const taken of takenBy(a, act.next, act.regs)!) {
    const all = act.via(taken.word, taken.target), fitting = all.filter(fits)
    if (all.length === 0) continue
    const line = fitting.length === all.length ? all[0]! : act.lineFor(taken, fitting)
    if (line === null) return null
    lines.push(line)
  }
  const by = [...new Set(lines.flatMap(({ id, links }) => [id, ...links]))].sort().slice(0, MAX_MADE)
  return { made: { key: act.author, atMs: act.nowMs, by }, lines }
}
/** A program is bound by powers all of whose laws it is held to (`Power.laws`). */
const boundBy = (act: Acting, a: Said, laws: readonly string[]): Done | AuthorityRejected =>
  doneBy(act, a, line => line.laws.every(law => laws.includes(law))) ?? reject('AUTHORITY_LAWS_DROPPED', 'the power that this is bound by asks for laws that the binding leaves out: name them in `laws`')
/** Whose something is that the author begins: theirs, or by a tied loan that of whoever is at the head of its line. */
function ownerOf(act: Acting, topic: string, lines: readonly Via[]): string {
  const head = lines.find(line => line.tied && line.head !== null)?.head
  return head != null ? nameOf(head) : introducing(act.genesis, act.regs, act.author, act.accountOfAuthor() ?? null, topic, topic, act.at).owner
}

/** `BindRegister.beganWith` once a rebind says `initialState` (or nothing of it). */
function beganWith(bound: BindRegister, { initialState }: { readonly initialState?: unknown }): Pick<BindRegister, 'beganWith'> {
  const before = bound.beganWith
  if (initialState === undefined || sameValue(initialState, bound.initialState)) return before === undefined ? {} : { beganWith: before }
  return { beganWith: Object.fromEntries(bound.topics.filter(t => !isTemplate(t)).map(t => [t, before !== undefined && Object.hasOwn(before, t) ? before[t] : bound.initialState])) }
}

/** Whether a binding follows the line that `said` names, and stands where it says. */
const sameLine = (bound: BindRegister, said: { readonly follows?: FollowedLine }): boolean => {
  const { withdrawn: _, ...line } = bound.follows ?? {}
  return sameValue(bound.follows === undefined ? null : line, said.follows)
}

/** One of these laws that isn't shown, for some of these topics, of the program with this hash, which goes by all that decides what it does, and not by its module alone. */
function unshownLaw(act: Acting, programHash: string, topics: readonly string[], laws: readonly string[] = []): AuthorityRejected | null {
  const law = laws.find(l => !topics.every(topic => lawShownAt(act.next, programHash, l, placeOfName(topic))))
  return law === undefined ? null : reject('AUTHORITY_LAW_NOT_SHOWN', `program ${programHash} is not shown to keep law ${law}`)
}
/** The release line that a binding at `place` goes by, with the full name of its source: the nearest one of that name. Null: there is none. */
function lineAt(act: Acting, { follows }: { readonly follows?: FollowedLine }, place: Place): { readonly follows?: FollowedLine } | null {
  if (follows === undefined) return {}
  const source = nearestName(full => act.next.sources.has(full), follows.source, place)
  return source === null ? null : { follows: { ...follows, source } }
}
const unknownLine = ({ follows }: { readonly follows?: FollowedLine }): AuthorityRejected => reject('AUTHORITY_SOURCE', `there is no source ${follows?.source ?? ''} at the place of this binding or above it`)
// One topic of a kind never runs something else than the others: whoever may bind it alone could change its rules alone
function madeByTemplate(act: Acting, topics: readonly string[]): AuthorityRejected | null {
  const of = topics.map(topic => { const t = act.next.templateOf(topic); return t !== undefined && act.next.bindingOf(t)?.domain === act.next.domainOf(topic) ? t : undefined }).find(t => t !== undefined)
  return of === undefined ? null : reject('AUTHORITY_BIND_EXISTS', `${of} is bound, and so is every topic of that name`)
}
/** Why nothing more is shown of this program for what stands at a place: it was convicted there or above, or is shown already. */
function settledLaw(act: Acting, { program, law, at: place }: LawSaid): AuthorityRejected | null {
  return (shownAt(act.next, place).get(shownId(program, law))?.convicted ?? null) !== null ? reject('AUTHORITY_LAW_CONVICTED', 'this program was permanently convicted under this law')
    : lawShownAt(act.next, program, law, place) ? reject('AUTHORITY_LAW_ALREADY_SHOWN', 'this program is already shown under this law') : null
}
/** Put in what the line of a binding has out, in place of what runs there. */
export function installRelease(act: Acting, taken: TakenSources | undefined, a: Extract<AuthorityAssertion, { readonly relation: 'rebind' }>, release: SaidRelease): AuthorityRejected | null {
  const names = a.topics.join(', '), bound = act.next.bindingsOf(a.topics)[0], line = bound?.follows
  if (bound === undefined || !sameNames(bound.topics, a.topics)) return reject('AUTHORITY_REBIND_UNBOUND', `${names} is not bound`)
  if (line === undefined) return reject('AUTHORITY_RELEASE', `${names} follows no release line`)
  const refused = act.takes(a, 'a release')
  if (refused !== null) return refused
  const held = a.topics.find(t => isBindSealed(act.before, t))
  if (held !== undefined) return reject('AUTHORITY_SEALED', `bind on ${held} is sealed`)
  const { module, exportName, imports } = a, { withdrawn: _, ...stands } = line, withdrawn = release.withdrawn
  const programHash = bindingProgramHash({ ...bound, module, exportName, imports }), runs = programHash === bound.programHash
  // Two devices brought it: the second changes nothing
  if (release.seq === line.seq && runs && withdrawn === (line.withdrawn ?? null)) return null
  if (bound.programHash !== a.from.programHash || bound.revision !== a.from.revision) return reject('AUTHORITY_REBIND_STALE', `${names} is no longer ${a.from.programHash} at revision ${a.from.revision}`)
  // The line's row says nothing of words, and whoever brings it may only write: with others nothing would run here any more (`COMMAND_WORDS_NOT_AS_BOUND`)
  if (!sameValue(a.words, bound.words)) return reject('AUTHORITY_RELEASE', `the release declares other words than ${names} is bound with: an administrator has to bind it`)
  const unlike = notReleased(a, release, line, taken?.values)
  if (unlike !== null) return reject('AUTHORITY_RELEASE', unlike)
  if (bindingProgramHash({ ...a, interpreterRef: bound.interpreterRef }) !== programHash || a.interpreter !== bound.interpreter || a.initialState !== undefined || a.follows !== undefined) return reject('AUTHORITY_RELEASE', 'a release changes the program and nothing else')
  const put = (more: Partial<BindRegister>): void => { act.next.setBinding({ ...bound, ...more }) }
  if (withdrawn !== null) {
    if (!runs) return reject('AUTHORITY_RELEASE', `${names} does not run what the line took back`)
    put({ follows: { ...stands, seq: release.seq, withdrawn } })
    return null
  }
  const needs = releaseNeeds(bound, release)
  if (needs.length > 0) return reject('AUTHORITY_RELEASE', `an administrator has to give ${names} what the release needs: ${needs.join(', ')}`)
  const { compatibleSchemaVersions, migrationProgram, stateSchemaVersion } = release, follows = { ...stands, seq: release.seq, stateSchemaVersion }
  if (runs && stateSchemaVersion === line.stateSchemaVersion) { put({ follows }); return null }
  const unshown = unshownLaw(act, programHash, bound.topics, bound.laws)
  if (unshown !== null) return unshown
  const { earlier: _before, ...rest } = bound, made = { ...rest, module, exportName, imports, programHash, follows, takes: { compatibleSchemaVersions, migrationProgram }, revision: bound.revision + 1, sinceMs: act.nowMs }
  act.next.setBinding({ ...made, ...earlierBindings(bound, made, settlesSingly(act.next, bound.domain)) })
  return null
}

/** As whom a key checks laws: the person whose it is, or itself. Null: it is none of the checkers. */
function checkerOf({ before, at }: Acting, { checkers }: LawPolicy, key: PrincipalId): string | null {
  const own = deviceSubjectOf(key), who = actsAs(before, own)
  return who !== null && (checkers === own || subjectsOf(before, own, at).includes(checkers)) ? who : null
}

/** The statements that are judged here. */
export type PlacesSaid =
  | 'bind' | 'rebind' | 'release' | 'unrelease' | 'route' | 'settings' | 'registry_entry' | 'history_retention' | 'law_policy' | 'law_commit' | 'law_show'
  | 'law_convict' | 'hosts'

/** What stands at a place: programs, releases, settings, registries and laws: why `a` can't be, null once it is done, and undefined for a statement of another judge. */
export function judgePlaces(act: Acting, a: Said): AuthorityRejected | null | undefined {
  const { nowMs, next, author, genesis, regs, entry, check } = act
  switch (a.relation) {
    case 'bind': {
      const held = next.bindingsOf(a.topics), place = lowestAbove(a.topics.map(placeOfName))
      const refused = act.takes(a, 'binding a program')
      if (refused !== null) return refused
      // They change together, so they share one history
      const domain = next.domainOf(a.topics[0]!), elsewhere = a.topics.find(t => next.domainOf(t) !== domain)
      if (elsewhere !== undefined) return reject('AUTHORITY_MALFORMED', `${a.topics[0]!} is in the domain ${domain}, and ${elsewhere} in ${next.domainOf(elsewhere)}`)
      const none = a.topics.find(t => isTemplate(t) && templateOf(t.replaceAll('*', '_'), domain) !== t)
      if (none !== undefined) return reject('AUTHORITY_MALFORMED', `no topic of ${domain} fits ${none}`)
      // The interpreter and any registry-named builtins resolve here: their refs are part of the program hash
      const interpreter = a.interpreter ?? DEFAULT_INTERPRETER
      const interpreterRef = registryAt(next, interpreter, nowMs + 1, place)?.ref ?? ''
      const resolvedBuiltins = resolveBindingBuiltins(next, a.builtins, domain, nowMs + 1, place)
      const builtins = 'refused' in resolvedBuiltins ? a.builtins : resolvedBuiltins.builtins
      const programHash = bindingProgramHash({ ...a, builtins, interpreterRef }), line = lineAt(act, a, place)
      // A topic is created once: the same binding again changes nothing, a different one is a rebind's job
      if (held.length === 1 && sameNames(held[0]!.topics, a.topics) && held[0]!.programHash === programHash && sameValue(held[0]!.initialState, a.initialState) && sameLine(held[0]!, line ?? a) && sameNames(held[0]!.laws ?? [], a.laws ?? []) && sameValue(held[0]!.words, a.words)) break
      if (held.length > 0) return reject('AUTHORITY_BIND_EXISTS', `${held.flatMap(b => b.topics).join(', ')} is already bound; change its program with rebind`)
      const made = madeByTemplate(act, a.topics)
      if (made !== null) return made
      const named = interpreterRefusal(next, interpreter, domain, nowMs + 1, place) ?? ('refused' in resolvedBuiltins ? resolvedBuiltins.refused : null)
      if (named !== null) return named
      if (line === null) return unknownLine(a)
      const unshown = unshownLaw(act, programHash, a.topics, a.laws)
      if (unshown !== null) return unshown
      const done = boundBy(act, a, a.laws ?? [])
      if ('code' in done) return done
      next.setBinding({
        topics: a.topics,
        domain,
        module: a.module,
        exportName: a.exportName,
        imports: a.imports,
        builtins,
        initialState: a.initialState,
        ...(a.config === undefined || a.config === null ? {} : { config: a.config }),
        interpreter,
        interpreterRef,
        programHash,
        ...line,
        ...(a.laws === undefined ? {} : { laws: a.laws }),
        ...(a.words === undefined ? {} : { words: a.words }),
        owner: ownerOf(act, a.topics[0]!, done.lines),
        made: done.made,
        revision: 0,
        boundMs: a.topics.map(() => nowMs),
        sinceMs: nowMs,
      })
      break
    }
    case 'rebind': {
      // Judged by what the entry shows (`installRelease`)
      if (a.release !== undefined) break
      const held = next.bindingsOf(a.topics), bound = held[0], place = lowestAbove(a.topics.map(placeOfName))
      const refused = act.takes(a, 'binding a program')
      if (refused !== null) return refused
      if (bound === undefined) return reject('AUTHORITY_REBIND_UNBOUND', `${a.topics.join(', ')} is not bound`)
      if (held.length > 1) return reject('AUTHORITY_BIND_EXISTS', `${held.map(b => b.topics.join(', ')).join(' and ')} are bound apart from each other`)
      const interpreter = a.interpreter ?? DEFAULT_INTERPRETER
      const interpreterRef = registryAt(next, interpreter, nowMs + 1, place)?.ref ?? ''
      const resolvedBuiltins = resolveBindingBuiltins(next, a.builtins, bound.domain, nowMs + 1, place)
      const builtins = 'refused' in resolvedBuiltins ? a.builtins : resolvedBuiltins.builtins
      const programHash = bindingProgramHash({ ...a, builtins, interpreterRef }), line = lineAt(act, a, place)
      // What a topic is held to stays: a rebind can only add to it
      const laws = [...new Set([...bound.laws ?? [], ...a.laws ?? []])].sort()
      if (laws.length > MAX_BIND_LAWS) return reject('AUTHORITY_MALFORMED', `a topic has at most ${MAX_BIND_LAWS} laws`)
      // Already running it: a repeat or a raced twin changes nothing
      if (sameNames(bound.topics, a.topics) && bound.programHash === programHash && (a.initialState === undefined || sameValue(bound.initialState, a.initialState)) && sameLine(bound, line ?? a) && sameNames(bound.laws ?? [], laws) && sameValue(bound.words, a.words)) break
      if (bound.programHash !== a.from.programHash || bound.revision !== a.from.revision) {
        return reject('AUTHORITY_REBIND_STALE', `${bound.topics.join(', ')} is no longer ${a.from.programHash} at revision ${a.from.revision}`)
      }
      const left = bound.topics.filter(t => !a.topics.includes(t)), added = a.topics.filter(t => !bound.topics.includes(t))
      if (left.length > 0) return reject('AUTHORITY_MALFORMED', `what is bound together stays together: name ${left.join(', ')} too`)
      const made = madeByTemplate(act, added)
      if (made !== null) return made
      const named = interpreterRefusal(next, interpreter, bound.domain, nowMs + 1, place) ?? ('refused' in resolvedBuiltins ? resolvedBuiltins.refused : null)
      if (named !== null) return named
      if (line === null) return unknownLine(a)
      const unshown = unshownLaw(act, programHash, a.topics, laws)
      if (unshown !== null) return unshown
      const done = boundBy(act, a, laws)
      if ('code' in done) return done
      next.dropBinding(bound)
      next.setBinding({
        topics: a.topics,
        domain: bound.domain,
        module: a.module,
        exportName: a.exportName,
        imports: a.imports,
        builtins,
        initialState: a.initialState === undefined ? bound.initialState : a.initialState,
        ...beganWith(bound, a),
        ...(a.config === undefined || a.config === null ? {} : { config: a.config }),
        interpreter,
        interpreterRef,
        programHash,
        ...line,
        ...(laws.length === 0 ? {} : { laws }),
        ...(a.words === undefined ? {} : { words: a.words }),
        owner: bound.owner,
        made: done.made,
        revision: bound.revision + 1,
        boundMs: a.topics.map(t => bound.boundMs[bound.topics.indexOf(t)] ?? nowMs),
        sinceMs: nowMs,
        ...earlierBindings(bound, { interpreterRef }, settlesSingly(next, bound.domain)),
      })
      break
    }
    case 'release':
    case 'unrelease': {
      const refused = act.takes(a, a.relation === 'release' ? 'publishing a release' : 'withdrawing a release')
      if (refused !== null) return refused
      if (a.relation === 'release' && a.replaces !== undefined && a.replaces !== releaseDigest(next.releases.get(a.branch))) return reject('AUTHORITY_RELEASE_STALE', `branch ${a.branch} has another release than the one this replaces`)
      if (a.relation === 'release') next.releases.set(a.branch, { treeRoot: a.treeRoot, entry: a.entry, files: a.files, author })
      else next.releases.delete(a.branch)
      break
    }
    case 'route': {
      const refused = act.takes(a, 'routing participants')
      if (refused !== null) return refused
      if (a.branch === null) next.routes.delete(a.key)
      else next.routes.set(a.key, a.branch)
      break
    }
    case 'hosts': {
      const refused = act.takes(a, 'saying which hosts keep the page')
      if (refused !== null) return refused
      next.hosts = a.hosts
      break
    }
    case 'history_retention': {
      const refused = act.takes(a, 'setting how much history is kept')
      if (refused !== null) return refused
      if (a.retention === null) next.historyRetention.delete(a.at); else next.historyRetention.set(a.at, a.retention)
      break
    }
    case 'settings': {
      const begins = !next.settings.has(a.topic), says = Object.entries(a).some(([name, value]) => name !== 'relation' && name !== 'topic' && value !== undefined), place = placeOfDomain(a.topic)
      // Where the log says what holds for `game/*`, whoever may introduce `game/7` begins that domain, with nothing of their own to say
      const refused = act.takes(a, says || begins ? `setting ${a.topic}` : `beginning ${a.topic}`)
      if (refused !== null) return refused
      const unknown = a.allows?.find(name => registryAt(next, name, nowMs + 1, place) === undefined)
      if (unknown !== undefined) return reject('REGISTRY_NAME_UNKNOWN', `no registry entry ${unknown}`)
      // It has begun, and whoever says so again changes nothing
      if (!begins && !says) break
      // Who orders a domain decides what is final there: nobody is named for that by a loan that leaves nothing
      const done = doneBy(act, a, line => a.order === undefined || !line.tied)
      if (done === null) return reject('AUTHORITY_TIED', `who orders ${a.topic} isn't for a tied loan to say: let the person do it whose power it is`)
      const out = begins ? act.decides().beginDomain(next, a, ownerOf(act, a.topic, done.lines), nowMs, done.made) : act.decides().changeSettings(next, a, nowMs + 1, ownOf(regs, place) === '/' ? null : entry.id, done.made)
      if ('code' in out) return reject(out.code, out.reason)
      for (const domain of out.changed) {
        const named = finalityRefusal(next, domain, next.domainFinality.get(domain)!.at(-1)!.verifier, nowMs + 1)
        if (named !== null) return named
      }
      // The order of a domain that names none is one that stands already
      if (out.changed.length > (begins && a.order === undefined ? 1 : 0)) act.refinalized = true
      break
    }
    case 'registry_entry': {
      const refused = act.takes(a, 'changing a registry')
      if (refused !== null) return refused
      if (a.body !== undefined) {
        const bodyRefused = inlineBodyRefusal(a.ref, a.body, PROGRAM_INLINE_MAX_BYTES)
        if (bodyRefused !== null) return bodyRefused
      }
      // An entry keeps its registry: a name means one kind of program for the log's whole life
      const before = registryAt(next, a.name, nowMs + 1, a.at), key = registryKey(a.name, a.at)
      if (before !== undefined && before.registry !== a.registry) return reject('AUTHORITY_MALFORMED', `registry entry ${a.name} is a ${before.registry} entry`)
      next.registry.set(key, withSegment(next.registry.get(key) ?? [], { from: nowMs + 1, registry: a.registry, ref: a.ref, profile: a.profile, made: doneBy(act, a)!.made }))
      break
    }
    case 'law_policy': {
      const refused = act.takes(a, 'setting who checks laws')
      if (refused !== null) return refused
      if (a.policy === null) next.lawPolicy.delete(a.at); else next.lawPolicy.set(a.at, { ...a.policy, checkers: act.whoAt(a.policy.checkers, a.at) })
      break
    }
    case 'law_commit': {
      const policy = lawPolicyAt(next, a.at)
      if (policy === null) return reject('AUTHORITY_LAW_DISABLED', 'no law checkers are enrolled for this place')
      if (checkerOf(act, policy, author) === null) return reject('AUTHORITY_LAW_NOT_CHECKER', 'only an enrolled checker commits to a law check')
      const settled = settledLaw(act, a)
      if (settled !== null) return settled
      const commitKey = lawCommitKey(a, author)
      if (next.lawCommits.has(commitKey)) return reject('AUTHORITY_LAW_ALREADY_COMMITTED', 'this checker already committed for this program and law')
      next.lawCommits.set(commitKey, a.commitment)
      break
    }
    case 'law_show': {
      const key = shownKey(a), target = targetOf(a.at) ?? PAGE, settled = settledLaw(act, a)
      if (settled !== null) return settled
      if (a.by === 'proof') {
        if (!act.holds('bind', target) && !act.holds('govern', target)) return reject('AUTHORITY_UNAUTHORIZED', `showing a law by direct proof requires bind or govern at ${a.at}`)
        if (a.from === undefined || a.lawSpec === undefined || !isLaw(a.lawSpec)) {
          return reject('AUTHORITY_MALFORMED', 'showing a law by proof requires proof hash and lawSpec')
        }
        if (lawId(a.lawSpec) !== a.law) {
          return reject('AUTHORITY_MALFORMED', 'lawSpec does not match law')
        }
        if (check?.lawProof === undefined) {
          throw new FoldInterruptedError({ reason: 'host-fault', detail: 'LAW_PROOF_CHECKER_NOT_LOADED' })
        }
        const verdict = check.lawProof({
          program: a.program,
          law: a.law,
          lawSpec: a.lawSpec,
          proof: a.from,
          ...(a.bound === undefined ? {} : { bound: a.bound }),
        })
        if (verdict === 'pending') {
          throw new FoldInterruptedError({ reason: 'missing-content', missing: [a.from, a.lawSpec.checker, ...(a.bound === undefined ? [] : [a.bound])], detail: `LAW_PROOF_PENDING:${key}` })
        }
        if (verdict !== 'sealed' && !verdict.ok) {
          return reject('AUTHORITY_LAW_PROOF_INVALID', verdict.reason)
        }
        const output = verdict === 'sealed' ? a.output ?? null : verdict.output
        if (a.output !== undefined && output !== a.output) {
          return reject('AUTHORITY_LAW_PROOF_INVALID', 'proof checker output does not match declared output')
        }
        next.shown.set(key, {
          program: a.program, law: a.law, by: 'proof', from: a.from, atMs: nowMs,
          output, marks: null, claims: [], convicted: null,
        })
        break
      }
      if (a.by === 'lemma') {
        if (a.from === undefined || a.from === a.law) return reject('AUTHORITY_MALFORMED', 'a lemma must name another law')
        if (!['read', 'write', 'bind', 'govern'].some(word => act.holds(word, target))) return reject('AUTHORITY_UNAUTHORIZED', 'only a member may apply a lemma')
        if (!lawShownAt(next, a.program, a.from, a.at) || !lawShownAt(next, lemmaProgramId(a.from, a.law), a.law, a.at)) return reject('AUTHORITY_LAW_LEMMA_MISSING', 'both the source law for this program and the lemma must be shown')
        next.shown.set(key, {
          program: a.program, law: a.law, by: 'lemma', from: a.from, atMs: nowMs,
          output: null, marks: null, claims: [], convicted: null,
        })
        break
      }
      // by === 'claims': L + 1 distinct enrolled checkers, each committed first with matching marks for this place
      const policy = lawPolicyAt(next, a.at)
      if (policy === null) return reject('AUTHORITY_LAW_DISABLED', 'no law checkers are enrolled for this place')
      const claims = a.claims ?? [], need = policy.liars + 1, who = new Set<string>()
      if (claims.length < need) return reject('AUTHORITY_LAW_TOO_FEW_CLAIMS', `need at least ${need} distinct enrolled checkers`)
      if (a.from === undefined || a.marks === undefined) return reject('AUTHORITY_MALFORMED', 'claims require proof and marks')
      const output = a.output ?? null
      for (let i = 0; i < claims.length; i++) {
        const c = claims[i]!
        if (i > 0 && claims[i - 1]!.checker >= c.checker) return reject('AUTHORITY_MALFORMED', 'checker claims must be strictly sorted by key')
        const id = principalOf(c.checker), checker = checkerOf(act, policy, id)
        if (checker === null) return reject('AUTHORITY_LAW_NOT_CHECKER', `${id} is not an enrolled checker`)
        who.add(checker)
        const committed = next.lawCommits.get(lawCommitKey(a, id))
        if (committed === undefined) return reject('AUTHORITY_LAW_UNCOMMITTED', `${id} did not commit first`)
        if (committed !== lawCommit(a.law, a.program, a.from, id, a.marks)) return reject('AUTHORITY_LAW_INVALID_CLAIM', 'revealed marks or proof do not match commitment')
        if (!verifyLawClaim(c.checker, genesis.logId, { law: a.law, program: a.program, proof: a.from, marks: a.marks, output }, c.signatureHex)) {
          return reject('AUTHORITY_LAW_INVALID_CLAIM', 'checker claim signature is invalid')
        }
      }
      if (who.size < need) return reject('AUTHORITY_LAW_TOO_FEW_CLAIMS', `need at least ${need} different people among the checkers`)
      next.shown.set(key, {
        program: a.program, law: a.law, by: 'claims', from: a.from, atMs: nowMs,
        output, marks: a.marks, claims: claims.map(c => principalOf(c.checker)).sort(), convicted: null,
      })
      break
    }
    case 'law_convict': {
      // For this place and all below it, whoever showed it there
      const policy = lawPolicyAt(next, a.at)
      if (policy === null) return reject('AUTHORITY_LAW_DISABLED', 'no law checkers are enrolled for this place')
      const need = policy.liars + 1
      if (a.refuters.length < need || a.refuters.length !== a.signatures.length) return reject('AUTHORITY_LAW_TOO_FEW_CLAIMS', `need at least ${need} distinct enrolled checkers to convict`)
      const id = shownId(a.program, a.law), said = [...next.shown].filter(([key]) => key.startsWith(id) && isAtOrBelow(placeOfShown(key), a.at))
      if (said.length === 0) return reject('AUTHORITY_LAW_NOT_SHOWN', 'no shown record exists for this program and law at this place or below it')
      const open = said.filter(([, record]) => record.convicted === null), wrong = open.filter(([, record]) => record.by !== 'lemma' && record.from === a.proof)
      if (open.length === 0) return reject('AUTHORITY_LAW_CONVICTED', 'this program is already convicted under this law')
      if (wrong.length === 0) return reject('AUTHORITY_LAW_INVALID_CLAIM', 'refutation proof does not match the shown record')
      const who = new Set<string>()
      for (let i = 0; i < a.refuters.length; i++) {
        const refuter = a.refuters[i]!, checker = checkerOf(act, policy, principalOf(refuter))
        if (checker === null) return reject('AUTHORITY_LAW_NOT_CHECKER', `${principalOf(refuter)} is not an enrolled checker`)
        who.add(checker)
        if (!verifyLawRefutation(refuter, genesis.logId, { law: a.law, program: a.program, proof: a.proof, reason: a.reason }, a.signatures[i]!)) {
          return reject('AUTHORITY_LAW_INVALID_CLAIM', 'refuter signature is invalid')
        }
      }
      if (who.size < need) return reject('AUTHORITY_LAW_TOO_FEW_CLAIMS', `need at least ${need} different people among the checkers to convict`)
      for (const [key, record] of wrong) next.shown.set(key, { ...record, convicted: { atMs: nowMs, guilty: record.claims, refuters: a.refuters.map(principalOf).sort(), reason: a.reason } })
      break
    }
    default: return void (a.relation satisfies Exclude<Said['relation'], PlacesSaid>)
  }
  return null
}
