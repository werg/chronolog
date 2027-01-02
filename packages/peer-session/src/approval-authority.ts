/** What an entry of the log's authority changes, as the approval window shows it (docs/APPROVALS.md). One statement each, as two would hide one behind the other; of rules any number, all shown in full. */
import type { SignerChange } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, bytesToHex, utf8 } from '@chronolog/canonical'
import { decodeEntry, encodeKernelCbor, readEntry, type EntryStatement, type RootVote } from '@chronolog/kernel'
import { casRef, computeBlobDagHash, computeCasHash, encodeTreeNode } from '@chronolog/records'
import { MAX_APPROVAL_SKEW_MS, type EntryAsked, type EntryReader, type ReadWrite as Write } from './approval-entry.js'
import type { ShownChange } from './approval-view.js'
import { NotShown, type ObjectReader } from './approval-window.js'
import { readStatement } from './authority-relations.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { deviceNumber, deviceNumberTopic } from './device-number.js'
import { readProgram, readProposal, readRelease, type BoundProgram } from './named-bytes.js'
import { ruleWarnings } from './log-session-rules.js'
import { NO_NUMBERS, NumberAttempts, NumberError, type NumberHistory } from './short-number.js'

type Said<Relation extends AuthorityAssertion['relation']> = Extract<AuthorityAssertion, { readonly relation: Relation }>

const inWords = (of: unknown): string => JSON.stringify(of, (_, v: unknown) => (v instanceof Uint8Array ? bytesToHex(v) : typeof v === 'bigint' ? String(v) : v), 2) ?? 'nothing'
/** A value as its text, where it is another than before. */
const valueChange = (name: string, before: unknown, after: unknown): ShownChange[] => {
  const bytes = (v: unknown) => (v === undefined || v === null ? null : utf8(inWords(v))), a = bytes(before), b = bytes(after)
  if ((a === null && b === null) || (a !== null && b !== null && bytesToHex(encodeKernelCbor(before)) === bytesToHex(encodeKernelCbor(after)))) return []
  return [{ name, how: a === null ? 'added' : b === null ? 'removed' : 'changed', open: async () => ({ before: a, after: b }) }]
}
/** Bytes named by some id, before and after. Read at once: what can't be read must stop the approval, not surprise whoever opens it. */
async function bytesChange(name: string, before: string | undefined, after: string | undefined, read: (id: string) => Promise<Uint8Array>, note?: string): Promise<ShownChange[]> {
  if (before === after) return []
  const bytes = async (id: string | undefined) => (id === undefined ? null : read(id)), [a, b] = await Promise.all([bytes(before), bytes(after)])
  return [{ name, how: a === null ? 'added' : b === null ? 'removed' : 'changed', ...(note === undefined ? {} : { note }), open: async () => ({ before: a, after: b }) }]
}
const eachName = (a: Readonly<Record<string, unknown>>, b: Readonly<Record<string, unknown>>): string[] => [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()

async function release({ branch, treeRoot, entry, files, replaces }: Said<'release'>, object: ObjectReader): Promise<Write> {
  if (replaces === undefined) throw new NotShown('This doesn\'t say what it takes the place of, so nobody can see what changes.')
  const before = readRelease(await object({ sha256: replaces }))
  if (before === null) throw new NotShown('What is published now can\'t be read.')
  const was = before.files ?? {}, file = (sha256: string) => object({ sha256 })
  // Programs read a release by its tree, and browsers by its files: both have to be the same
  const refs = await Promise.all(Object.entries(files).map(async ([path, f]) => [path, casRef(computeBlobDagHash(await file(f.hash)))] as const))
  if (casRef(computeCasHash(...treeOf(refs))) !== treeRoot) throw new NotShown('The page says two different things about what is to be published. Nothing was approved.')
  const changes = (await Promise.all(eachName(was, files).map(async path => {
    const [a, b] = [was[path], files[path]], type = a !== undefined && b !== undefined && a.type !== b.type ? `(${a.type} → ${b.type})` : undefined
    return a?.hash === b?.hash ? (type === undefined ? [] : valueChange(path, a, b)) : bytesChange(path, a?.hash, b?.hash, file, type)
  }))).flat()
  return {
    title: `Publish on ${branch}?`, yes: 'Publish it', changes,
    facts: [['Branch', branch], ['Opens with', entry], ['Files', String(Object.keys(files).length)]],
    ...(changes.length === 0 ? { warnings: ['No file changes.'] } : {}),
  }
}
const treeOf = (entries: readonly (readonly [string, string])[]): [Uint8Array, readonly string[]] => {
  const { bytes, links } = encodeTreeNode({ format: 'chronolog-tree/v1', entries: Object.fromEntries(entries) })
  return [bytes, links]
}

/** Another program for topics, or their first. */
async function program(a: Said<'bind'> | Said<'rebind'>, object: ObjectReader): Promise<Write> {
  if ('release' in a && a.release !== undefined) throw new NotShown('A release of a line that is followed comes in without an approval.')
  let was: BoundProgram | null = null
  if (a.relation === 'rebind') {
    was = readProgram(await object({ program: a.from.programHash }))
    if (was === null) throw new NotShown('The program that runs now can\'t be read.')
  }
  const source = (module: string) => object({ module }), topics = a.topics.join(', ')
  return {
    title: `${was === null ? 'Start' : 'Change'} the program of ${topics}?`, yes: was === null ? 'Start it' : 'Change it',
    facts: [['For', topics], ['Runs under', a.interpreter ?? 'the usual interpreter'], ['Is now', a.relation === 'rebind' ? a.from.programHash : 'nothing'],
      ['Takes releases from', a.follows === undefined ? 'nowhere' : `${a.follows.source}, at ${a.follows.path.join(' / ')}, after number ${a.follows.seq}`]],
    warnings: ['A program decides alone what may be written there, and by whom.', ...(a.follows === undefined ? [] : ['Each later release from there runs without asking you.'])],
    changes: [
      ...await bytesChange('Program', was?.module, a.module, source),
      ...(await Promise.all(eachName(was?.imports ?? {}, a.imports).map(name => bytesChange(name, was?.imports[name], a.imports[name], source, '(it imports this)')))).flat(),
      ...valueChange('What it exports', was?.exportName, a.exportName), ...valueChange('Built-in parts', was?.builtins, a.builtins),
      // (the program that runs now is known by its hash alone, and that says nothing of words)
      ...valueChange('Words of its own that people can be given', null, a.words),
      ...valueChange('Settings', was?.config, a.config), ...valueChange('Begins with', null, a.initialState),
    ],
  }
}

const placeName = (at: string): string => (at === '/' ? 'the whole log' : at)
const days = (ms: number): string => (ms % 86_400_000 === 0 ? `${ms / 86_400_000} days` : `${ms / 60_000} minutes`)
/** Who has to agree, by one way of a rule. Every part of it stands here, and one that this window doesn't know can't pass unseen. */
function wayFacts(way: Said<'rule'>['ways'][number]): string {
  if (way === 'here') return 'whoever was given this right there or below'
  if (way === 'above') return 'whoever governs above that place'
  if (way === 'named') return 'whoever was given the right to read by name'
  const { of, need, least, each, acts, keys, notAuthor, together, from, voteMs, waitMs, stop, votes, fallback, ...rest } = way.agree
  if (Object.keys(rest).length > 0) throw new NotShown('This rule says something that this window doesn\'t know.')
  const part = typeof need === 'object' ? `more than ${need.part[0]}/${need.part[1]} ${need.of === 'all' ? 'of all of them' : 'of those who say yes or no'}` : need === 'signers' ? 'as many as it takes to change who signs' : `at least ${need}`
  return [`${part}, of:\n${list(of)}`,
    ...(together === true ? [`with their keys on the change itself${from === undefined ? '' : `, asked for by ${from}`}`] : []), ...(from !== undefined && together !== true ? [`asked for by ${from}`] : []),
    ...(keys === undefined ? [] : [`only with: ${keys.join(', ')}`]), ...(acts === undefined ? [] : [`only for: ${acts.join(', ')}`]),
    ...(least === undefined ? [] : [`if at least ${typeof least === 'number' ? least : least.join('/')} of them say something`]), ...(each === undefined ? [] : ['each agent counts for itself']), ...(notAuthor === undefined ? [] : ['whoever asks for it doesn\'t count']),
    ...(voteMs === undefined ? [] : [`they have ${days(voteMs)} to vote`]), ...(waitMs === undefined ? [] : [`it happens ${days(waitMs)} later`]), ...(stop === undefined ? [] : [`these can stop it until then: ${stop.join(', ')}`]),
    ...(votes === undefined ? [] : [`the votes are in ${votes}`]), ...(fallback === undefined ? [] : [`if too few are left: ${fallback.join(', ')}`]),
  ].join('\n')
}

/** Rules that begin or change, and what ends, each with what it says, as one change. */
function rules(of: readonly (Said<'rule'> | Said<'end'>)[]): Write {
  const facts = of.flatMap((a): (readonly [string, string])[] => {
    if (a.relation === 'end') {
      if ('madeBy' in a) return [['Ends all that came by this power or key', a.madeBy], ['Since', new Date(a.since).toISOString()]]
      return [['Ends the rule, power or invitation', a.id]]
    }
    const { at, may, to, ways, fixed, instead } = a
    return [['At', placeName(at)], ['Holds back', may.join(', ')], ...(to === undefined ? [] : [['Only giving it to', to] as const]), ...(ways.length === 0 ? [['Who can do it', 'nobody'] as const] : ways.map(way => ['Who can do it', wayFacts(way)] as const)),
      ...(fixed === true ? [['Can be changed', 'only from above'] as const] : []), ...(instead === undefined ? [] : [['In the place of the rule', instead] as const])]
  })
  const ends = of.every(a => a.relation === 'end')
  return {
    title: ends ? 'End this?' : 'Change who has to agree to changes?', yes: ends ? 'End it' : 'Change it', facts,
    warnings: [
      ...(of.some(a => a.relation === 'end' || a.instead !== undefined) ? ['What a rule asked for that ends here, nobody is asked for any more.'] : []),
      ...(ends ? ['If it is a power, nobody has anything by it any more, nor by what was lent from it. This window can\'t tell which of them a number names.'] : []),
      ...new Set(of.flatMap(a => (a.relation === 'rule' ? ruleWarnings(a) : []))),
    ],
  }
}

/** What stands behind the name of another log. Bindings here can follow it, or the programs of one domain here (`reader`) get rows of it. */
function source({ at, name, rule, domain: reader }: Said<'source'>): Write {
  const here = [['Name here', name], ...(at === '/' ? [] : [['At', at] as const]), ...(reader === undefined ? [] : [['For the programs of', reader] as const])] as const
  if (rule === null) return { title: `No longer go by ${name}?`, yes: 'Go by it no longer', facts: here }
  const { of, ...rest } = rule as { readonly of: readonly [Uint8Array, string] }
  return {
    title: `Change which log ${name} is?`, yes: 'Change it', facts: [...here, ['Log', bytesToHex(of[0])], ['In', of[1]], ['Whose word counts', inWords(rest)]],
    warnings: [reader === undefined ? 'Programs here that follow this name run each release from there without asking you.' : 'What that log says is true for those programs, without asking you.'],
  }
}

const list = (keys: readonly string[]): string => keys.join('\n')
/** One change of who signs, as facts. Every kind there is stands here, so a new one can't pass unseen. */
function signerChange(change: SignerChange): (readonly [string, string])[] {
  if ('remove' in change) return [['No longer signs', list(change.remove)]]
  if ('admit' in change) return [['New device that signs', change.admit], ['With this weight', inWords(change.lists)], ...(change.until === undefined ? [] : [['Until', new Date(change.until).toISOString()] as const])]
  if ('proofs' in change) return [['Passkeys and codes from now on, and no others', Object.entries(change.proofs).map(([key, kind]) => `${kind}: ${key}`).join('\n') || 'none'], ['Helpers', change.helpers === null ? 'none' : inWords(change.helpers)]]
  if ('service' in change) return [['Service', change.service], ['Its place takes', change.with ?? 'nobody']]
  if ('by' in change) return [['Who counts the days', change.by.length < 2 ? change.by[0] ?? 'nobody' : `at least half of these:\n${list(change.by)}`], ['How long', `${change.waitMs / 86_400_000} days`]]
  if ('need' in change) return [['How many devices decide', change.need === null ? 'one owner has it' : String(change.need)]]
  if ('settings' in change) return [['List', change.list], ['Its rules', inWords(change.settings)]]
  if ('distrust' in change) return [['Confirms no more accounts', list(change.distrust)]]
  if ('orders' in change) return [['Who orders', inWords(change.orders)]]
  throw new NotShown('This changes who signs in a way this window doesn\'t know.')
}
const KEYS = 'This window knows keys only by these numbers. Compare each with the one on the device it belongs to: what the page calls it may be wrong.'

async function signers(a: Said<'signers_ask'> | Said<'signers_say'>, object: ObjectReader, log: string): Promise<Write> {
  let { step } = a, changes: readonly SignerChange[], no = false
  if (a.relation === 'signers_ask') changes = a.changes
  else {
    const asked = readEntry(decodeEntry(await object({ entry: a.ask }))), said = asked.says.length === 1 && bytesToHex(asked.head.log) === log ? statementOf(asked.says[0]!) : null
    if (said?.relation !== 'signers_ask' || 'from' in a.word) throw new NotShown('This answers something that can\'t be read.')
    ;({ changes, step } = said)
    no = 'no' in a.word
  }
  // Only that some sign no more and others do in their place
  const swaps = !no && changes.every(change => 'remove' in change || 'admit' in change) && { out: changes.flatMap(change => ('remove' in change ? change.remove : [])), in: changes.flatMap(change => ('admit' in change ? [change.admit] : [])) }
  return {
    ...(swaps !== false ? { swaps } : {}),
    title: no ? 'Stop this change of who signs?' : 'Change who signs for this log?', yes: no ? 'Stop it' : 'Change it',
    facts: [...changes.flatMap(signerChange), ['After change number', String(step.number)]], warnings: no ? [] : [KEYS],
  }
}

/**
 * A vote of the owner's passkey: every log that goes by this one puts out the devices it names, at once, and lets one in for the asking one's lost place (docs/SHOWN.md §1).
 * Nothing else that stands in the state it votes for counts anywhere by it.
 */
async function lockout({ out, root: { through, authority } }: RootVote, { object, now }: EntryAsked): Promise<Write> {
  if (out === undefined || out.devices.length === 0) throw new NotShown('The page doesn\'t say whom this locks out. Nothing was approved.')
  // A state of tomorrow would go over what the owner does until then
  if (authority !== through || through > now + MAX_APPROVAL_SKEW_MS) throw new NotShown('This is about another time than now. Check the clock of this device. Nothing was approved.')
  const devices = out.devices.map(bytesToHex), place = out.place === null ? [] : [bytesToHex(out.place)], one = devices.length === 1
  const words = (await Promise.all([...devices, ...place].map(async id => {
    const name = await object({ name: id }).catch((error: unknown) => { if (error instanceof NotShown) return null; throw error })
    return name === null ? [] : [{ who: `The page calls ${id}`, text: new TextDecoder().decode(name) }]
  }))).flat()
  return {
    swaps: { out: devices, in: place }, title: `Lock out ${one ? 'this device' : `these ${devices.length} devices`}, everywhere, now?`, yes: one ? 'Lock it out' : 'Lock them out',
    facts: [[one ? 'Device' : 'Devices', list(devices)], ['Where', 'here, and wherever people come in by this log'], ...place.map(id => ['Takes its place', id] as const)],
    warnings: [
      'What the page calls a device may be wrong: its number is what counts. Look on the devices that you still have: none of them may have this number.',
      ...(place.length === 0 ? [] : ['The device that takes its place gets in wherever the other one was. That has to be the one in your hand.']),
    ],
    ...(words.length === 0 ? {} : { words }),
  }
}

/** The numbers this window has shown for a log, kept at its own address: opened anew it gives nobody another guess. */
function numbersOf(log: string): NumberAttempts {
  const key = `chronolog/device-numbers/${log}`, kept = localStorage.getItem(key)
  return new NumberAttempts(deviceNumberTopic(log), kept === null ? NO_NUMBERS : JSON.parse(kept) as NumberHistory, history => { localStorage.setItem(key, JSON.stringify(history)) })
}

/** A device that only signed in gets all that its person may do. */
async function confirms(device: string, account: string, object: ObjectReader, log: string): Promise<Write> {
  const shown = { title: 'Confirm that this device belongs to this account?', yes: 'Confirm it' }, may = 'After this it may do all that its person may do there, such as letting people in and removing devices.'
  const facts = [['Account', account], ['Key of the device', device]] as const, numbers = numbersOf(log)
  // Where the other device isn't there, the page has nothing of it to hand over
  const there = await object({ number: device }).catch((error: unknown) => { if (error instanceof NotShown) return null; throw error })
  if (there === null) return { ...shown, facts, warnings: [may, 'Say yes only if you have just signed in on that device yourself. No number was compared, so this window can\'t tell whether it is the one in front of you.'], agreed: () => { numbers.provenOtherwise() } }
  try {
    const { number, attempt } = await deviceNumber(async answer => (answer === null ? there : object({ number: device, answer: bytesToHex(answer) })), device, numbers)
    return { ...shown, facts: [['The other device shows', number], ...facts], warnings: ['Say yes only if the other device shows this very number.', may], agreed: () => { numbers.compared(attempt, true) } }
  } catch (error) {
    if (!(error instanceof NumberError)) throw error
    throw new NotShown(error.code === 'NUMBER_LINK_ONLY' ? 'This was broken off too often: somebody may be in between. Confirm the device with your recovery code or your passkey on that device itself.' : 'The other device shows another number, or none. Nothing was approved.')
  }
}

const statementOf = ({ relation, value }: EntryStatement) => readStatement(relation, value)

export const readAuthority: EntryReader = async asked => {
  const { log, domain, entry, object } = asked
  if (entry.vote !== null) return domain === `votes/${AUTHORITY_DOMAIN}` ? lockout(entry.vote, asked) : null
  if (entry.says.length === 0 || entry.commands.length + entry.expects.length + entry.content.length > 0) return null
  if (domain !== AUTHORITY_DOMAIN) return null
  const [a, ...more] = entry.says.map(statementOf)
  if (a === undefined || more.length > 0) return together([a ?? null, ...more], object, log)
  if (a?.relation === 'propose' || a?.relation === 'voice') {
    let of = a.relation === 'propose' ? a.assertions : null
    if (a.relation === 'voice') {
      const read = readProposal(await object({ sha256: a.proposalId }))
      if (read?.log === log) of = read.says.flatMap(([relation, value]) => readStatement(relation, value) ?? [])
      if (of === null || of.length !== read!.says.length) throw new NotShown('What was proposed can\'t be read.')
    }
    const shown = of === null ? null : await together(of, object, log)
    // Whose word counts for one's own is nothing this window could name
    if (a.relation === 'voice' && typeof a.says === 'object') return null
    const other = a.relation !== 'voice' || a.says === 'yes' ? undefined : a.says === 'no' ? ['Say no to this change?', 'Say no'] as const : a.says === 'stop' ? ['Stop this change?', 'Stop it'] as const : ['Abstain on this change?', 'Abstain'] as const
    if (shown !== null && other !== undefined) return { ...shown, title: other[0], yes: other[1], warnings: ['What is shown here is what somebody proposed.'] }
    return shown && { ...shown, warnings: [...shown.warnings ?? [], 'More than one has to agree to this. It happens with the last yes that it takes, which may be yours.'] }
  }
  return a === null ? null : change(a, object, log)
}

/** What one entry or proposal says. Null: nothing this window knows to show. */
async function together(all: readonly (AuthorityAssertion | null)[], object: ObjectReader, log: string): Promise<Write | null> {
  const ofRules = all.flatMap(a => (a?.relation === 'rule' || a?.relation === 'end' ? [a] : []))
  return ofRules.length === all.length && all.length > 1 ? rules(ofRules) : all.length === 1 && all[0] !== null ? change(all[0]!, object, log) : null
}

/** One statement. Null: nothing this window knows to show. */
async function change(a: AuthorityAssertion, object: ObjectReader, log: string): Promise<Write | null> {
  switch (a.relation) {
    case 'release': return release(a, object)
    case 'unrelease': return { title: `Take back what is published on ${a.branch}?`, yes: 'Take it back', facts: [['Branch', a.branch]] }
    case 'route': return {
      title: 'Change who gets which branch?', yes: 'Change it',
      facts: [['Who', a.key === 'default' ? 'everybody without a rule of their own' : a.key], ['Gets', a.branch ?? 'what everybody gets']],
      ...(a.branch === null ? {} : { warnings: [`What is on ${a.branch} isn't shown here. Unless that branch is guarded too, what they get can change later without asking you.`] }),
    }
    case 'bind': case 'rebind': return program(a, object)
    case 'rule': case 'end': return rules([a])
    case 'source': return source(a)
    case 'admit': return a.as === undefined || !('account' in a.as) || a.at !== '/' || a.hostKeyHex !== undefined ? null : confirms(a.key, a.as.account, object, log)
    case 'signers_ask': case 'signers_say': return signers(a, object, log)
    default: return null
  }
}
