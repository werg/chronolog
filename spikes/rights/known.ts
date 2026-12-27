import type { Line } from './compare.ts'

type Said = Record<string, string | number | boolean | undefined>
interface About { readonly mode?: string; readonly roles?: readonly string[]; readonly grants: readonly string[]; readonly members: readonly string[]; readonly cuts: readonly string[]; readonly seals: readonly string[]; readonly out?: readonly string[]; readonly invites?: readonly string[]; readonly accounts: readonly string[]; readonly works: readonly string[] }
const about = (l: Line): About | undefined => { try { return JSON.parse((l.detail ?? '').replace(/^.* ON (?=\{"grants")/u, '')) as About } catch { return undefined } }
const who = (l: Line): string => (l.what ?? '').split(' ')[0]!
/** For whom this key or job works. */
const works = (l: Line): string | undefined => about(l)?.works.find(w => who(l).startsWith(w.split('>')[0]!))?.split('>')[1]
const account = (l: Line): string | undefined => works(l) ?? (who(l).startsWith('acct:') ? who(l).slice(5) : about(l)?.accounts.find(a => who(l).startsWith(`pid:${a.split('=')[0]!}`))?.split('=')[1]?.replace('?', ''))
const stranger = (l: Line): boolean => { const a = about(l), p = account(l); return a !== undefined && p !== undefined && a.grants.some(g => g.startsWith('@signed-in')) && !a.accounts.some(x => x.split('=')[1]!.replace('?', '') === p) }

/** The places that nobody changes anything about any more, by what is sealed in these rows. */
const shutBy = (l: Line, place: string): boolean => {
  const at = place === '/' || place === 'page' ? 'page' : /^\S+ |^[a-z]+:/u.test(place) ? place : `topic:${place}`
  return about(l)?.seals.some(s => s === 'govern:page' || s === 'grants:page' || (s.startsWith('grants:') && `${at}/`.startsWith(`${s.slice(7).replace(/\/\*$/u, '')}/`))) ?? false
}
const AT = 1_000_000_000, over = (until: string | undefined): boolean => until !== undefined && Number(until) < AT
const me = (l: Line): string => /=(\S+)/u.exec(l.by ?? '')?.[1] ?? ''
const said = (l: Line, relation: string): Said[] => [...(l.detail ?? '').split(' ON {')[0]!.matchAll(/\{"relation":"[^{}]*(?:\{[^{}]*\}[^{}]*)*\}/gu)].flatMap(m => { try { return [JSON.parse(m[0]) as Said] } catch { return [] } }).filter(a => a['relation'] === relation)
/** `pid:49ec20…` in what is said is `pid:49ec208f5c88` in what stands. */
const stands = (l: Line, a: Said): string | undefined => about(l)?.grants.find(g => { const [subject, at] = g.split(' '); return subject!.startsWith(String(a['subject']).replace('…', '')) && at === `${String(a['role'])}@${String(a['target'])}` })
const ends = (g: string | undefined): string | undefined => g === undefined ? undefined : / until (\d+)$/u.exec(g)?.[1]

/** Whether what today refuses changes nothing for anybody: it stands already, is over, or was never there. */
const nothing = (l: Line): boolean => {
  const note = l.note ?? '', role = /(?:granting|revoking) (?:on )?(\S+)/u.exec(note)?.[1]
  if (note.includes('owner grant')) return said(l, 'grant').some(a => stands(l, a) !== undefined && a['untilMs'] === undefined && ends(stands(l, a)) === undefined)
  const to = /giving \S+ to (\S+) needs/u.exec(note)?.[1]
  if (to !== undefined) return about(l)?.grants.every(g => !g.includes(` ${to}@`)) === true
  if (note.includes('cutting inheritance')) return said(l, 'target_policy').some(a => (about(l)?.cuts.includes(String(a['target'])) ?? false) !== a['inherit'])
  if (/^\S*:? ?banning /u.test(note)) return said(l, 'ban').some(b => about(l)?.out?.includes(String(b['subject']).slice(0, 14)) === b['banned'])
  if (/changing (?:grp:|a group)/u.test(note)) return said(l, 'group_member').some(a => over(String(a['untilMs'])) || (a['remove'] !== true && about(l)?.members.includes(`${String(a['member'])} in ${String(a['group'])}${a['untilMs'] === undefined ? '' : ` until ${String(a['untilMs'])}`}`) === true) || (a['remove'] === true && about(l)?.members.some(m => m.startsWith(`${String(a['member']).replace('…', '')}`) && m.includes(` in ${String(a['group'])} `) && over(ends(m))) === true))
  if (note.includes('revoking')) return said(l, 'revoke_grant').some(a => a['role'] === role && over(ends(stands(l, a))))
  if (/granting on /u.test(note) && said(l, 'revoke_grant').some(a => a['target'] === role && over(ends(stands(l, a))))) return true
  if (/the creator key|admitting a key needs/u.test(note)) {
    // (every key here that it is about stays its person's)
    const here = said(l, 'admit').flatMap(a => { const old = about(l)?.accounts.find(k => k.startsWith(String(a['principalHex']).replace('…', ''))); return old === undefined ? [] : [a['accountId'] === undefined || old.split('=')[1]!.replace('?', '') === a['accountId']] })
    return here.length > 0 && (note.includes('admitting') ? here.some(same => same) : said(l, 'admit').every(a => !about(l)!.accounts.some(k => k.endsWith('=owner') && k.startsWith(String(a['principalHex']).replace('…', ''))) || a['accountId'] === undefined || a['accountId'] === 'owner'))
  }
  if (note.includes('requiring approval')) return said(l, 'admission_mode').some(a => about(l)?.mode?.startsWith(`${String(a['mode'])} `) === true)
  if (note.includes('skip approval')) return about(l)?.mode?.endsWith(` ${String(said(l, 'approval_scope').at(-1)?.['scope'])}`) === true
  if (note.includes('holding every account back')) return said(l, 'approval_scope').some(a => about(l)?.mode?.endsWith(` ${String(a['scope'])}`) === true)
  return note.includes('granting') && said(l, 'grant').some(a => (a['role'] === role || a['target'] === role) && (over(String(a['untilMs'])) || (stands(l, a) !== undefined && ends(stands(l, a)) === (a['untilMs'] === undefined ? undefined : String(a['untilMs'])))))
}
/** Everybody that somebody stands for in these rows: themselves, and the groups that they are in. */
const sets = (l: Line, ...first: string[]): Set<string> => {
  const is = new Set(first)
  for (let size = 0; size !== is.size;) { size = is.size; for (const m of about(l)?.members ?? []) { const [one, , group] = m.split(' '); if (is.has(one!) && !over(ends(m))) is.add(group!) } }
  return is
}
/** Whether a key that is one person's is made another's who has this word there only as the first one has it too. */
const already = (l: Line): boolean => {
  const a = about(l), [, account, place = 'page'] = /binding a key to account (\S+) needs [^\s,]+(?: on (\S+?))?[, ]/u.exec(l.note ?? '') ?? []
  const old = said(l, 'admit').map(s => a?.accounts.find(k => k.startsWith(String(s['principalHex']).replace('…', '')))?.split('=')[1]?.replace('?', '')).find(o => o !== undefined)
  if (a === undefined || account === undefined || old === undefined) return false
  const [is, was] = [sets(l, `acct:${account}`, '@signed-in', '@anyone'), sets(l, `acct:${old}`, '@signed-in', '@anyone')]
  return !a.grants.some(g => { const by = g.split(' ')[0]!; return is.has(by) && !was.has(by) && !over(ends(g)) && (g.includes('@page') || g.split(' ')[1]!.endsWith(`@${place}`)) })
}
/** Whether the role that gets another word had this one before. */
const had = (l: Line): boolean => {
  const word = /a role with (\S+) needs/u.exec(l.note ?? '')?.[1], [role, more] = said(l, 'role')
  return word !== undefined && role !== undefined && more === undefined && about(l)?.roles?.some(r => r.startsWith(`${String(role['name'])}: `) && r.split(' ').slice(1).includes(word)) === true
}
/** Whether the one who says it leaves by the same entry, and all else that it gives is to them. */
const gone = (l: Line): boolean => said(l, 'remove_person').some(a => a['accountId'] === me(l)) && [...said(l, 'grant').map(a => a['subject']), ...said(l, 'group_member').map(a => a['member'])].every(s => s === `acct:${me(l)}`) && !/"relation":"(?:admit|invite|role|capability)"/u.test((l.detail ?? '').split(' ON {')[0]!)
const STANDARD: Record<string, string> = { reader: 'read', courier: 'read courier', writer: 'read write introduce decide', admin: 'read write introduce decide courier admit bind anchor' }
/** Whether each role that it gives is for somebody who loses one here, at the same place, that has all of it for as long. */
const instead = (l: Line): boolean => {
  const caps = (role: unknown): string[] => (STANDARD[String(role)] ?? about(l)?.roles?.find(r => r.startsWith(`${String(role)}: `))?.slice(String(role).length + 2) ?? '?').split(' ')
  return said(l, 'grant').length > 0 && said(l, 'grant').every(g => said(l, 'revoke_grant').some(r => r['subject'] === g['subject'] && r['target'] === g['target'] && Number(ends(stands(l, r)) ?? Infinity) >= Number(g['untilMs'] ?? Infinity) && stands(l, r) !== undefined && caps(g['role']).every(c => caps(r['role']).includes(c))))
}
/** Whether whoever has this role has it no longer than the one who says it governs. */
const meanwhile = (l: Line): boolean => {
  const a = about(l), role = /giving \S+ to (\S+) needs/u.exec(l.note ?? '')?.[1], key = `pid:${(l.by ?? '?').split('=')[0]!}`, end = (row: string): number => Number(ends(row) ?? Infinity)
  if (a === undefined || role === undefined) return false
  // Each set that they are in, until when
  const mine = new Map([`acct:${me(l)}`, '@signed-in', '@anyone', ...[...a.grants, ...a.members].map(r => r.split(' ')[0]!).filter(s => s.startsWith(key))].map(s => [s, Infinity]))
  for (let more = true; more;) {
    more = false
    for (const m of a.members) { const [one, , group] = m.split(' '), until = Math.min(mine.get(one!) ?? 0, end(m)); if (until > (mine.get(group!) ?? 0)) { mine.set(group!, until); more = true } }
  }
  const governs = Math.max(0, ...a.grants.filter(g => g.includes('@page') && (g.includes(' owner@') || a.roles?.some(r => r.startsWith(`${g.split(' ')[1]!.split('@')[0]!}: `) && r.includes('govern')) === true)).map(g => Math.min(mine.get(g.split(' ')[0]!) ?? 0, end(g))))
  return a.grants.every(g => !g.includes(` ${role}@`) || end(g) <= governs)
}
/** Whether every role that it is about stays as it is, or is given to nobody whose time isn't over. */
const idle = (l: Line): boolean => {
  const a = about(l), roles = said(l, 'role'), last = new Map(roles.map(r => [String(r['name']), /"caps":\[([^\]]*)\]/u.exec((l.detail ?? '').split(' ON {')[0]!.split(`"name":"${String(r['name'])}"`).at(-1)!)?.[1]?.replaceAll('"', '').split(',').join(' ') ?? '']))
  return a !== undefined && roles.length > 0 && [...last].every(([name, caps]) => a.roles?.includes(`${name}: ${caps}`) === true || a.grants.every(g => !g.includes(` ${name}@`) || over(ends(g))))
}
/** Whether what today refuses only shortens what somebody has. */
const shorter = (l: Line): boolean => said(l, 'grant').some(a => { const old = stands(l, a); return old !== undefined && Number(ends(old) ?? Infinity) > Number(a['untilMs'] ?? Infinity) })
/** Whether a key that was one person's is made another's. */
const another = (l: Line): boolean => said(l, 'admit').some(a => { const old = about(l)?.accounts.find(k => k.startsWith(String(a['principalHex']).replace('…', ''))); return old !== undefined && old.split('=')[1]!.replace('?', '') !== a['accountId'] })
/** Whether somebody's time in a group only ends earlier. */
const sooner = (l: Line): boolean => said(l, 'group_member').some(a => { const old = about(l)?.members.find(m => m.startsWith(`${String(a['member'])} in ${String(a['group'])}`)); return old !== undefined && Number(ends(old) ?? Infinity) > Number(a['untilMs'] ?? Infinity) })
/** Whether it is about what works for the one who says it. */
const mine = (l: Line): boolean => about(l)?.works.some(w => w.endsWith(`>${me(l)}`) && (l.detail ?? '').split(' ON {')[0]!.includes(w.split('>')[0]!.slice(0, 10))) ?? false

/** Whether it puts somebody out and lets a key in as theirs. */
const outAndIn = (l: Line): boolean => said(l, 'admit').some(a => a['accountId'] !== undefined && (said(l, 'remove_person').some(r => r['accountId'] === a['accountId']) || said(l, 'ban').some(b => b['banned'] === true && b['subject'] === `acct:${String(a['accountId'])}`)))
/** Whether every grant that it makes is taken back by the same entry. */
const takenBack = (l: Line): boolean => said(l, 'grant').length > 0 && said(l, 'grant').every(g => said(l, 'revoke_grant').some(r => ['subject', 'role', 'target'].every(k => r[k] === g[k])))
/** Whether an invitation is open to a role that has this word. */
const invited = (l: Line, word: string): boolean => about(l)?.invites?.some(i => i === 'owner' || (STANDARD[i] ?? about(l)?.roles?.find(r => r.startsWith(`${i}: `)) ?? '').split(' ').includes(word)) === true

/** Differences that are looked into, and why each is there. All others count as unexplained. */
const KNOWN: readonly (readonly [is: (l: Line) => boolean, why: string])[] = [
  [l => l.says === 'state' && l.test.includes('has each topic in the domain') && l.now === '-1', 'a topic with a history of its own below a cut: today it escapes the cut, the rows keep it'],
  [l => l.says === 'state' && / on keys:/u.test(l.what ?? '') && works(l) !== undefined, 'a key that works for somebody reaches group keys only by its topics (a special rule of today, which the rows leave to the runtime)'],
  [l => l.says === 'state' && l.now === '-1' && / (?:admit|govern) on (\S+)$/u.test(l.what ?? '') && shutBy(l, / on (\S+)$/u.exec(l.what!)![1]!), 'a seal is a rule that nobody can meet, for everything below too; today it is asked for beside `admit` and `govern`'],
  [l => l.today === 'ok' && l.now !== 'ok' && /(?:^| )(?:admit|govern) on (\S.*)$/u.test(l.what ?? '') && shutBy(l, / on (\S.*)$/u.exec(l.what!)![1]!), 'a seal of what is given holds for everything below, and for who is let in; today it holds for the grants at this one place'],
  [l => l.today === 'ok' && l.now === 'takes' && l.says.includes('target_policy'), 'a cut takes from everybody above what they have there: whoever governs without having it can not take it by a grant either (known.test.ts)'],
  [l => l.today === 'ok' && l.now === 'door' && /(?:^|\+)(?:role|capability)\b/u.test(l.says), 'every change of what somebody may takes `admit`, also by a role or a word of an app; today those take `govern`'],
  [l => l.says === 'state' && l.today === '-1' && stranger(l), 'a person counts as signed in who has no key here yet'],
  [l => l.now === 'ok' && / needs [a-z]+\.[a-z]+/u.test(l.note ?? ''), 'whoever governs gives any word of an app; today they first give it to themselves by `capability` (known.test.ts)'],
  [l => l.now === 'ok' && / a (?:role|capability) needs govern/u.test(l.note ?? ''), 'a role is a set like any other: whoever lets people in and has all that it gives says what it gives. Today they give the same to each of them, one by one (known.test.ts). One that nobody has stands in no row and is not compared'],
  [l => l.now === 'ok' && (nothing(l) || (/a role with|authority is sealed/u.test(l.note ?? '') && idle(l))), 'it changes nothing for anybody: it stands already, was over when it was said, or was never there'],
  [l => l.now === 'ok' && / for as long as it is given/u.test(l.note ?? '') && shorter(l), 'an end set earlier is a loss, which takes what taking it back takes; today it takes the right until that end'],
  [l => l.now === 'ok' && /^binding this key to account/u.test((l.note ?? '').replace(/^\S+: /u, '')) && / for as long as it is given, which pid:/u.test(l.note ?? ''), 'a key that is made another person\'s loses what it had by the first: that takes having it now, as removing the key does, and not for good (known.test.ts)'],
  [l => l.now === 'ok' && already(l), 'what a key has by one person already, as everybody has who signed in, it does not get by becoming another\'s (known.test.ts)'],
  [l => l.now === 'ok' && mine(l), 'what works for somebody is theirs to change, as far as they have it'],
  [l => l.today === 'ok' && l.now === 'door' && /^(?:(?:person|key) \S+|grp:\S+|@\S+) admit on (?!\/|set )/u.test(l.what ?? '') && l.says.includes('group_member'), 'what somebody gets through a group takes `admit` where they get it, as a grant there does; today it takes `admit` on the page (known.test.ts)'],
  [l => l.today === 'ok' && l.now === 'door' && / admit on \/$/u.test(l.what ?? '') && said(l, 'admit').some(a => about(l)?.out?.includes(`acct:${String(a['accountId'])}`.slice(0, 14)) === true), 'nobody who is banned gets a new key'],
  [l => l.now === 'ok' && said(l, 'revoke_grant').some(a => (l.note ?? '').includes(`changing ${String(a['subject'])} `)), 'what an entry says holds together: what it takes from a group, whoever it puts in there does not get'],
  [l => l.now === 'ok' && / holding every account back/u.test(l.note ?? '') && about(l)?.mode?.startsWith('attested') === true && !l.says.includes('admission_mode'), 'how many wait says nothing where nobody waits: in the rows it is one rule'],
  [l => l.now === 'ok' && gone(l), 'what an entry says holds together: whoever gives themselves something and leaves by the same entry has nothing by it'],
  [l => l.now === 'ok' && / for as long as it is given/u.test(l.note ?? '') && instead(l), 'what an entry says holds together: less than what goes at the same place by the same entry is a loss'],
  [l => l.now === 'ok' && meanwhile(l), 'a role gets another word: that is given to whoever has the role, until they have it no longer, and not for good'],
  [l => l.now === 'ok' && had(l), 'a role that had this word before gets another one: the first is not given again'],
  [l => l.today === 'ok' && l.now === 'rule' && (l.what ?? '').endsWith('enter on /') && /admission_mode|approval_scope/u.test(l.says), 'whoever opens the door to everybody lets everybody in, which takes `admit` as letting one in does; today `govern` alone (a role made for it)'],
  [l => l.now === 'ok' && l.today === 'AUTHORITY_SEALED' && /\bseal\+/u.test(l.says), 'what an entry says holds together: a seal in it is for what comes after the entry, as if it were said last'],
  [l => l.today === 'ok' && l.now === 'nobody' && /\bseal\b/u.test(l.says), 'what an entry says holds together: with a seal in it, too, somebody has to be left who governs; today the seal excuses it'],
  [l => l.today === 'ok' && l.now === 'nobody' && about(l)?.mode === 'approval every' && (/revoke_device|remove_person/u.test(l.says) || another(l)), 'somebody without a key governs nothing where nobody may let them in again; today the last key of the only owner can go (known.test.ts)'],
  [l => l.today === 'ok' && l.now === 'voice' && /revoke_grant|remove_person|revoke_device|ban|group_member|grant|admit/u.test(l.says) && (/"remove":true|"relation":"(?:revoke_|remove_|ban)/u.test(l.detail ?? '') || sooner(l) || shorter(l) || another(l)), 'who is asked is for them to say, also when somebody is taken out from among them; today nothing that is taken away takes a vote (known.test.ts)'],
  [l => l.says.startsWith('revoke_device') && l.today === 'ok' && l.now === 'takes' && l.test.startsWith('approval-rule'), 'governing takes a vote: one alone no longer puts out a key that governs'],
  [l => l.today === 'ok' && l.now === 'door' && outAndIn(l), 'what an entry says holds together: whoever is put out by it gets no key by it'],
  [l => l.now === 'ok' && takenBack(l), 'what an entry says holds together: what it gives and takes back is given to nobody'],
  [l => l.today === 'ok' && l.now === 'takes' && l.says.includes('remove_person') && said(l, 'remove_person').some(r => about(l)?.works.some(w => w.endsWith(`>${String(r['accountId'])}`))), 'what works for somebody goes with them: that takes having what it has, as removing it does. In a real log such a key has no more than its person'],
  [l => l.today === 'ok' && l.now === 'gives' && l.says.includes('target_policy') && invited(l, (l.what ?? '').split(' ')[0]!), 'a cut keeps things back from whoever takes an open invitation, too: who lifts it gives them that (known.test.ts)'],
  [l => l.today === 'ok' && l.now === 'voice' && l.says.includes('admit') && (l.what ?? '').startsWith('key '), 'a key for somebody who is asked takes a vote also while they can\'t read yet; today the vote is asked for when they can'],
]
export const why = (l: Line): string | undefined => KNOWN.find(([is]) => is(l))?.[1]
