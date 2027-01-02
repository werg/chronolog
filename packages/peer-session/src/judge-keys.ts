/** Key groups and circles, who signs for the log, which other logs it goes by, and who confirms accounts. One of the four judges of what an entry of the authority says (`authority-fold.ts`). */
import { accountSubject, asksForItself, fromOf, namedIn, NEVER, sealed, standsAlone, takesOver, type Vouched } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, bytesToHex, principalOf, sameStep, type PrincipalId } from '@chronolog/canonical'
import { encodeKernelCbor, FoldInterruptedError, SOURCE_TOPICS } from '@chronolog/kernel'
import { isCircle } from '@chronolog/protocol'
import type { Acting } from './authority-acting.js'
import { keepsSetting } from './authority-acts.js'
import { approvedAccount, confirmersOf, epochReaderExpired } from './authority-asked.js'
import { trusting } from './authority-credentials.js'
import { finalityRefusal } from './authority-names.js'
import { domainSourceKey, memberIndex, reject, type AuthorityRejected } from './authority-registers.js'
import type { Said } from './authority-relations.js'
import { can, rulesAsked } from './authority-rights.js'
import { isSeatGroup } from './authority-seats.js'
import { applySigners, endsAfter, ordersAfter } from './authority-signers.js'
import { ageOf, logOf } from './authority-sources.js'
import { changeCircle } from './circles.js'

/** These confirm nobody any more, and `outFromMs`: nobody whom only they confirmed and who came since then is in. */
function distrust(act: Acting, gone: ReadonlySet<string>, outFromMs?: number): void {
  const by = (issuer: PrincipalId | undefined): boolean => gone.has(issuer ?? principalOf(act.genesis.trustedIssuers[0] ?? ''))
  for (const [device, q] of [...act.next.joinRequests]) if (q.accountId !== undefined && by(q.issuer)) act.next.joinRequests.delete(device)
  if (outFromMs === undefined) return
  const { memberOf } = memberIndex(act.next)
  const out = [...act.next.settledJoins].filter(([device, sure]) => {
    const account = act.next.accounts.get(device)
    if (sure || account === undefined || account === act.genesis.creatorAccountId || device === act.creatorKey || !by(act.next.confirmedBy.get(device))) return false
    const who = accountSubject(account)
    // Whoever is in by another log isn't here on an issuer's word
    return (act.regs.seats.get(who)?.since ?? Infinity) * 60_000 >= outFromMs && !(memberOf.get(who) ?? []).some(([set]) => fromOf(set) !== null)
  }).map(([device]) => device).sort()
  for (const device of out) {
    act.removeDevice(device)
    // Nor does it stand for that person any more
    act.next.accounts.delete(device)
  }
  if (out.length > 0) act.narrowed = true
}
/** Nobody is in by this source any more. */
function leaveSource(act: Acting, name: string): void {
  for (const [key, m] of [...act.next.groupMembers]) if (m.seen !== undefined && fromOf(m.group)!.source === name) act.next.groupMembers.delete(key)
  for (const [device, { seats }] of [...act.next.joinRequests]) if (seats?.some(m => fromOf(m.group)!.source === name)) act.next.joinRequests.delete(device)
  act.next.sources.delete(name)
  act.narrowed = true
}
/** Who has a word where `device` takes the page over by its person's sign-in alone; null where it can't (`Confirmers.alone`). */
function vouchedFor(act: Acting, device: PrincipalId): Vouched | null {
  const by = confirmersOf(act.genesis, act.next, act.before, device, act.at)
  return by?.alone === true ? { stops: new Set([...by.keys, ...by.devices, ...by.others]), counts: new Set(by.others), own: new Set(by.devices) } : null
}
/** The takeover of this step never was: all that came by it goes, and how things have to be done is as before. */
function takeBack(act: Acting, step: string): void {
  const taken = act.next.takeovers.get(step)
  if (taken === undefined) return
  act.next.takeovers.delete(step)
  for (const key of taken.out) act.next.revoked.delete(key)
  for (const key of [taken.device, ...taken.came]) if (!act.next.revoked.has(key)) act.removeDevice(key)
  for (const key of taken.grants) act.next.grants.delete(key)
  for (const key of taken.members) act.next.groupMembers.delete(key)
  for (const id of taken.invites) { const invite = act.next.invites.get(id); if (invite !== undefined) act.next.invites.set(id, { ...invite, revoked: true }) }
  for (const id of taken.rules.made) act.endRule(id)
  for (const row of taken.rules.ended) act.next.setRule(row)
  act.next.signersRule = taken.signersRule
  act.narrowed = true
}

/** The statements that are judged here. */
export type KeysSaid =
  | 'group_epoch' | 'circle' | 'group_pseudonyms' | 'wrap_key' | 'member_wrap_key' | 'signers_rule' | 'signers_ask' | 'signers_say' | 'source' | 'seated'
  | 'issuers'

/** Key groups and circles, who signs for the log, which other logs it goes by, and who confirms accounts: why `a` can't be, null once it is done, and undefined for a statement of another judge. */
export function judgeKeys(act: Acting, a: Said): AuthorityRejected | null | undefined {
  const { genesis, regs, author, me, at, before, next, rotated, ruled, boundRedemption, selfAdmission, check, entry, nowMs } = act
  switch (a.relation) {
    case 'group_epoch': {
      if (isSeatGroup(a.group)) return reject('AUTHORITY_MALFORMED', 'such a name is for people\'s secrets')
      // A group a removed device still reads (stale), or whose current epoch a reader's expiry
      // passed (`epochReaderExpired`), may be rekeyed by any writer it holds too: a group only
      // writers hold would otherwise keep writing to the removed or expired one
      const target = `keys:${a.group}`
      const head = regs.groups.get(a.group)
      const healing = (next.staleGroups.has(a.group) || (head !== undefined && !rotated.has(a.group) && epochReaderExpired(genesis, regs, a.group, head.currentEpoch, at))) &&
        act.holds('write', target)
      // Whoever starts a circle starts its first epoch with it, and whoever just left it starts none
      const listed = isCircle(a.group) ? next.circles.get(a.group)?.has(author) === true : undefined
      if (listed === false || (listed === undefined && !act.holds('courier', target) && !healing)) return reject('AUTHORITY_UNAUTHORIZED', `starting an epoch of ${a.group} needs courier on ${target} (or write, for a stale group)`)
      // Whoever starts an epoch knows its key: only a holder of the group's keys
      if (listed === undefined && !can(before, me, 'read', target, at)) return reject('AUTHORITY_UNAUTHORIZED', `group ${a.group} is not this device's to key`)
      const g = next.groups.get(a.group)
      if (rotated.has(a.group)) return reject('AUTHORITY_MALFORMED', `an entry starts one epoch of ${a.group}`)
      if (g?.epochs.has(a.epoch) === true) {
        // There is that key already, so this is no new one, and the rest of the entry holds. Whoever it removes leaves
        // the group without a new key, as after any removal that starts none
        if (ruled.length > 1) break
        return reject('AUTHORITY_MALFORMED', `group ${a.group} has this epoch already`)
      }
      if (g !== undefined && a.number !== undefined) return reject('AUTHORITY_MALFORMED', `only the first epoch of ${a.group} says its number`)
      rotated.set(a.group, a.left ?? '')
      if (g === undefined) {
        next.groups.set(a.group, {
          currentEpoch: a.epoch,
          startedMs: at,
          left: '',
          epochs: new Map([[a.epoch, a.number ?? 1]]),
          pseudonyms: new Map([[a.epoch, new Set(a.pseudonyms)]]),
        })
      } else {
        g.epochs.set(a.epoch, g.epochs.get(g.currentEpoch)! + 1)
        g.currentEpoch = a.epoch
        g.startedMs = at
        g.pseudonyms.set(a.epoch, new Set(a.pseudonyms))
      }
      break
    }
    case 'circle': {
      // Its name is used up with its keys: whoever started it would be back at them, or be handed them as a member
      if (!next.circles.has(a.circle) && regs.groups.has(a.circle)) return reject('AUTHORITY_MALFORMED', `circle ${a.circle} ended: a new one has a new name`)
      const person = (id: PrincipalId): string | undefined => approvedAccount(next, id) ?? next.keyringOwners.get(id)?.accountId
      const mine = person(author)
      const circles = changeCircle(next.circles, author, a, id => mine !== undefined && person(id) === mine)
      if ('reason' in circles) return reject(circles.code, circles.reason)
      next.circles = circles
      break
    }
    case 'group_pseudonyms': {
      const refused = act.need('courier', `keys:${a.group}`, 'listing pseudonyms')
      if (refused !== null) return refused
      if (a.pseudonyms.length === 0) return reject('AUTHORITY_MALFORMED', 'there is no pseudonym to list')
      const listed = next.groups.get(a.group)?.pseudonyms.get(a.epoch)
      if (listed === undefined) return reject('AUTHORITY_MALFORMED', `group ${a.group} has no epoch ${a.epoch}`)
      if (a.pseudonyms.some(h => listed.has(h))) return reject('AUTHORITY_MALFORMED', 'a pseudonym is already listed')
      // Copy on write: earlier registers share this set
      next.groups.get(a.group)!.pseudonyms.set(a.epoch, new Set([...listed, ...a.pseudonyms]))
      break
    }
    case 'wrap_key': {
      // A device that just joined in this fact, or waits as a join request, publishes it too: whoever
      // admits or approves it seals its keys at once
      const joinedHere = (selfAdmission || boundRedemption) && !next.revoked.has(author)
      if (!act.holds('read') && !joinedHere && !next.joinRequests.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'publishing a wrap key needs read')
      next.wrapKeys.set(author, a.wrapKeyHex)
      act.agrees(author)
      break
    }
    case 'member_wrap_key': {
      const refused = act.letting(a.principalHex, "stating a member's wrap key")
      if (refused !== null) return refused
      if (act.isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'only guardians change the recovery keyring')
      if (!next.devices.has(a.principalHex) || next.revoked.has(a.principalHex)) return reject('AUTHORITY_MALFORMED', 'the wrap key must name a current member')
      if (!next.wrapKeys.has(a.principalHex)) next.wrapKeys.set(a.principalHex, a.wrapKeyHex)
      break
    }
    case 'issuers': {
      const refused = act.takes(a, 'saying who confirms accounts')
      if (refused !== null) return refused
      const { trustedIssuers } = trusting(genesis, next), ids = new Set<string>(a.issuers.map(principalOf)), gone = new Set(trustedIssuers.map(principalOf).filter(id => !ids.has(id)))
      if (a.outFromMs !== undefined && gone.size === 0) return reject('AUTHORITY_MALFORMED', 'nobody is out by the word of one who stays')
      distrust(act, gone, a.outFromMs)
      next.issuers = a.issuers
      act.refinalized = true
      break
    }
    case 'signers_rule': {
      const refused = act.takes(a, 'saying how signers make their steps')
      if (refused !== null) return refused
      next.signersRule = a.rule
      break
    }
    case 'source': {
      if (a.domain !== undefined) {
        // What such a log says is true for the domain's programs: so it takes whoever may put another program there
        const refused = act.takes(a, `the source ${a.name} of ${a.domain}`), key = domainSourceKey(a.domain, a.name)
        if (refused !== null) return refused
        if (a.domain === AUTHORITY_DOMAIN || !next.domainFinality.has(a.domain)) return reject('AUTHORITY_UNKNOWN_DOMAIN', `no domain ${a.domain}`)
        if (rulesAsked(before, 'bind', SOURCE_TOPICS + a.name).some(sealed)) return reject('AUTHORITY_SEALED', `bind on ${SOURCE_TOPICS}${a.name} is sealed`)
        if (a.rule === null) {
          if (!next.domainSources.delete(key)) return reject('AUTHORITY_MALFORMED', `no source ${a.name} of ${a.domain}`)
          break
        }
        const value = { name: a.name, ...a.rule }, made = check?.source(value)
        if (made === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_MISSING' })
        if (made === null || made.record === null) return reject('AUTHORITY_MALFORMED', 'this is no rule for a source')
        // By the same rule its record goes on as it was, also where the source had stopped: that takes one that names the step to go on from
        const now = next.domainSources.get(key)
        if (now !== undefined && bytesToHex(encodeKernelCbor(now)) === bytesToHex(encodeKernelCbor(value))) return reject('AUTHORITY_SOURCE', `${a.domain} goes by ${a.name} by this rule already: \`from\` names the step to begin anew at`)
        next.domainSources.set(key, value)
        break
      }
      const refused = act.takes(a, 'going by another log')
      if (refused !== null) return refused
      if (a.rule === null) {
        if (!next.sources.has(a.name)) return reject('AUTHORITY_MALFORMED', `no source ${a.name}`)
        leaveSource(act, a.name)
        break
      }
      const made = check?.source({ name: a.name, ...a.rule })
      if (made === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_MISSING' })
      if (made === null || made.record === null) return reject('AUTHORITY_MALFORMED', 'this is no rule for a source')
      const old = next.sources.get(a.name), same = old !== undefined && logOf(old.record) === logOf(made.record)
      if (!same) {
        // Whoever the other log has in its audiences gets what is granted to them here already
        for (const { subject } of next.grants.values()) if (fromOf(subject)?.source === a.name) {
          if (!act.equals(subject, true)) return reject('AUTHORITY_UNAUTHORIZED', `pointing ${a.name} at another log needs all that ${subject} has here, for as long as it is given`)
        }
        leaveSource(act, a.name)
      }
      next.sources.set(a.name, { record: made.record, lost: same ? old.lost : {}, out: same ? old.out : [], early: same ? old.early : {}, barred: {} })
      // Whoever is in without an end has one from now on, where the word ages
      const age = ageOf(made.record)
      if (same && age !== null) for (const [key, m] of [...next.groupMembers]) {
        if (m.seen !== undefined && fromOf(m.group)!.source === a.name && (m.untilMs ?? NEVER) > at + age) next.groupMembers.set(key, { ...m, untilMs: at + age })
      }
      break
    }
    // Judged once all else is said (`settleSources`)
    case 'seated': break
    case 'signers_ask':
    case 'signers_say': {
      const back = a.relation === 'signers_ask' ? next.takeovers.get(String(a.step.number + 1))?.older ?? [] : []
      const asks = a.relation === 'signers_ask' ? author : next.signersAsks.get(a.ask)?.author, vouched = asks === undefined ? null : vouchedFor(act, principalOf(asks))
      const changes = a.relation === 'signers_ask' ? a.changes : next.signersAsks.get(a.ask)?.changes ?? []
      if (a.relation === 'signers_ask' && !(author in next.signers.devices) && !back.includes(author) && (vouched === null ? asksForItself(a.changes, author) : !takesOver(a.changes, author, vouched.own))) {
        const refused = act.takes(a, 'signing for the log')
        if (refused !== null) return refused
      }
      // Whoever says yes to a takeover was there before, isn't out, and is that person or has no fewer rights
      const taken = next.takeovers.get(String(a.step.number + 1)), whose = taken === undefined ? undefined : next.accounts.get(taken.device)
      const confirms = taken && taken.older.includes(author) && !taken.out.includes(author) && whose !== undefined && (act.ownerOf(author) === whose || act.equals(accountSubject(whose)))
      const out = applySigners(genesis.logId, next, entry.id, me.slice(4), a, nowMs, vouched, new Set(back), confirms)
      if (out === 'confirmed' && taken !== undefined) {
        next.takeovers.delete(String(a.step.number + 1))
        // The ones it put out are gone for good
        for (const key of taken.out) act.removeDevice(key)
        act.narrowed = true
      }
      if (typeof out === 'string') {
        // What can never be done waits for nobody
        if (a.relation === 'signers_ask' && namedIn(a.changes).distrust.some(id => !trusting(genesis, next).trustedIssuers.some(key => principalOf(key) === id))) return reject('SIGNERS_INVALID', 'this one confirms nobody here')
        const ends = a.relation === 'signers_ask' && sameStep(a.step, next.signers.step) ? endsAfter(genesis.logId, next, null, namedIn(a.changes), a.step, nowMs) : null
        if (ends !== null && 'code' in ends) return reject(ends.code, ends.reason)
        break
      }
      if ('code' in out) return reject(out.code, out.reason)
      for (const { number } of out.gone) takeBack(act, String(number))
      // Whoever may sign for the log is somebody's device by more than a sign-in
      for (const key of Object.keys(next.signers.devices).map(principalOf)) if (!(key in regs.signers.devices) && next.settledJoins.get(key) === false) next.settledJoins.set(key, true)
      if (vouched !== null && standsAlone(next.signers, out.step.number)) {
        const device = principalOf(asks!)
        next.takeovers.set(String(out.step.number), {
          device, atMs: nowMs, older: [...vouched.stops].map(principalOf).sort(), out: [], came: [], grants: [], members: [], invites: [], rules: { ended: [], made: [] }, signersRule: next.signersRule,
        })
        for (const change of changes) if ('remove' in change) for (const key of change.remove) { act.putOut(String(out.step.number), principalOf(key)); act.narrowed = true }
      }
      // Who orders goes back too, to what stood before the steps that are gone
      if (out.gone.length > 0) for (const [domain, segments] of [...next.domainFinality]) {
        // A domain that began under a step that is gone is there, and gets the order it has now below
        const stands = segments.filter(({ by }, i) => i === 0 || !('step' in by && out.gone.some(gone => sameStep(gone, by.step))))
        if (stands.length === segments.length) continue
        next.domainFinality.set(domain, stands)
        const { order: _, ...own } = next.settings.get(domain)!, last = stands.at(-1)!
        next.setSettings(domain, last.own === true || keepsSetting(next, domain, 'settings.order') ? { ...own, order: last.verifier } : own)
      }
      const orders = ordersAfter(next, out.orders, out.step, nowMs)
      if ('code' in orders) return reject(orders.code, orders.reason)
      const ends = endsAfter(genesis.logId, next, orders.finality, out, out.step, nowMs)
      if ('code' in ends) return reject(ends.code, ends.reason)
      for (const domain of orders.changed) {
        const refused = finalityRefusal(next, domain, orders.finality.get(domain)!.at(-1)!.verifier, nowMs + 1)
        if (refused !== null) return refused
      }
      for (const topic of Object.keys(out.orders)) next.setSettings(topic, orders.settings.get(topic)!)
      for (const [domain, segments] of [...orders.finality, ...ends]) next.domainFinality.set(domain, segments)
      if (orders.changed.length > 0 || ends.size > 0 || out.gone.length > 0) act.refinalized = true
      // It stays off where another step takes the place of this one: only whoever decides about the rules puts one on
      if (out.distrust.length > 0) {
        const gone = new Set(out.distrust)
        distrust(act, gone)
        next.issuers = trusting(genesis, next).trustedIssuers.filter(key => !gone.has(principalOf(key)))
      }
      break
    }
    default: return void (a.relation satisfies Exclude<Said['relation'], KeysSaid>)
  }
  return null
}
