/** What this device claims of the steps that it ran. Loaded with the first of them. */
import { hexToBytes } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import { claimNote } from '@chronolog/derivations'
import { computingFuel, DEFAULT_COST_SCHEDULE, meteredUsage, type EntryStatement } from '@chronolog/kernel'
import type { DerivationAnswer } from '@chronolog/materializer/derivation-table'
import { parseCasRef } from '@chronolog/records'
import { domainLabel } from './domain-records.js'
import { walkContent } from './log-content-probe.js'
import type { ClaimsTaken, OwedClaims } from './claims-needed.js'
import { canIAttest, claimAllowed, claimedBy, type LogSessionDerivationsAccess } from './log-session-derivations.js'

type Claiming = Pick<LogSessionDerivationsAccess, 'domainSpecs' | 'claimed' | 'worthLeft'>

/** Where the readers of `domain` will find `roots`, of which at most `most` bytes may be new to them. Nothing is sent. In a private domain the sealed copies are made, under the key of `atMs`. */
async function claimable(session: Claiming, domain: string, roots: readonly string[], most: number, atMs: number): Promise<readonly string[] | null> {
  const cas = session.claimed.cas()!
  if (domainLabel(session.domainSpecs.get(domain)) !== 'public') {
    try {
      await session.claimed.states.sealOlder(domain)
      const made = await session.claimed.states.sealContent(domain, session.claimed.states.key(domain, session.claimed.states.epochOf(domain, atMs)!), roots, most)
      if (made === null) return null
      session.claimed.states.parts(domain).put(made.nodes)
      session.claimed.states.places(domain).tell(made.places, made.nodes.map(node => node.hash))
      return roots.map(root => made.places.get(root)!)
    } catch (error) {
      // Without it the write goes without a claim
      throwHostFault(error)
      return null
    }
  }
  return (await walkContent(cas, roots, session.claimed.hostHolds, Infinity, most)).capped ? null : roots
}

/**
 * So many bytes are worth sending for a claim, whatever its run took, and so many more for each fuel it computed for (10,000 instructions of WebAssembly): about
 * what a phone sends in the time it takes to run them. Beyond that it is quicker for everybody to run it. What a run wrote is no work here: it is what would be
 * sent, and would always pay for itself. What a claim names goes out whole, with what runs before it left that nobody claimed: so what those were worth counts too
 * (`worthLeft`), and whoever takes it is spared all of them.
 */
const CLAIM_BYTES = 64 * 1024, CLAIM_BYTES_PER_FUEL = 64
/** The same for a build of a program: what a phone sends in about a second. Making one takes seconds even of a compiler's 90 MB, and that build has 250 MB. */
const CLAIM_BUILD_BYTES = 4 * 1024 * 1024

/**
 * The claim for `answer`, which this device executed as of `atMs` for the entry `of`: what it says of the run besides the output is the read set (`reads`), for a
 * machine run the pages it touched (`hotPages`, advice a replica that runs the next step prefetches by; no claim key, output or read set commits to it:
 * docs/LAZY_MEMORY.md, D), and in a private domain where the sealed copies of output and read set lie (`sealed`). Null for a run whose content is new to the
 * others and more than it is worth, unless `anySize`: then somebody who runs nothing waits for it.
 */
async function claimFor(session: Claiming, domain: string, a: DerivationAnswer, atMs: number, of: string, anySize: boolean): Promise<EntryStatement | null> {
  const isPublic = domainLabel(session.domainSpecs.get(domain)) === 'public'
  const hotPages = isPublic ? a.hotPagesRef : undefined, roots = [a.outputRoot, a.readsRoot, ...hotPages === undefined ? [] : [hotPages]].map(parseCasRef)
  const worth = (session.worthLeft.get(domain) ?? 0) + CLAIM_BYTES + CLAIM_BYTES_PER_FUEL * (a.usage === undefined ? 0 : computingFuel(meteredUsage(a.usage), DEFAULT_COST_SCHEDULE))
  const lie = await claimable(session, domain, roots, anySize ? Infinity : worth, atMs)
  if (lie === null) { session.worthLeft.set(domain, worth); return null }
  session.worthLeft.delete(domain)
  return claimNote({
    kind: 'execution', derivationHash: a.keys.drvHash, outputRoot: a.outputRoot, runtime: a.profile,
    // `of`: which entry's command it ran. Who is no member claims only for their own (`#guestOf` in the service)
    context: { reads: a.readsRoot, ...(hotPages === undefined ? {} : { hotPages }), ...(isPublic ? {} : { sealed: lie }), of },
  })
}

/**
 * Sign and queue the claims that `OwedClaims` gave out: one entry with nothing but claims per domain. Returns how many claims it queued.
 * Where that fails, those that went into no entry are owed on.
 */
export async function claimTaken(session: LogSessionDerivationsAccess, owed: OwedClaims, { runs, builds }: ClaimsTaken): Promise<number> {
  const over = new Set<string>()
  try { return await claimAll(session, owed, { runs, builds }, over) } catch (error) {
    for (const [key, { anySize: _, ...run }] of runs) if (!over.has(run.domain)) owed.back(key, run)
    for (const [key, build] of builds) if (!over.has(build.domain)) owed.built(key, build)
    throw error
  }
}

/** `over`: takes the domains whose entry is made. */
async function claimAll(session: LogSessionDerivationsAccess, owed: OwedClaims, { runs, builds }: ClaimsTaken, over: Set<string>): Promise<number> {
  const mine = session.identity.id, byDomain = new Map<string, EntryStatement[]>(), notesOf = (domain: string): EntryStatement[] => {
    let notes = byDomain.get(domain)
    if (notes === undefined) byDomain.set(domain, notes = [])
    return notes
  }
  for (const [key, { anySize, ...run }] of runs) {
    if (!session.domainSpecs.has(run.domain) || claimedBy(session, run).has(mine)) continue
    const claim = await claimFor(session, run.domain, run.answer, session.now(), run.factId, anySize)
    if (claim === null) owed.back(key, run, true)
    else notesOf(run.domain).push(claim)
  }
  // A build is a derivation too: its key, the program it gave, the build format
  for (const [key, { domain, programRef, format }] of builds) {
    const spec = session.domainSpecs.get(domain)
    if (spec === undefined || domainLabel(spec) !== 'public') continue
    if (session.derivationClaims?.claims(key, 'public').some(c => session.claimFacts.has(c.factId) && c.runtime === format && c.outputRoot === programRef && claimAllowed(session, c)) === true) continue
    if (await claimable(session, domain, [parseCasRef(programRef)], CLAIM_BUILD_BYTES, session.now()) === null) continue
    notesOf(domain).push(claimNote({ kind: 'execution', derivationHash: key, outputRoot: programRef, runtime: format }))
  }
  let queued = 0
  for (const [domain, claims] of byDomain) {
    if (claims.length === 0) continue
    const at = session.now(), notes = [...claims, ...session.guestCredentialNotes(session.domainSpecs.get(domain)!)]
    if (!canIAttest(session, { by: mine, head: { log: hexToBytes(session.logId), domain, by: hexToBytes(mine), at }, notes, family: null })) continue
    await session.commitAuthored(domain, { at, notes })
    over.add(domain)
    queued += claims.length
  }
  return queued
}
