import type { Place } from '@chronolog/authority'
import type { KeyHex } from '@chronolog/canonical'
import { FoldInterruptedError, isZkShownProof, type LogEntry, type ShownCheck } from '@chronolog/kernel'
import { putBlobDag } from '@chronolog/records'
import { preloadStateTree } from '@chronolog/state-tree'
import type { ZkSeatRuntime } from '@chronolog/zk-seat'
import { readStatement } from './authority-relations.js'
import { type AuthorityCheck, needsLawProof, needsSources } from './authority-sources.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { type FoldsOnto, holdsOrder, needsMore, setsMore, setsOrder } from './authority-fold.js'
import { InlineGroups, type SaidWho } from './inline-groups.js'
import { lawCommitsAt, lawPolicyAt, lawShownAt, shownAt } from './authority-registers.js'
import { type Law, type LawClaim, lawCommit, type LawPolicy, type LawProofCheckResult, lawProofKey, shownId, type ShownRecord } from './laws.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionChanges, SubmitAuthorityOptions } from './log-session-changes.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { AuthorityFactResult, BatchBindRefused, ShownWithKeys } from './log-session-types.js'

/** `LawPolicy` as an app says it: `checkers` may be several people. */
export type SaidLawPolicy = Omit<LawPolicy, 'checkers'> & { readonly checkers: SaidWho }

/** What `SessionLaws` uses of the session. */
export interface SessionLawsParts extends Pick<SessionBase, 'identity' | 'keyOf' | 'modulePrograms'> {
  readonly host: Pick<SessionHost, 'host'>
  readonly content: Pick<SessionContent, 'fetchContent'>
  readonly publishing: Pick<SessionPublishing, 'publishContent'>
  readonly changes: Pick<SessionChanges, 'submitAuthority'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly judging: Pick<SessionJudging, 'passKeys'>
  readonly lanes: Pick<SessionBatchLanes, 'laneRuntime_' | 'ordersCode_' | 'readyOrders_'>
  readonly life: Pick<SessionLife, 'assertOpen_'>
}

/** Laws and what is shown to satisfy them, and the checks that entries need loaded before they are judged. */
export class SessionLaws {
  readonly #parts: SessionLawsParts

  constructor(parts: SessionLawsParts) {
    this.#parts = parts
  }

  /** Who checks the laws that are asked at `at`, and how many of them may lie (`law_policy`): what is said there or at the nearest place above. Null: nobody. */
  lawPolicy(at: Place = '/'): LawPolicy | null {
    this.#parts.life.assertOpen_()
    const registers = this.#parts.authority.view_?.latest().registers
    return registers === undefined ? null : lawPolicyAt(registers, at)
  }

  /** The `ShownRecord` for `(program, law)` that counts for what stands at `at`, said there or above, or null if never shown. */
  shownLaw(program: string, law: string, at: Place = '/'): ShownRecord | null {
    this.#parts.life.assertOpen_()
    const registers = this.#parts.authority.view_?.latest().registers
    return registers === undefined ? null : shownAt(registers, at).get(shownId(program, law)) ?? null
  }

  /** Whether `program` is currently shown to keep `law` for what stands at `at`, accounting for convictions and transitive lemmas. */
  isLawShown(program: string, law: string, at: Place = '/'): boolean {
    this.#parts.life.assertOpen_()
    const registers = this.#parts.authority.view_?.latest().registers
    return registers !== undefined && lawShownAt(registers, program, law, at)
  }

  /** The `shown` law rows that count for what stands at `at`, one for each program and law, optionally filtered by `program`, `law`, and/or `standingOnly`. */
  shownLaws({ at = '/', ...filter }: { readonly at?: Place; readonly program?: string; readonly law?: string; readonly standingOnly?: boolean } = {}): readonly ShownRecord[] {
    this.#parts.life.assertOpen_()
    const registers = this.#parts.authority.view_?.latest().registers
    if (registers === undefined) return []
    const out: ShownRecord[] = [], rows = shownAt(registers, at)
    for (const id of new Set([...registers.shown.values()].map(({ program, law }) => shownId(program, law)))) {
      const record = rows.get(id)
      if (record === undefined) continue
      if (filter.program !== undefined && record.program !== filter.program) continue
      if (filter.law !== undefined && record.law !== filter.law) continue
      if (filter.standingOnly === true && !lawShownAt(registers, record.program, record.law, at)) continue
      out.push(record)
    }
    return out
  }

  /** Enumerate phase-1 anti-copying commitments (`law_commit`) made at `at`, optionally filtered by `(program, law)`. */
  lawCommits({ at = '/', ...filter }: { readonly at?: Place; readonly program?: string; readonly law?: string } = {}): readonly { readonly shownKey: string; readonly checker: string; readonly commit: string }[] {
    this.#parts.life.assertOpen_()
    const registers = this.#parts.authority.view_?.latest().registers
    if (registers === undefined) return []
    const wantKey = filter.program !== undefined && filter.law !== undefined ? shownId(filter.program, filter.law) : undefined
    return lawCommitsAt(registers, at).filter(({ shownKey }) => wantKey === undefined || shownKey === wantKey)
  }

  /**
   * Say who checks the laws that are asked at `at` and below, and how many of them may lie (`law_policy`); null: whoever stands above does. `checkers` may be several people: then the
   * same entry makes a group of them.
   */
  async setLawPolicy(policy: SaidLawPolicy | null, { at = '/', ...options }: SubmitAuthorityOptions & { readonly at?: Place } = {}): Promise<AuthorityFactResult | BatchBindRefused> {
    const groups = new InlineGroups(this.#parts.authority.view_?.latest().registers), said = policy === null ? null : { ...policy, checkers: groups.name(policy.checkers, at, 'checkers') }
    return this.#parts.changes.submitAuthority([...groups.says, { relation: 'law_policy', at, policy: said }], options)
  }

  /** Phase-1 anti-copying commitment for `(program, law)` by a checker of the place `at` (`law_commit`). */
  async commitLawCheck(
    params: { readonly at?: Place; readonly program: string; readonly law: string; readonly proof: string; readonly marks: string },
    options?: SubmitAuthorityOptions,
  ): Promise<AuthorityFactResult | BatchBindRefused> {
    const commitment = lawCommit(params.law, params.program, params.proof, this.#parts.identity.id, params.marks)
    return this.#parts.changes.submitAuthority([{ relation: 'law_commit', at: params.at ?? '/', program: params.program, law: params.law, commitment }], options)
  }

  /**
   * Unified letting-in call for apps, contracts, and lemmas (`law_show`, Spec 28 §4.2 part 1). It counts for what stands at `at` and below.
   * A proof takes `bind` or `govern` there, claims those who check laws there.
   * - `by: 'proof'`: deterministically loads `LawChecker` from `lawSpec.checker` in CAS and executes
   *   every law-pinned WASI step against `(program, law, from)` on this device first (and on every
   *   syncing device during authority fold); checker arguments come strictly from the law, never
   *   from the submitter.
   * - `by: 'claims'`: submits `L + 1` enrolled checkers' committed + ML-DSA-65 signed reveals.
   * - `by: 'lemma'`: derives `(program, law)` from shown `(program, from)` and shown lemma `(from -> law)`.
   */
  async showLaw(
    params: { readonly at?: Place } & (
      | {
          readonly program: string
          readonly law: string
          readonly lawSpec: Law
          readonly by: 'proof'
          readonly from: string
          /** Where `program` is what a topic is bound to: what that is the hash of (`programToBind`). */
          readonly bound?: Uint8Array
          readonly partition?: 'public' | 'private'
        }
      | {
          readonly program: string
          readonly law: string
          readonly by: 'claims'
          readonly from: string
          readonly marks: string
          readonly output?: string
          readonly claims: readonly LawClaim[]
        }
      | {
          readonly program: string
          readonly law: string
          readonly by: 'lemma'
          readonly from: string
        }
    ),
    options?: SubmitAuthorityOptions,
  ): Promise<ShownRecord> {
    this.#parts.life.assertOpen_()
    const at = params.at ?? '/'
    let output = params.by === 'claims' ? params.output : undefined, bound: string | undefined
    if (params.by === 'proof') {
      const cas = this.#parts.modulePrograms?.options.cas
      if (cas === undefined) throw Object.assign(new Error('AUTHORITY_LAW_PROOF_INVALID: CAS not available on session'), { code: 'AUTHORITY_LAW_PROOF_INVALID' })
      if (params.from === undefined || params.lawSpec === undefined) {
        throw Object.assign(new Error('AUTHORITY_MALFORMED: by: "proof" requires from and lawSpec'), { code: 'AUTHORITY_MALFORMED' })
      }
      const { runLawProofCheck } = await import('./law-proof-runner.js')
      bound = params.bound === undefined ? undefined : (await putBlobDag(cas, params.bound, params.partition ?? 'public')).hash
      const verdict = await runLawProofCheck(
        {
          program: params.program,
          law: params.law,
          lawSpec: params.lawSpec,
          proof: params.from,
          ...(bound === undefined ? {} : { bound }),
        },
        {
          cas,
          ...(params.partition === undefined ? {} : { partition: params.partition }),
          fetchMissing: (hashes, isPublic) => this.#parts.content.fetchContent(hashes, undefined, { isPublic }).then(() => undefined),
        },
      )
      if (verdict === 'pending' || verdict === 'sealed') throw Object.assign(new Error('AUTHORITY_LAW_PROOF_MISSING: this device lacks part of what the check takes'), { code: 'AUTHORITY_LAW_PROOF_MISSING' })
      if (!verdict.ok) {
        throw Object.assign(new Error(`AUTHORITY_LAW_PROOF_INVALID: ${verdict.reason}`), { code: 'AUTHORITY_LAW_PROOF_INVALID', detail: verdict.reason })
      }
      if (verdict.output !== null) output = verdict.output
      this.#lawProofCache.set(lawProofKey({ program: params.program, law: params.law, proof: params.from, ...(bound === undefined ? {} : { bound }) }), verdict)
      await this.#ensureLawProofCheck()
      if (params.partition !== 'private' && this.#parts.host.host !== null) {
        const toPublish = [params.from, params.lawSpec.checker, ...(bound === undefined ? [] : [bound])]
        await this.#parts.publishing.publishContent(toPublish).catch(() => undefined)
      }
    }
    const assertion: AuthorityAssertion = params.by === 'claims'
      ? {
          relation: 'law_show',
          at,
          program: params.program,
          law: params.law,
          by: 'claims',
          from: params.from,
          marks: params.marks,
          claims: [...params.claims].sort((a, b) => (a.checker < b.checker ? -1 : a.checker > b.checker ? 1 : 0)),
          ...(output === undefined ? {} : { output }),
        }
      : params.by === 'lemma'
        ? { relation: 'law_show', at, program: params.program, law: params.law, by: 'lemma', from: params.from }
        : {
            relation: 'law_show',
            at,
            program: params.program,
            law: params.law,
            by: 'proof',
            from: params.from,
            lawSpec: params.lawSpec,
            ...(bound === undefined ? {} : { bound }),
            ...(output === undefined ? {} : { output }),
          }
    const res = await this.#parts.changes.submitAuthority([assertion], options)
    if (!res.ok) throw Object.assign(new Error(`${res.code}: ${'reason' in res ? res.reason : ''}`), { code: res.code })
    return this.shownLaw(params.program, params.law, at)!
  }

  /** Permanently convict what was falsely shown at `at` and below, by `L + 1` checkers of that place (`law_convict`). */
  async convictLaw(
    { at = '/', ...params }: {
      readonly at?: Place
      readonly program: string
      readonly law: string
      readonly proof: string
      readonly reason: string
      readonly refuters: readonly KeyHex[]
      readonly signatures: readonly string[]
    },
    options?: SubmitAuthorityOptions,
  ): Promise<ShownRecord> {
    this.#parts.life.assertOpen_()
    const res = await this.#parts.changes.submitAuthority([{ relation: 'law_convict', at, ...params }], options)
    if (!res.ok) throw Object.assign(new Error(`${res.code}: ${'reason' in res ? res.reason : ''}`), { code: res.code })
    // It may stand below `at` alone
    return [...this.#parts.authority.view_!.latest().registers.shown.values()].find(r => r.program === params.program && r.law === params.law && r.from === params.proof && r.convicted !== null)!
  }

  /** Judges what an entry brings of other logs (docs/SHOWN.md). Most pages have none, so its code comes with the first such entry (`readyFor`). */
  shownCheck_: AuthorityCheck | null = null
  readonly sources_: ShownCheck = { take: (...given) => this.#checkSources().take(...given), source: (...said) => this.#checkSources().source(...said), seated: (...given) => this.#checkSources().seated(...given) }
  #checkSources(): ShownCheck {
    if (this.shownCheck_ === null) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_NOT_LOADED' })
    return this.shownCheck_
  }

  /** What this device itself is about to write of another log. */
  takeShown_(shown: ShownWithKeys | undefined, says: LogEntry['says'] = []): Promise<void> {
    if (shown !== undefined) this.#parts.judging.passKeys(shown.keys)
    return this.readyFor_([{ shown: shown?.rows ?? [], says }])
  }

  /** Lazily loaded Plonky3 BLAKE3 STARK verifier (`zk-seat.wasm`), null until an entry carries a `proof: ['zk', ...]` part. */
  zkRuntime_: ZkSeatRuntime | null = null
  /** What each `law_show` (`by: 'proof'`) of the log came to, by `lawProofKey`. All stay: a fold of the rules that lacked one would wait for it, and it can't ask. */
  readonly #lawProofCache = new Map<string, Exclude<LawProofCheckResult, string>>()

  async #ensureLawProofCheck(): Promise<void> {
    if (this.shownCheck_ === null) this.shownCheck_ = (await import('./shown-check.js')).shownCheck(this.#parts.keyOf)
    if (this.shownCheck_.lawProof === undefined) {
      this.shownCheck_ = {
        ...this.shownCheck_,
        // A session opened without `modules` (e.g. a host keyring) has no CAS and runs no topic programs;
        // treat proof checks as sealed there so authority folds don't stall on LAW_PROOF_PENDING.
        lawProof: input => this.#lawProofCache.get(lawProofKey(input)) ?? (this.#parts.modulePrograms === null ? 'sealed' : 'pending'),
      }
    }
  }

  /** Before these are folded, onto such registers: the code that judges them is here, which a fold can't wait for. */
  async readyFor_(entries: readonly Pick<LogEntry, 'shown' | 'says'>[], registers?: FoldsOnto): Promise<void> {
    if (this.#parts.lanes.laneRuntime_ === null && (this.#parts.lanes.ordersCode_ !== null || entries.some(setsOrder) || (registers !== undefined && holdsOrder(registers)))) await this.#parts.lanes.readyOrders_()
    const decides = this.shownCheck_?.decides === undefined && ((registers !== undefined && needsMore(registers)) || entries.some(setsMore))
    const provingLaw = entries.some(needsLawProof)
    if (this.shownCheck_ === null && (decides || provingLaw || entries.some(needsSources))) this.shownCheck_ = (await import('./shown-check.js')).shownCheck(this.#parts.keyOf)
    if (decides) this.shownCheck_ = { ...this.shownCheck_!, decides: await import('./authority-decides.js') }
    if (provingLaw) {
      await this.#ensureLawProofCheck()
      const cas = this.#parts.modulePrograms?.options.cas
      if (cas !== undefined) {
        for (const e of entries) {
          for (const s of e.says) {
            if (s.relation !== 'law_show') continue
            const a = readStatement(s.relation, s.value)
            if (a === null || a.relation !== 'law_show' || a.by !== 'proof' || a.from === undefined || a.lawSpec === undefined) continue
            const asked = { program: a.program, law: a.law, lawSpec: a.lawSpec, proof: a.from, ...(a.bound === undefined ? {} : { bound: a.bound }) }, cacheKey = lawProofKey(asked)
            if (this.#lawProofCache.has(cacheKey)) continue
            const { runLawProofCheck } = await import('./law-proof-runner.js')
            const verdict = await runLawProofCheck(
              asked,
              { cas, fetchMissing: (hashes, isPublic) => this.#parts.content.fetchContent(hashes, undefined, { isPublic }).then(() => undefined) },
            )
            // What is missing may be here next time
            if (verdict !== 'pending' && verdict !== 'sealed') this.#lawProofCache.set(cacheKey, verdict)
          }
        }
      }
    }
    if (this.zkRuntime_ === null && entries.some(e => e.shown.some(s => isZkShownProof(s.proof)))) {
      this.zkRuntime_ = await (await import('@chronolog/zk-seat')).loadZkSeat()
    }
    if (entries.some(e => e.shown.length > 0)) {
      await preloadStateTree()
    }
  }
}

/** What `LogSession` hands on to `SessionLaws`. */
export type SessionLawsCalls = Pick<SessionLaws, 'lawPolicy' | 'shownLaw' | 'isLawShown' | 'shownLaws' | 'lawCommits' | 'setLawPolicy' | 'commitLawCheck' | 'showLaw' | 'convictLaw'>
