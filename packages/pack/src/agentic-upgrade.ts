/**
 * Agentic Upgrade Planner & Safe Execution Loop (docs/SOVEREIGN_UPDATES.md).
 *
 * Connects quorum-verified `UpdatePushBundle`s and advisories to an installed log's live bindings:
 *   1. `buildAgenticUpgradePlan`: classifies every update into `'auto-apply-safe'`,
 *      `'needs-approval'`, `'blocked'`, or `'halted-yanked'`, and emits machine-actionable JSON
 *      notifications tailored for autonomous and coding agents.
 *   2. `dryRunAgenticUpgrade`: tests candidate reducers and `migrationProgram`s against a live
 *      state snapshot inside an isolated in-memory Chronolog sandbox BEFORE touching the real log.
 *   3. `applyAgenticUpgrade`: executes approved or policy-permitted upgrades atomically with a
 *      persisted `UpgradeAuditRecord` trail and automatic rollback if post-upgrade checks fail.
 */
import { bytesToHex, decodeUtf8, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, compareSemver, parseSemver, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  contentResourceHashes,
  ContentAddressedStore,
  hashCasNode,
  MemoryBytesStore,
  parseCasRef,
  type BytesStore,
} from '@chronolog/records'
import type {
  AuthorityAssertion,
  BindRegister,
  LogApplicationSession,
  MigrationProgramSpec,
} from '@chronolog/peer-session'
import type {
  AdvisorySeverity,
  ReleaseAdvisory,
  ReleaseChannelEntry,
} from './release-channel-client.js'
import {
  isInstalledAffected,
  type InstalledStateSnapshot,
  type ShownProofWithKeys,
  type UpdateInbox,
  type UpdatePushCasNode,
  type VerifiedUpdatePush,
} from './update-push.js'

export type AgenticUpgradeClassification = 'auto-apply-safe' | 'needs-approval' | 'blocked' | 'halted-yanked'
export type AgenticUpgradeUrgency = 'immediate' | 'high' | 'normal' | 'low'

export interface AgenticUpgradePolicy {
  /** Permit unattended execution of `'auto-apply-safe'` items (default: `false`; opt in explicitly). */
  readonly allowAutoApply?: boolean
  /** Permit unattended emergency rollback of a yanked active build when `allowAutoApply` is enabled (default: `true`). */
  readonly allowCriticalRollback?: boolean
  /** Permit major semver upgrades without human/agent approval (default: `false`). */
  readonly allowMajor?: boolean
  /** Require isolated snapshot dry-run verification before committing any upgrade (default: `true`). */
  readonly requireDryRun?: boolean
  /** Automatically roll back to the previous binding if post-upgrade verification fails (default: `true`). */
  readonly autoRollback?: boolean
  /** Optional soak delay (ms) for non-critical releases (default: `0`). */
  readonly delayMs?: number
  /** Expedite critical security/yank updates past soak delay (default: `true`). */
  readonly expediteCritical?: boolean
}

export interface AgenticUpgradeVerificationMeta {
  readonly verified: boolean
  readonly channelLogId: string | null
  readonly stream: string
  readonly seq: number | null
  readonly rootHex: string | null
  readonly throughMs: number | null
  readonly proofWeight: number | null
  readonly entryHash: string | null
  readonly codeHash: string | null
  readonly pkgRef: string | null
  readonly sha256: string | null
}

export interface AgenticUpgradeItem {
  readonly key: string
  readonly topic: string | null
  readonly classification: AgenticUpgradeClassification
  readonly urgency: AgenticUpgradeUrgency
  readonly code: string
  readonly reason: string
  readonly currentVersion: string | null
  readonly targetVersion: string | null
  readonly rollbackToVersion: string | null
  readonly currentSeq: number
  readonly targetSeq: number | null
  readonly currentProgramHash: string | null
  readonly targetPkgRef: string | null
  readonly targetSha256: string | null
  readonly requiresMigration: boolean
  readonly migrationProgram: MigrationProgramSpec | null
  readonly isYankRollback: boolean
  readonly autoApplyPermitted: boolean
  readonly verification: AgenticUpgradeVerificationMeta
  readonly entry: ReleaseChannelEntry | null
  readonly verifiedPush: VerifiedUpdatePush | null
  readonly advisories: readonly ReleaseAdvisory[]
  readonly nextCommands: readonly string[]
}

/** Structured JSON notification payload designed for autonomous and coding agents. */
export interface AgenticUpgradeNotification {
  readonly id: string
  readonly severity: AdvisorySeverity
  readonly urgency: AgenticUpgradeUrgency
  readonly classification: AgenticUpgradeClassification
  readonly code: string
  readonly reason: string
  readonly key: string
  readonly topic: string | null
  readonly currentVersion: string | null
  readonly targetVersion: string | null
  readonly rollbackToVersion: string | null
  readonly isYankRollback: boolean
  readonly requiresMigration: boolean
  readonly autoApplyPermitted: boolean
  readonly verification: AgenticUpgradeVerificationMeta
  readonly advisoryIds: readonly string[]
  readonly nextCommands: readonly string[]
}

export interface AgenticShellUpdate {
  readonly key: string
  readonly from: string | null
  readonly to: string
  readonly seq: number
  readonly sha256: string | null
  readonly urls: readonly string[]
  readonly security: 'normal' | 'critical'
  readonly yankedVersion: string | null
}

export interface AgenticUpgradePlan {
  readonly generatedAtMs: number
  readonly channelLogId: string | null
  readonly stream: string
  readonly summary: {
    readonly total: number
    readonly autoApplySafe: number
    readonly needsApproval: number
    readonly blocked: number
    readonly haltedYanked: number
    readonly activeAdvisories: number
    readonly hasActionable: boolean
  }
  readonly items: readonly AgenticUpgradeItem[]
  readonly advisories: readonly ReleaseAdvisory[]
  readonly shellUpdate: AgenticShellUpdate | null
  readonly notifications: readonly AgenticUpgradeNotification[]
  readonly nextActions: readonly string[]
}

export interface BuildAgenticUpgradePlanInput {
  /** Verified inbox containing pushed updates & advisories. */
  readonly inbox?: UpdateInbox
  /** Explicit verified push items (alternative to `inbox`). */
  readonly verifiedUpdates?: readonly VerifiedUpdatePush[]
  /** Optional raw stream entries map (unverified unless matched in `inbox` or `verifiedUpdates`). */
  readonly importedEntries?: Readonly<Record<string, ReleaseChannelEntry | ReleaseAdvisory>>
  readonly channelLogId?: string
  readonly stream?: string
  /** Live target application session whose bound topics, seals, and follows are inspected. */
  readonly session?: LogApplicationSession
  /** Explicit mapping from release key (e.g. `pkg/notes`) to log topic name (e.g. `notes`). */
  readonly topicMap?: Readonly<Record<string, string>>
  readonly installedVersions?: Readonly<Record<string, string>>
  readonly installedHashes?: Readonly<Record<string, string>>
  readonly activeSeqs?: Readonly<Record<string, number>>
  readonly schemaVersions?: Readonly<Record<string, string>>
  readonly seals?: readonly string[]
  readonly detachedTargets?: readonly string[]
  readonly interpreterRef?: string | null
  readonly shellProduct?: string
  readonly shellPlatform?: string
  readonly installedShellVersion?: string
  readonly policy?: AgenticUpgradePolicy
  readonly nowMs?: number
}

const URGENCY_RANK: Readonly<Record<AgenticUpgradeUrgency, number>> = {
  immediate: 0,
  high: 1,
  normal: 2,
  low: 3,
}

function defaultTopicForKey(key: string): string | null {
  if (key.startsWith('std/')) return key.slice(4)
  if (key.startsWith('pkg/')) return key.slice(4)
  return null
}

function isMajorBump(from: string | null, to: string | null): boolean {
  if (from === null || to === null) return false
  const pf = parseSemver(from)
  const pt = parseSemver(to)
  if (pf === null || pt === null) return false
  return pt.major > pf.major
}

function extractBindingForKey(
  session: LogApplicationSession | undefined,
  key: string,
  topicMap: Readonly<Record<string, string>> | undefined,
): { readonly topic: string | null; readonly binding: BindRegister | null } {
  const mapped = topicMap?.[key] ?? defaultTopicForKey(key)
  const registers = session?.session.authority?.latest().registers
  if (registers === undefined) return { topic: mapped, binding: null }
  if (mapped !== null) {
    const direct = registers.bindingOf(mapped)
    if (direct !== undefined) return { topic: mapped, binding: direct }
  }
  // Match by `follows.path` ending in `key`
  for (const b of registers.bindings.values()) {
    if (b.follows?.path.at(-1) === key) {
      return { topic: b.topics[0] ?? mapped, binding: b }
    }
  }
  return { topic: mapped, binding: null }
}

/**
 * Build a concrete, machine-actionable `AgenticUpgradePlan` from quorum-verified pushed updates
 * and advisories combined with an installed log's live bindings and upgrade policy.
 */
export function buildAgenticUpgradePlan(input: BuildAgenticUpgradePlanInput): AgenticUpgradePlan {
  const nowMs = input.nowMs ?? Date.now()
  const stream = input.stream ?? 'channel/production'
  const policy: Required<AgenticUpgradePolicy> = {
    allowAutoApply: input.policy?.allowAutoApply ?? false,
    allowCriticalRollback: input.policy?.allowCriticalRollback ?? true,
    allowMajor: input.policy?.allowMajor ?? false,
    requireDryRun: input.policy?.requireDryRun ?? true,
    autoRollback: input.policy?.autoRollback ?? true,
    delayMs: input.policy?.delayMs ?? 0,
    expediteCritical: input.policy?.expediteCritical ?? true,
  }

  // Gather verified pushes + raw entries
  const verifiedByKey = new Map<string, VerifiedUpdatePush>()
  const entriesByKey = new Map<string, ReleaseChannelEntry | ReleaseAdvisory>()
  let resolvedChannelLogId = input.channelLogId ?? null

  if (input.inbox !== undefined) {
    for (const v of input.inbox.allVerified({ ...(resolvedChannelLogId !== null ? { channelLogId: resolvedChannelLogId } : {}), stream })) {
      resolvedChannelLogId ??= v.channelLogId
      verifiedByKey.set(v.key, v)
      entriesByKey.set(v.key, v.payload)
    }
  }
  for (const v of input.verifiedUpdates ?? []) {
    if (v.stream !== stream) continue
    if (resolvedChannelLogId !== null && v.channelLogId !== resolvedChannelLogId) continue
    resolvedChannelLogId ??= v.channelLogId
    verifiedByKey.set(v.key, v)
    entriesByKey.set(v.key, v.payload)
  }
  for (const [k, v] of Object.entries(input.importedEntries ?? {})) {
    if (!entriesByKey.has(k)) entriesByKey.set(k, v)
  }

  const registers = input.session?.session.authority?.latest().registers
  const seals = new Set<string>(input.seals ?? [])
  if (registers !== undefined) {
    for (const s of registers.seals.keys()) seals.add(s)
  }
  const detached = new Set<string>(input.detachedTargets ?? [])

  const installedVersions: Record<string, string> = { ...(input.installedVersions ?? {}) }
  const installedHashes: Record<string, string> = { ...(input.installedHashes ?? {}) }
  const activeSeqs: Record<string, number> = { ...(input.activeSeqs ?? {}) }
  const schemaVersions: Record<string, string> = { ...(input.schemaVersions ?? {}) }

  // Enrich installed maps from live session bindings
  for (const key of entriesByKey.keys()) {
    if (key.startsWith('advisory/') || key.startsWith('shell/')) continue
    const { binding } = extractBindingForKey(input.session, key, input.topicMap)
    if (binding === null) continue
    if (installedHashes[key] === undefined) installedHashes[key] = binding.module
    if (activeSeqs[key] === undefined && binding.follows !== undefined) activeSeqs[key] = binding.follows.seq
    if (schemaVersions[key] === undefined && binding.follows?.stateSchemaVersion != null) {
      schemaVersions[key] = binding.follows.stateSchemaVersion
    }
  }

  const installedSnapshot: InstalledStateSnapshot = {
    versions: installedVersions,
    hashes: installedHashes,
    seqs: activeSeqs,
  }

  // Filter active non-revoked, non-expired, non-superseded advisories
  const rawAdvisories: ReleaseAdvisory[] = []
  const supersededIds = new Set<string>()
  for (const [key, raw] of entriesByKey) {
    if (!key.startsWith('advisory/')) continue
    const adv = raw as ReleaseAdvisory
    if (adv.revoked) continue
    if (typeof adv.expiresAtMs === 'number' && nowMs > adv.expiresAtMs) continue
    rawAdvisories.push(adv)
    if (typeof adv.supersedes === 'string' && adv.supersedes.length > 0) supersededIds.add(adv.supersedes)
  }
  const advisories = rawAdvisories
    .filter(a => !supersededIds.has(a.id))
    .sort((a, b) => a.id.localeCompare(b.id))

  const advisoriesByTarget = new Map<string, ReleaseAdvisory[]>()
  for (const adv of advisories) {
    const tk = adv.affected?.key ?? adv.targetKey ?? null
    if (tk !== null) {
      const list = advisoriesByTarget.get(tk) ?? []
      list.push(adv)
      advisoriesByTarget.set(tk, list)
    }
  }

  const items: AgenticUpgradeItem[] = []
  let shellUpdate: AgenticShellUpdate | null = null
  const shellProduct = input.shellProduct ?? 'tendril-cli'
  const shellPlatform = input.shellPlatform ?? null
  const installedShellVersion = input.installedShellVersion ?? null

  const seenKeys = new Set<string>()
  for (const key of [...entriesByKey.keys()].sort()) {
    if (key.startsWith('advisory/')) continue
    const entry = entriesByKey.get(key) as ReleaseChannelEntry
    const vPush = verifiedByKey.get(key) ?? null

    if (key.startsWith('shell/')) {
      const targetShellKey = shellPlatform !== null ? `shell/${shellProduct}/${shellPlatform}` : null
      if (targetShellKey !== null && key === targetShellKey) {
        if (entry.revoked) {
          if (installedShellVersion !== null && installedShellVersion === entry.version) {
            seenKeys.add(key)
            items.push({
              key,
              topic: null,
              classification: 'halted-yanked',
              urgency: 'immediate',
              code: 'SHELL_RELEASE_YANKED',
              reason: entry.reason ?? `Installed shell ${installedShellVersion} has been yanked`,
              currentVersion: installedShellVersion,
              targetVersion: null,
              rollbackToVersion: null,
              currentSeq: activeSeqs[key] ?? 0,
              targetSeq: entry.seq,
              currentProgramHash: null,
              targetPkgRef: null,
              targetSha256: entry.sha256 ?? null,
              requiresMigration: false,
              migrationProgram: null,
              isYankRollback: false,
              autoApplyPermitted: false,
              verification: buildVerificationMeta(vPush, resolvedChannelLogId, stream, entry),
              entry,
              verifiedPush: vPush,
              advisories: advisoriesByTarget.get(key) ?? [],
              nextCommands: [`chronolog release verify-shell --channel ${stream.replace(/^channel\//u, '')}`],
            })
          }
        } else {
          const isNewer = installedShellVersion === null
            || compareSemver(entry.version, installedShellVersion) > 0
            || (typeof entry.yankedVersion === 'string' && installedShellVersion === entry.yankedVersion)
          if (isNewer) {
            shellUpdate = {
              key,
              from: installedShellVersion,
              to: entry.version,
              seq: entry.seq,
              sha256: entry.sha256 ?? null,
              urls: entry.urls ?? [],
              security: entry.security,
              yankedVersion: entry.yankedVersion ?? null,
            }
          }
        }
      }
      continue
    }

    seenKeys.add(key)
    const { topic, binding } = extractBindingForKey(input.session, key, input.topicMap)
    const curVer = installedVersions[key] ?? null
    const curHash = installedHashes[key] ?? binding?.module ?? null
    const curSeq = activeSeqs[key] ?? 0
    const curSchema = schemaVersions[key]
    const keyAdvisories = advisoriesByTarget.get(key) ?? []
    const verification = buildVerificationMeta(vPush, resolvedChannelLogId, stream, entry)

    const isYankRollback = typeof entry.yankedVersion === 'string' && entry.yankedVersion.length > 0
    const runningYankedVersion = isYankRollback && (curVer === entry.yankedVersion || curSeq < entry.seq)

    // Case 1: Entry is revoked in place (no roll-forward replacement yet)
    if (entry.revoked) {
      const runningRevoked = (curVer !== null && curVer === entry.version)
        || (curHash !== null && (curHash === entry.pkgRef || curHash === entry.sha256 || curHash === entry.treeRoot))
        || (curSeq > 0 && curSeq <= entry.seq)
      if (!runningRevoked) continue
      items.push({
        key,
        topic,
        classification: 'halted-yanked',
        urgency: 'immediate',
        code: 'ACTIVE_VERSION_YANKED',
        reason: entry.reason ?? `Active build ${curVer ?? entry.version} was yanked on ${stream} with no replacement yet`,
        currentVersion: curVer ?? entry.version,
        targetVersion: null,
        rollbackToVersion: null,
        currentSeq: curSeq,
        targetSeq: entry.seq,
        currentProgramHash: binding?.programHash ?? null,
        targetPkgRef: null,
        targetSha256: entry.sha256 ?? null,
        requiresMigration: false,
        migrationProgram: null,
        isYankRollback: false,
        autoApplyPermitted: false,
        verification,
        entry,
        verifiedPush: vPush,
        advisories: keyAdvisories,
        nextCommands: [`Halt writes on ${topic ?? key} until a safe replacement release is published`],
      })
      continue
    }

    // Already up-to-date on this seq and not running a yanked version
    if (entry.seq <= curSeq && !runningYankedVersion) continue
    // Also skip if module hash already matches and no newer seq
    if (curSeq === 0 && curHash !== null && entry.pkgRef !== undefined && curHash === entry.pkgRef && !runningYankedVersion) continue

    const targetName = key.startsWith('std/') ? `topic:${key.slice(4)}` : key.startsWith('template/') ? `branch:${key.slice(9)}` : key
    const isSealed = (topic !== null && seals.has(`bind:${topic}`))
      || (key.startsWith('std/') && seals.has(`bind:${key.slice(4)}`))
      || seals.has('track:page')
      || seals.has(`bind:${key}`)
      || seals.has(key)

    const isDetached = detached.has(key) || detached.has(targetName) || (topic !== null && detached.has(`topic:${topic}`))
    const interpreterRef = input.interpreterRef ?? binding?.interpreterRef ?? null
    const extraBuiltins = binding !== null && entry.builtins !== undefined
      ? Object.entries(entry.builtins).filter(([name, what]) => !Object.hasOwn(binding.builtins, name) || binding.builtins[name] !== what).map(([name]) => name)
      : []

    // Determine schema compatibility & migration requirement
    let requiresMigration = false
    let migrationMissing = false
    if (entry.migration === 'manual') {
      requiresMigration = true
      migrationMissing = true
    } else if (curSchema !== undefined) {
      const directlyCompatible = !entry.stateSchemaVersion
        || entry.stateSchemaVersion === curSchema
        || (Array.isArray(entry.compatibleSchemaVersions) && entry.compatibleSchemaVersions.includes(curSchema))
      if (!directlyCompatible) {
        requiresMigration = true
        const mp = entry.migrationProgram
        const covered = mp !== undefined
          && Array.isArray(mp.fromSchemaVersions)
          && mp.fromSchemaVersions.includes(curSchema)
          && (!entry.stateSchemaVersion || mp.toSchemaVersion === entry.stateSchemaVersion)
        if (!covered) migrationMissing = true
      }
    } else if (entry.migration === 'auto-drv' || entry.migrationProgram !== undefined) {
      // Unknown current schema while target declares a migration program
      if (entry.stateSchemaVersion !== undefined || entry.compatibleSchemaVersions !== undefined) {
        requiresMigration = true
        migrationMissing = true
      }
    }

    let classification: AgenticUpgradeClassification
    let urgency: AgenticUpgradeUrgency
    let code: string
    let reason: string
    let autoApplyPermitted = false

    if (isSealed) {
      classification = runningYankedVersion ? 'halted-yanked' : 'blocked'
      urgency = runningYankedVersion || entry.security === 'critical' ? 'immediate' : 'normal'
      code = 'TRACK_BLOCKED_BY_SEAL'
      reason = runningYankedVersion
        ? `Active version ${curVer ?? 'unknown'} is yanked, but ${topic ?? key} is sealed against automatic rebind`
        : `Binding ${topic ?? key} is sealed; cannot upgrade to ${entry.version}`
    } else if (entry.requiredInterpreter !== undefined && entry.requiredInterpreter !== null && entry.requiredInterpreter !== interpreterRef) {
      classification = runningYankedVersion ? 'halted-yanked' : 'blocked'
      urgency = runningYankedVersion || entry.security === 'critical' ? 'immediate' : 'high'
      code = 'TRACK_INTERPRETER_MISMATCH'
      reason = `Release ${entry.version} requires interpreter ${entry.requiredInterpreter}, but replica has ${interpreterRef ?? 'none'}`
    } else if (migrationMissing) {
      classification = runningYankedVersion ? 'halted-yanked' : 'blocked'
      urgency = runningYankedVersion || entry.security === 'critical' ? 'immediate' : 'high'
      code = entry.migration === 'manual'
        ? 'TRACK_MANUAL_MIGRATION'
        : isYankRollback || entry.security === 'critical'
          ? 'TRACK_ROLLBACK_MIGRATION_REQUIRED'
          : 'TRACK_MIGRATION_REQUIRED'
      reason = `No compatible automatic migration path from schema '${curSchema ?? 'unknown'}' to '${entry.stateSchemaVersion ?? 'unknown'}'`
    } else if (isDetached) {
      classification = 'needs-approval'
      urgency = runningYankedVersion || entry.security === 'critical' ? 'immediate' : 'normal'
      code = 'TRACK_DETACHED_LOCAL_OVERRIDE'
      reason = `${key} has local customizations; run 3-way template merge before applying ${entry.version}`
    } else if (extraBuiltins.length > 0) {
      classification = 'needs-approval'
      urgency = entry.security === 'critical' ? 'high' : 'normal'
      code = 'TRACK_EXTRA_BUILTINS_REQUIRED'
      reason = `Release ${entry.version} requires additional builtins: ${extraBuiltins.join(', ')}`
    } else if (!isYankRollback && entry.security !== 'critical' && !policy.allowMajor && isMajorBump(curVer, entry.version)) {
      classification = 'needs-approval'
      urgency = 'normal'
      code = 'MAJOR_VERSION_APPROVAL_REQUIRED'
      reason = `Major version upgrade ${curVer} -> ${entry.version} requires explicit approval`
    } else {
      // Check soak delay for non-critical releases
      const soaking = !(entry.security === 'critical' && policy.expediteCritical)
        && policy.delayMs > 0
        && nowMs < (entry.publishedAtMs + policy.delayMs)
      if (soaking) {
        classification = 'needs-approval'
        urgency = 'low'
        code = 'RELEASE_SOAKING'
        reason = `Release ${entry.version} is soaking until ${new Date(entry.publishedAtMs + policy.delayMs).toISOString()}`
      } else {
        classification = 'auto-apply-safe'
        urgency = runningYankedVersion || isYankRollback || entry.security === 'critical' ? 'immediate' : 'normal'
        code = isYankRollback ? 'CRITICAL_YANK_ROLLBACK_READY' : requiresMigration ? 'SAFE_MIGRATION_UPGRADE' : 'SAFE_COMPATIBLE_UPGRADE'
        reason = isYankRollback
          ? `Active version ${entry.yankedVersion} was yanked; verified rollback to ${entry.version} is ready`
          : requiresMigration
            ? `Verified upgrade to ${entry.version} with automatic schema migration`
            : `Verified compatible upgrade to ${entry.version}`
        autoApplyPermitted = isYankRollback
          ? Boolean(policy.allowAutoApply && policy.allowCriticalRollback)
          : Boolean(policy.allowAutoApply)
      }
    }

    const nextCommands: string[] = []
    if (classification === 'auto-apply-safe') {
      nextCommands.push(`applyAgenticUpgrade(session, item, { allowAutoApply: true }) # ${key}@${entry.version} (seq ${entry.seq})`)
    } else if (classification === 'needs-approval') {
      nextCommands.push(`Review and approve upgrade of ${key} to ${entry.version} (${code})`)
    } else if (classification === 'halted-yanked') {
      nextCommands.push(`URGENT: halt ${topic ?? key} and remediate yanked build (${code})`)
    } else {
      nextCommands.push(`Resolve blocker ${code} for ${key}@${entry.version}`)
    }
    for (const adv of keyAdvisories) {
      if (adv.actionHint) nextCommands.push(adv.actionHint)
    }

    items.push({
      key,
      topic,
      classification,
      urgency,
      code,
      reason,
      currentVersion: curVer,
      targetVersion: entry.version,
      rollbackToVersion: isYankRollback ? (entry.rollbackToVersion ?? entry.version) : null,
      currentSeq: curSeq,
      targetSeq: entry.seq,
      currentProgramHash: binding?.programHash ?? null,
      targetPkgRef: entry.pkgRef ?? null,
      targetSha256: entry.sha256 ?? null,
      requiresMigration,
      migrationProgram: entry.migrationProgram ?? null,
      isYankRollback,
      autoApplyPermitted,
      verification,
      entry,
      verifiedPush: vPush,
      advisories: keyAdvisories,
      nextCommands,
    })
  }

  // Standalone critical/yank advisories affecting an installed key not yet covered by a stream entry
  for (const adv of advisories) {
    const tk = adv.affected?.key ?? adv.targetKey ?? null
    if (tk !== null && seenKeys.has(tk)) continue
    const { affected, installedVersion } = isInstalledAffected(`advisory/${adv.id}`, adv, installedSnapshot)
    if (!affected) continue
    const vPush = verifiedByKey.get(`advisory/${adv.id}`) ?? null
    const isCriticalYank = adv.kind === 'yank' || adv.kind === 'rollback' || adv.severity === 'critical'
    const classification: AgenticUpgradeClassification = isCriticalYank ? 'halted-yanked' : 'needs-approval'
    const urgency: AgenticUpgradeUrgency = isCriticalYank ? 'immediate' : adv.severity === 'security' ? 'high' : 'normal'
    const targetKey = tk ?? `advisory/${adv.id}`
    const { topic, binding } = tk !== null ? extractBindingForKey(input.session, tk, input.topicMap) : { topic: null, binding: null }
    items.push({
      key: targetKey,
      topic,
      classification,
      urgency,
      code: isCriticalYank ? 'CRITICAL_ADVISORY_YANK' : 'ADVISORY_ACTION_REQUIRED',
      reason: adv.summary || adv.title,
      currentVersion: installedVersion,
      targetVersion: adv.targetVersion ?? null,
      rollbackToVersion: adv.rollbackTo ?? null,
      currentSeq: tk !== null ? (activeSeqs[tk] ?? 0) : 0,
      targetSeq: adv.seq,
      currentProgramHash: binding?.programHash ?? null,
      targetPkgRef: adv.targetRef ?? null,
      targetSha256: null,
      requiresMigration: adv.requiresMigration === true,
      migrationProgram: null,
      isYankRollback: adv.kind === 'rollback',
      autoApplyPermitted: false,
      verification: {
        verified: vPush !== null,
        channelLogId: vPush?.channelLogId ?? resolvedChannelLogId,
        stream,
        seq: adv.seq,
        rootHex: vPush?.rootHex ?? null,
        throughMs: vPush?.throughMs ?? null,
        proofWeight: vPush?.proofWeight ?? null,
        entryHash: adv.advisoryHash ?? null,
        codeHash: null,
        pkgRef: adv.targetRef ?? null,
        sha256: null,
      },
      entry: null,
      verifiedPush: vPush,
      advisories: [adv],
      nextCommands: [adv.actionHint ?? (typeof adv.action === 'string' ? adv.action : `Inspect advisory ${adv.id}`)],
    })
  }

  items.sort((a, b) => (URGENCY_RANK[a.urgency] - URGENCY_RANK[b.urgency]) || a.key.localeCompare(b.key))

  const notifications: AgenticUpgradeNotification[] = items.map(item => ({
    id: `${item.verification.channelLogId ?? 'local'}:${stream}:${item.key}@${item.targetSeq ?? 0}`,
    severity: item.urgency === 'immediate' ? 'critical' : item.urgency === 'high' ? 'security' : item.urgency === 'normal' ? 'recommended' : 'info',
    urgency: item.urgency,
    classification: item.classification,
    code: item.code,
    reason: item.reason,
    key: item.key,
    topic: item.topic,
    currentVersion: item.currentVersion,
    targetVersion: item.targetVersion,
    rollbackToVersion: item.rollbackToVersion,
    isYankRollback: item.isYankRollback,
    requiresMigration: item.requiresMigration,
    autoApplyPermitted: item.autoApplyPermitted,
    verification: item.verification,
    advisoryIds: item.advisories.map(a => a.id),
    nextCommands: item.nextCommands,
  }))

  const autoApplySafe = items.filter(i => i.classification === 'auto-apply-safe').length
  const needsApproval = items.filter(i => i.classification === 'needs-approval').length
  const blocked = items.filter(i => i.classification === 'blocked').length
  const haltedYanked = items.filter(i => i.classification === 'halted-yanked').length

  const nextActions: string[] = []
  for (const item of items) {
    if (item.nextCommands[0] !== undefined) nextActions.push(item.nextCommands[0])
  }
  if (shellUpdate !== null) {
    nextActions.push(`Upgrade outer shell ${shellUpdate.key} from ${shellUpdate.from ?? 'none'} to ${shellUpdate.to}`)
  }

  return {
    generatedAtMs: nowMs,
    channelLogId: resolvedChannelLogId,
    stream,
    summary: {
      total: items.length,
      autoApplySafe,
      needsApproval,
      blocked,
      haltedYanked,
      activeAdvisories: advisories.length,
      hasActionable: items.length > 0 || shellUpdate !== null || advisories.length > 0,
    },
    items,
    advisories,
    shellUpdate,
    notifications,
    nextActions,
  }
}

function buildVerificationMeta(
  vPush: VerifiedUpdatePush | null,
  channelLogId: string | null,
  stream: string,
  entry: ReleaseChannelEntry,
): AgenticUpgradeVerificationMeta {
  return {
    verified: vPush !== null,
    channelLogId: vPush?.channelLogId ?? channelLogId,
    stream,
    seq: entry.seq,
    rootHex: vPush?.rootHex ?? null,
    throughMs: vPush?.throughMs ?? null,
    proofWeight: vPush?.proofWeight ?? null,
    entryHash: entry.entryHash ?? null,
    codeHash: entry.code ?? null,
    pkgRef: entry.pkgRef ?? null,
    sha256: entry.sha256 ?? null,
  }
}

export type DryRunVerificationResult =
  | { readonly ok: true; readonly migratedState?: JsonValue; readonly probeResult?: unknown; readonly durationMs: number }
  | { readonly ok: false; readonly stage: 'content' | 'migration' | 'bind' | 'probe'; readonly reason: string; readonly durationMs: number }

export type DryRunProbe = (
  sandboxSession: LogApplicationSession,
  item: AgenticUpgradeItem,
) => Promise<void | { readonly ok: boolean; readonly reason?: string; readonly result?: unknown }>

export type PostUpgradeVerifier = (
  liveSession: LogApplicationSession,
  item: AgenticUpgradeItem,
) => Promise<void | { readonly ok: boolean; readonly reason?: string }>

export interface DryRunUpgradeOptions {
  /** Optional open release channel session to hydrate missing CAS artifacts from. */
  readonly releaseSession?: LogApplicationSession
  /** Optional extra CAS nodes (verified by hash before use). */
  readonly casNodes?: readonly UpdatePushCasNode[]
  /** Current schema version override (defaults to `binding.follows.stateSchemaVersion`). */
  readonly currentSchemaVersion?: string
  /** Optional probe run inside the isolated post-upgrade sandbox before committing to the real log. */
  readonly dryRunProbe?: DryRunProbe
}

async function hydrateIsolatedCas(
  targetCas: ContentAddressedStore,
  hashes: readonly string[],
  sources: {
    readonly bundleNodes?: readonly UpdatePushCasNode[]
    readonly extraNodes?: readonly UpdatePushCasNode[]
    readonly liveSession: LogApplicationSession
    readonly releaseSession?: LogApplicationSession
  },
): Promise<{ readonly ok: true } | { readonly ok: false; readonly missing: string }> {
  const inlineNodes = [...(sources.bundleNodes ?? []), ...(sources.extraNodes ?? [])]
  if (inlineNodes.length > 0) {
    for (const node of inlineNodes) {
      if (hashCasNode(node.bytes) !== node.hash) {
        return { ok: false, missing: `CAS hash mismatch for inline node ${node.hash}` }
      }
    }
    await targetCas.putManyVerified(inlineNodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: n.partition ?? 'public' })))
  }

  for (const hash of hashes) {
    if (await targetCas.get(hash, 'public') !== null) continue
    if (await sources.liveSession.cas.get(hash, 'public') !== null) {
      const sub = await sources.liveSession.cas.collectSubgraph([hash], { allowedPartition: 'public' })
      await targetCas.putManyVerified(sub)
      continue
    }
    if (sources.releaseSession !== undefined) {
      await sources.releaseSession.session.fetchContent([hash]).catch(() => {})
      if (await sources.releaseSession.cas.get(hash, 'public') !== null) {
        const sub = await sources.releaseSession.cas.collectSubgraph([hash], { allowedPartition: 'public' })
        await targetCas.putManyVerified(sub)
        continue
      }
    }
    return { ok: false, missing: `missing CAS artifact ${hash}` }
  }
  return { ok: true }
}

/**
 * Verify a candidate upgrade item in complete isolation BEFORE touching the live log:
 *   1. Hydrates & hash-verifies all required CAS artifacts into an ephemeral in-memory CAS.
 *   2. If a `migrationProgram` is required, executes `instantiateLocalMigrationDerivation` +
 *      `evaluateDerivation` (plus `testPkgRef` when present) on the live topic's current state.
 *   3. Opens an ephemeral in-memory Chronolog log, binds the candidate program onto the
 *      (optionally migrated) snapshot state, and executes `options.dryRunProbe` (if supplied).
 */
export async function dryRunAgenticUpgrade(
  session: LogApplicationSession,
  item: AgenticUpgradeItem,
  options: DryRunUpgradeOptions = {},
): Promise<DryRunVerificationResult> {
  const started = Date.now()
  const entry = item.entry
  if (entry === null || item.topic === null || entry.pkgRef === undefined) {
    return { ok: false, stage: 'content', reason: 'upgrade item lacks a bindable topic and pkgRef', durationMs: Date.now() - started }
  }

  const registers = session.session.authority?.latest().registers
  const liveBinding = registers?.bindingOf(item.topic)
  const isolatedCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const neededHashes = contentResourceHashes([entry.pkgRef, entry.imports, entry.migrationProgram])
  const hydrated = await hydrateIsolatedCas(isolatedCas, neededHashes, {
    ...(item.verifiedPush?.casNodes !== undefined ? { bundleNodes: item.verifiedPush.casNodes } : {}),
    ...(options.casNodes !== undefined ? { extraNodes: options.casNodes } : {}),
    liveSession: session,
    ...(options.releaseSession !== undefined ? { releaseSession: options.releaseSession } : {}),
  })
  if (!hydrated.ok) {
    return { ok: false, stage: 'content', reason: hydrated.missing, durationMs: Date.now() - started }
  }

  const currentState: JsonValue = session.topic(item.topic) ?? null
  let snapshotState: JsonValue = currentState
  let migratedState: JsonValue | undefined

  // Step 1: Dry-run migration program on live topic state snapshot if needed
  if (item.requiresMigration && entry.migrationProgram !== undefined) {
    const fromSchema = options.currentSchemaVersion ?? liveBinding?.follows?.stateSchemaVersion ?? entry.migrationProgram.fromSchemaVersions[0]
    if (fromSchema === undefined || !entry.migrationProgram.fromSchemaVersions.includes(fromSchema)) {
      return { ok: false, stage: 'migration', reason: `migration does not accept schema '${fromSchema ?? 'unknown'}'`, durationMs: Date.now() - started }
    }
    try {
      const [{ defaultReducerHost, instantiateLocalMigrationDerivation }, { DerivationRefusedError, evaluateDerivation }] = await Promise.all([
        import('@chronolog/peer-session'),
        import('@chronolog/materializer/derivation'),
      ])
      const sandbox = defaultReducerHost().sandbox({})
      const runMigrationStep = async (spec: MigrationProgramSpec, stateIn: JsonValue): Promise<Record<string, JsonValue>> => {
        const inputRef = casRef(await isolatedCas.put(utf8(canonicalJson(stateIn)), [], 'public'))
        const drv = await instantiateLocalMigrationDerivation(isolatedCas, {
          migrationProgram: spec,
          preMigrationStateRef: inputRef,
          currentSchemaVersion: fromSchema,
          ...(liveBinding?.config !== undefined ? { topicConfig: liveBinding.config as JsonValue } : {}),
          partition: 'public',
        })
        const evalRes = await evaluateDerivation({ cas: isolatedCas, sandbox, partition: 'public', drvRefOrHash: drv.drvRef, skipMemo: true })
        const outNode = await isolatedCas.get(parseCasRef(evalRes.outputRef), 'public')
        if (outNode === null) throw new Error('migration output missing from CAS')
        const parsed = JSON.parse(decodeUtf8(outNode.bytes)) as unknown
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed) || (parsed as Record<string, unknown>)['passed'] !== true) {
          throw new Error('migration did not return { passed: true, state }')
        }
        return parsed as Record<string, JsonValue>
      }

      try {
        const out = await runMigrationStep(entry.migrationProgram, currentState)
        if (!Object.hasOwn(out, 'state')) {
          return { ok: false, stage: 'migration', reason: 'migration output missing state field', durationMs: Date.now() - started }
        }
        migratedState = out['state']!
        if (entry.migrationProgram.testPkgRef !== undefined) {
          await runMigrationStep({ ...entry.migrationProgram, pkgRef: entry.migrationProgram.testPkgRef }, migratedState)
        }
        snapshotState = migratedState
      } catch (err) {
        const msg = err instanceof DerivationRefusedError ? err.rejected : (err instanceof Error ? err.message : String(err))
        return { ok: false, stage: 'migration', reason: `migration dry-run failed: ${msg}`, durationMs: Date.now() - started }
      } finally {
        sandbox.dispose()
      }
    } catch (err) {
      return { ok: false, stage: 'migration', reason: err instanceof Error ? err.message : String(err), durationMs: Date.now() - started }
    }
  }

  // Step 2: Spin up isolated ephemeral in-memory sandbox log and bind candidate program onto snapshot state
  const [{ createLog, createLogIdentity, LogApplicationSession: SessionCtor, LogService }, { seedStandardModules }] = await Promise.all([
    import('@chronolog/peer-session'),
    import('@chronolog/peer-session/kernel'),
  ])
  const sandboxId = createLogIdentity()
  const sandboxHost = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const sandboxGenesis = await createLog(sandboxHost, { creator: sandboxId })
  const sandboxApp = await SessionCtor.open({
    genesis: sandboxGenesis,
    identity: sandboxId,
    host: sandboxHost,
    store: new MemoryBytesStore(),
    syncIntervalMs: 0,
  })
  try {
    await sandboxApp.sync()
    const stdImports = await seedStandardModules(sandboxApp.cas)
    const closure = await isolatedCas.collectSubgraph(neededHashes, { allowedPartition: 'public' })
    await sandboxApp.cas.putManyVerified(closure)
    await sandboxApp.session.publishContent(neededHashes)

    const mergedImports = { ...stdImports, ...(liveBinding?.imports ?? {}), ...(entry.imports ?? {}) }
    const mergedBuiltins = { ...(liveBinding?.builtins ?? {}), ...(entry.builtins ?? {}) }
    const bindRes = await sandboxApp.session.bindTopic({
      topic: item.topic,
      module: entry.pkgRef,
      exportName: entry.exportName ?? liveBinding?.exportName ?? 'default',
      imports: mergedImports,
      builtins: mergedBuiltins,
      ...(liveBinding?.config !== undefined ? { config: liveBinding.config } : {}),
      initialState: snapshotState,
    })
    if (!bindRes.ok) {
      return { ok: false, stage: 'bind', reason: `sandbox bind failed: ${bindRes.reason}`, durationMs: Date.now() - started }
    }
    await sandboxApp.sync()

    let probeResult: unknown
    if (options.dryRunProbe !== undefined) {
      try {
        const res = await options.dryRunProbe(sandboxApp, item)
        if (res !== undefined && res !== null && typeof res === 'object' && res.ok === false) {
          return { ok: false, stage: 'probe', reason: res.reason ?? 'dry-run probe returned ok: false', durationMs: Date.now() - started }
        }
        probeResult = res !== undefined && res !== null && typeof res === 'object' && 'result' in res ? res.result : undefined
      } catch (err) {
        return { ok: false, stage: 'probe', reason: `dry-run probe threw: ${err instanceof Error ? err.message : String(err)}`, durationMs: Date.now() - started }
      }
    }

    return {
      ok: true,
      ...(migratedState !== undefined ? { migratedState } : {}),
      ...(probeResult !== undefined ? { probeResult } : {}),
      durationMs: Date.now() - started,
    }
  } finally {
    await sandboxApp.close()
  }
}

export type UpgradeAuditOutcome =
  | 'upgraded'
  | 'rolled-back'
  | 'refused-dry-run'
  | 'skipped-policy'
  | 'blocked'
  | 'failed'

export interface UpgradeAuditRecord {
  readonly id: string
  readonly startedAtMs: number
  readonly finishedAtMs: number
  readonly key: string
  readonly topic: string | null
  readonly classification: AgenticUpgradeClassification
  readonly fromVersion: string | null
  readonly toVersion: string | null
  readonly fromProgramHash: string | null
  readonly toProgramHash: string | null
  readonly fromSeq: number
  readonly toSeq: number | null
  readonly dryRun: DryRunVerificationResult | null
  readonly outcome: UpgradeAuditOutcome
  readonly reason: string
  readonly rollback?: {
    readonly attempted: boolean
    readonly ok: boolean
    readonly restoredProgramHash?: string
    readonly reason?: string
  }
  readonly verification: AgenticUpgradeVerificationMeta
}

export interface ApplyAgenticUpgradeOptions extends DryRunUpgradeOptions {
  readonly policy?: AgenticUpgradePolicy
  /** Explicit human or agent approval permitting `'needs-approval'` items (or overriding `allowAutoApply: false`). */
  readonly approve?: boolean
  /** Force an admin `rebindTopic` even if the binding follows a release line with a verified `shown` proof. */
  readonly forceAdminRebind?: boolean
  /** Post-upgrade verification hook run on the live session right after applying; failing it triggers automatic rollback. */
  readonly verifyPostUpgrade?: PostUpgradeVerifier
  /** Optional `BytesStore` where each `UpgradeAuditRecord` is persisted under `upgrade-audit/v1/<id>`. */
  readonly auditStore?: BytesStore
  readonly onAudit?: (record: UpgradeAuditRecord) => void | Promise<void>
}

export interface ApplyAgenticUpgradeResult {
  readonly records: readonly UpgradeAuditRecord[]
  readonly upgraded: number
  readonly rolledBack: number
  readonly refused: number
  readonly skipped: number
}

const AUDIT_PREFIX = 'upgrade-audit/v1'

async function recordAudit(record: UpgradeAuditRecord, options: ApplyAgenticUpgradeOptions): Promise<void> {
  if (options.auditStore !== undefined) {
    await options.auditStore.put(`${AUDIT_PREFIX}/${record.id}`, utf8(JSON.stringify(record)))
    const indexRaw = await options.auditStore.get(`${AUDIT_PREFIX}/index`)
    const existing = indexRaw !== null ? JSON.parse(decodeUtf8(indexRaw)) as string[] : []
    existing.push(record.id)
    await options.auditStore.put(`${AUDIT_PREFIX}/index`, utf8(JSON.stringify(existing)))
  }
  await options.onAudit?.(record)
}

/** Read all persisted `UpgradeAuditRecord`s from an `auditStore`. */
export async function readUpgradeAuditTrail(auditStore: BytesStore): Promise<readonly UpgradeAuditRecord[]> {
  const indexRaw = await auditStore.get(`${AUDIT_PREFIX}/index`)
  if (indexRaw === null) return []
  const ids = JSON.parse(decodeUtf8(indexRaw)) as readonly string[]
  const out: UpgradeAuditRecord[] = []
  for (const id of ids) {
    const raw = await auditStore.get(`${AUDIT_PREFIX}/${id}`)
    if (raw !== null) out.push(JSON.parse(decodeUtf8(raw)) as UpgradeAuditRecord)
  }
  return out
}

function makeAuditId(item: AgenticUpgradeItem, startedAtMs: number): string {
  return bytesToHex(sha256Sync(utf8(`${item.key}:${item.targetSeq ?? 0}:${startedAtMs}`))).slice(0, 24)
}

async function hydrateLiveCas(
  session: LogApplicationSession,
  hashes: readonly string[],
  sources: {
    readonly bundleNodes?: readonly UpdatePushCasNode[]
    readonly extraNodes?: readonly UpdatePushCasNode[]
    readonly releaseSession?: LogApplicationSession
  },
): Promise<{ readonly ok: true } | { readonly ok: false; readonly reason: string }> {
  const inline = [...(sources.bundleNodes ?? []), ...(sources.extraNodes ?? [])]
  if (inline.length > 0) {
    for (const node of inline) {
      if (hashCasNode(node.bytes) !== node.hash) {
        return { ok: false, reason: `CAS hash mismatch for inline node ${node.hash}` }
      }
    }
    await session.cas.putManyVerified(inline.map(n => ({ hash: n.hash, bytes: n.bytes, partition: n.partition ?? 'public' })))
  }
  for (const hash of hashes) {
    if (await session.cas.get(hash, 'public') !== null) continue
    if (sources.releaseSession !== undefined) {
      await sources.releaseSession.session.fetchContent([hash]).catch(() => {})
      if (await sources.releaseSession.cas.get(hash, 'public') !== null) {
        const sub = await sources.releaseSession.cas.collectSubgraph([hash], { allowedPartition: 'public' })
        await session.cas.putManyVerified(sub)
        continue
      }
    }
    return { ok: false, reason: `missing CAS artifact ${hash}` }
  }
  if (hashes.length > 0 && session.session.host) {
    await session.session.publishContent(hashes)
  }
  return { ok: true }
}

/**
 * Check whether we can apply a verified `UpdatePushBundle` via the log's own `follows` + `shown`
 * release-line mechanism (so even non-admin writers can apply it and deterministic on-log state
 * conversion runs across every replica).
 */
function buildFollowedRebindFromPush(
  binding: BindRegister,
  entry: ReleaseChannelEntry,
  verified: VerifiedUpdatePush,
): { readonly says: AuthorityAssertion; readonly shown: ShownProofWithKeys } | null {
  const line = binding.follows
  if (line === undefined || entry.pkgRef === undefined || entry.code === undefined) return null
  if (entry.seq <= line.seq) return null
  const [part] = verified.bundle.shown.rows
  if (part === undefined) return null

  const expectedPrefix = ['topic', 'releases', 'streams', verified.stream, verified.key]
  if (line.path.length !== expectedPrefix.length || line.path.some((s, i) => s !== expectedPrefix[i])) return null

  // Verify the proof carries the 4 fields `notReleased()` checks (`seq`, `code`, `revoked`, `reason`)
  const provenFields = new Set(part.rows.map(r => r.path.at(-1)))
  if (!provenFields.has('seq') || !provenFields.has('code') || !provenFields.has('revoked')) return null

  const release = {
    seq: entry.seq,
    withdrawn: entry.revoked ? (entry.reason ?? '') : null,
    builtins: entry.builtins ?? {},
    requiredInterpreter: entry.requiredInterpreter ?? null,
    stateSchemaVersion: entry.stateSchemaVersion ?? null,
    compatibleSchemaVersions: entry.compatibleSchemaVersions ?? [],
    migrationProgram: entry.migrationProgram ?? null,
  }
  const says: AuthorityAssertion = {
    relation: 'rebind',
    topics: binding.topics,
    module: entry.pkgRef,
    exportName: entry.exportName ?? 'default',
    imports: entry.imports ?? {},
    builtins: binding.builtins,
    ...(binding.config === undefined ? {} : { config: binding.config }),
    interpreter: binding.interpreter,
    from: { programHash: binding.programHash, revision: binding.revision },
    release,
  }
  const shown: ShownProofWithKeys = {
    rows: [{ ...part, of: line.source }],
    keys: verified.bundle.shown.keys,
  }
  return { says, shown }
}

/**
 * Safely execute an `AgenticUpgradePlan` (or a single `AgenticUpgradeItem`) against a live
 * `LogApplicationSession` with policy enforcement, isolated snapshot dry-run verification,
 * persisted audit trail, and automatic rollback on post-upgrade failure.
 */
export async function applyAgenticUpgrade(
  session: LogApplicationSession,
  planOrItem: AgenticUpgradePlan | AgenticUpgradeItem,
  options: ApplyAgenticUpgradeOptions = {},
): Promise<ApplyAgenticUpgradeResult> {
  const items: readonly AgenticUpgradeItem[] = 'items' in planOrItem ? planOrItem.items : [planOrItem]
  const policy: Required<AgenticUpgradePolicy> = {
    allowAutoApply: options.policy?.allowAutoApply ?? false,
    allowCriticalRollback: options.policy?.allowCriticalRollback ?? true,
    allowMajor: options.policy?.allowMajor ?? false,
    requireDryRun: options.policy?.requireDryRun ?? true,
    autoRollback: options.policy?.autoRollback ?? true,
    delayMs: options.policy?.delayMs ?? 0,
    expediteCritical: options.policy?.expediteCritical ?? true,
  }

  const records: UpgradeAuditRecord[] = []
  let upgraded = 0
  let rolledBack = 0
  let refused = 0
  let skipped = 0

  for (const item of items) {
    const startedAtMs = Date.now()
    const auditId = makeAuditId(item, startedAtMs)

    if (item.classification === 'blocked' || item.classification === 'halted-yanked') {
      const rec: UpgradeAuditRecord = {
        id: auditId,
        startedAtMs,
        finishedAtMs: Date.now(),
        key: item.key,
        topic: item.topic,
        classification: item.classification,
        fromVersion: item.currentVersion,
        toVersion: item.targetVersion,
        fromProgramHash: item.currentProgramHash,
        toProgramHash: null,
        fromSeq: item.currentSeq,
        toSeq: item.targetSeq,
        dryRun: null,
        outcome: 'blocked',
        reason: item.reason,
        verification: item.verification,
      }
      records.push(rec)
      skipped++
      await recordAudit(rec, options)
      continue
    }

    const permittedByPolicy = item.classification === 'auto-apply-safe'
      && (item.autoApplyPermitted || (item.isYankRollback ? (policy.allowAutoApply && policy.allowCriticalRollback) : policy.allowAutoApply))
    const permitted = permittedByPolicy || options.approve === true

    if (!permitted) {
      const rec: UpgradeAuditRecord = {
        id: auditId,
        startedAtMs,
        finishedAtMs: Date.now(),
        key: item.key,
        topic: item.topic,
        classification: item.classification,
        fromVersion: item.currentVersion,
        toVersion: item.targetVersion,
        fromProgramHash: item.currentProgramHash,
        toProgramHash: null,
        fromSeq: item.currentSeq,
        toSeq: item.targetSeq,
        dryRun: null,
        outcome: 'skipped-policy',
        reason: item.classification === 'needs-approval'
          ? `Requires explicit approval (${item.code})`
          : 'Unattended auto-apply is disabled by policy',
        verification: item.verification,
      }
      records.push(rec)
      skipped++
      await recordAudit(rec, options)
      continue
    }

    const entry = item.entry
    if (entry === null || item.topic === null || entry.pkgRef === undefined) {
      const rec: UpgradeAuditRecord = {
        id: auditId,
        startedAtMs,
        finishedAtMs: Date.now(),
        key: item.key,
        topic: item.topic,
        classification: item.classification,
        fromVersion: item.currentVersion,
        toVersion: item.targetVersion,
        fromProgramHash: item.currentProgramHash,
        toProgramHash: null,
        fromSeq: item.currentSeq,
        toSeq: item.targetSeq,
        dryRun: null,
        outcome: 'failed',
        reason: 'upgrade item has no bindable topic or pkgRef',
        verification: item.verification,
      }
      records.push(rec)
      refused++
      await recordAudit(rec, options)
      continue
    }

    // Step 1: Isolated snapshot dry-run verification
    let dryRun: DryRunVerificationResult | null = null
    if (policy.requireDryRun) {
      dryRun = await dryRunAgenticUpgrade(session, item, options)
      if (!dryRun.ok) {
        const rec: UpgradeAuditRecord = {
          id: auditId,
          startedAtMs,
          finishedAtMs: Date.now(),
          key: item.key,
          topic: item.topic,
          classification: item.classification,
          fromVersion: item.currentVersion,
          toVersion: item.targetVersion,
          fromProgramHash: item.currentProgramHash,
          toProgramHash: null,
          fromSeq: item.currentSeq,
          toSeq: item.targetSeq,
          dryRun,
          outcome: 'refused-dry-run',
          reason: `Dry-run failed at stage '${dryRun.stage}': ${dryRun.reason}`,
          verification: item.verification,
        }
        records.push(rec)
        refused++
        await recordAudit(rec, options)
        continue
      }
    }

    // Step 2: Hydrate CAS content into live session
    const neededHashes = contentResourceHashes([entry.pkgRef, entry.imports, entry.migrationProgram])
    const hydrated = await hydrateLiveCas(session, neededHashes, {
      ...(item.verifiedPush?.casNodes !== undefined ? { bundleNodes: item.verifiedPush.casNodes } : {}),
      ...(options.casNodes !== undefined ? { extraNodes: options.casNodes } : {}),
      ...(options.releaseSession !== undefined ? { releaseSession: options.releaseSession } : {}),
    })
    if (!hydrated.ok) {
      const rec: UpgradeAuditRecord = {
        id: auditId,
        startedAtMs,
        finishedAtMs: Date.now(),
        key: item.key,
        topic: item.topic,
        classification: item.classification,
        fromVersion: item.currentVersion,
        toVersion: item.targetVersion,
        fromProgramHash: item.currentProgramHash,
        toProgramHash: null,
        fromSeq: item.currentSeq,
        toSeq: item.targetSeq,
        dryRun,
        outcome: 'failed',
        reason: hydrated.reason,
        verification: item.verification,
      }
      records.push(rec)
      refused++
      await recordAudit(rec, options)
      continue
    }

    // Step 3: Snapshot pre-upgrade binding for atomic rollback
    const prevBinding = session.session.authority?.latest().registers.bindingOf(item.topic) ?? null
    const prevProgramHash = prevBinding?.programHash ?? null

    // Step 4: Execute upgrade (preferring follows+shown rebind when available so non-admins & on-log migrations work seamlessly!)
    let applyError: string | null = null
    let toProgramHash: string | null = null
    try {
      const followedPayload = !options.forceAdminRebind && prevBinding !== null && item.verifiedPush !== null
        ? buildFollowedRebindFromPush(prevBinding, entry, item.verifiedPush)
        : null

      if (followedPayload !== null) {
        const res = await session.session.submitAuthority([followedPayload.says], { shown: followedPayload.shown })
        if (!res.ok) {
          applyError = `release-line rebind rejected: ${res.code ?? 'unknown'}`
        } else {
          await session.sync()
          const after = session.session.authority?.latest().registers.bindingOf(item.topic)
          toProgramHash = after?.programHash ?? null
          const foldRefused = session.followedReleases().find(r => r.topics.includes(item.topic!))?.refused ?? null
          if (foldRefused !== null) {
            applyError = `fold-time state conversion refused: ${foldRefused}`
          }
        }
      } else {
        const nextFollows = prevBinding?.follows !== undefined
          ? {
              source: prevBinding.follows.source,
              path: prevBinding.follows.path,
              seq: entry.seq,
              stateSchemaVersion: entry.stateSchemaVersion ?? prevBinding.follows.stateSchemaVersion,
            }
          : undefined
        const res = await session.rebindTopic({
          topic: prevBinding?.topics ?? item.topic,
          module: entry.pkgRef,
          exportName: entry.exportName ?? prevBinding?.exportName ?? 'default',
          imports: { ...(prevBinding?.imports ?? {}), ...(entry.imports ?? {}) },
          builtins: { ...(prevBinding?.builtins ?? {}), ...(entry.builtins ?? {}) },
          ...(prevBinding?.config !== undefined ? { config: prevBinding.config } : {}),
          ...(nextFollows !== undefined ? { follows: nextFollows } : {}),
        })
        await session.sync()
        toProgramHash = res.programHash
      }
    } catch (err) {
      applyError = err instanceof Error ? err.message : String(err)
    }

    // Step 5: Post-upgrade verification hook
    let postFailReason: string | null = applyError
    if (postFailReason === null && options.verifyPostUpgrade !== undefined) {
      try {
        const check = await options.verifyPostUpgrade(session, item)
        if (check !== undefined && check !== null && typeof check === 'object' && check.ok === false) {
          postFailReason = check.reason ?? 'post-upgrade verification returned ok: false'
        }
      } catch (err) {
        postFailReason = `post-upgrade verification threw: ${err instanceof Error ? err.message : String(err)}`
      }
    }

    // Step 6: Automatic rollback if post-upgrade check failed and we had a previous binding
    if (postFailReason !== null) {
      if (policy.autoRollback && prevBinding !== null && toProgramHash !== null && toProgramHash !== prevProgramHash) {
        try {
          const restoredFollows = prevBinding.follows !== undefined
            ? {
                source: prevBinding.follows.source,
                path: prevBinding.follows.path,
                seq: prevBinding.follows.seq,
                stateSchemaVersion: prevBinding.follows.stateSchemaVersion,
              }
            : undefined
          const rb = await session.rebindTopic({
            topic: prevBinding.topics,
            module: prevBinding.module,
            exportName: prevBinding.exportName,
            imports: prevBinding.imports,
            builtins: prevBinding.builtins,
            ...(prevBinding.config !== undefined ? { config: prevBinding.config } : {}),
            ...(restoredFollows !== undefined ? { follows: restoredFollows } : {}),
          })
          await session.sync()
          const rec: UpgradeAuditRecord = {
            id: auditId,
            startedAtMs,
            finishedAtMs: Date.now(),
            key: item.key,
            topic: item.topic,
            classification: item.classification,
            fromVersion: item.currentVersion,
            toVersion: item.targetVersion,
            fromProgramHash: prevProgramHash,
            toProgramHash,
            fromSeq: item.currentSeq,
            toSeq: item.targetSeq,
            dryRun,
            outcome: 'rolled-back',
            reason: postFailReason,
            rollback: { attempted: true, ok: true, restoredProgramHash: rb.programHash },
            verification: item.verification,
          }
          records.push(rec)
          rolledBack++
          await recordAudit(rec, options)
          continue
        } catch (rbErr) {
          const rec: UpgradeAuditRecord = {
            id: auditId,
            startedAtMs,
            finishedAtMs: Date.now(),
            key: item.key,
            topic: item.topic,
            classification: item.classification,
            fromVersion: item.currentVersion,
            toVersion: item.targetVersion,
            fromProgramHash: prevProgramHash,
            toProgramHash,
            fromSeq: item.currentSeq,
            toSeq: item.targetSeq,
            dryRun,
            outcome: 'failed',
            reason: postFailReason,
            rollback: { attempted: true, ok: false, reason: rbErr instanceof Error ? rbErr.message : String(rbErr) },
            verification: item.verification,
          }
          records.push(rec)
          refused++
          await recordAudit(rec, options)
          continue
        }
      }

      const rec: UpgradeAuditRecord = {
        id: auditId,
        startedAtMs,
        finishedAtMs: Date.now(),
        key: item.key,
        topic: item.topic,
        classification: item.classification,
        fromVersion: item.currentVersion,
        toVersion: item.targetVersion,
        fromProgramHash: prevProgramHash,
        toProgramHash,
        fromSeq: item.currentSeq,
        toSeq: item.targetSeq,
        dryRun,
        outcome: 'failed',
        reason: postFailReason,
        verification: item.verification,
      }
      records.push(rec)
      refused++
      await recordAudit(rec, options)
      continue
    }

    const rec: UpgradeAuditRecord = {
      id: auditId,
      startedAtMs,
      finishedAtMs: Date.now(),
      key: item.key,
      topic: item.topic,
      classification: item.classification,
      fromVersion: item.currentVersion,
      toVersion: item.targetVersion,
      fromProgramHash: prevProgramHash,
      toProgramHash,
      fromSeq: item.currentSeq,
      toSeq: item.targetSeq,
      dryRun,
      outcome: 'upgraded',
      reason: item.isYankRollback ? `Emergency rollback to ${entry.version} verified and applied` : `Upgraded to ${entry.version}`,
      verification: item.verification,
    }
    records.push(rec)
    upgraded++
    await recordAudit(rec, options)
  }

  return { records, upgraded, rolledBack, refused, skipped }
}
