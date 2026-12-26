/**
 * Rows of other logs and domains named in a write (`LogSubmission.refs`), and the zero-knowledge ones
 * (`docs/CROSS_DOMAIN.md`). A session loads this with the first write that names any.
 */
import { blake3Sync, bytesToHex, hexToBytes, utf8, type Path, type Step } from '@chronolog/canonical'
import { MAX_SHOWN_ROWS, outboxPurposeContext, outboxReceiverKey } from '@chronolog/kernel'
import { extractAnchorSalt, extractMapMessageWitness, extractMapPathWitness } from '@chronolog/state-tree/witnesses'
import type { LogApplicationSession, LogRef, ProveBalanceRefInput, ProveOutboxRefInput, ShowZkInput } from './log-application.js'
import type { ShowRow, ShowRowsOptions } from './show-rows.js'
import type { ShownWithKeys } from './log-session-types.js'

/** Resolve `LogSubmission.refs` into compact `ShownWithKeys`, grouping open refs per `(sourceApp, domain, as)` and packing ZK refs via `showZk`. */
export async function resolveRefs(app: LogApplicationSession, refs: readonly LogRef[], base?: ShownWithKeys): Promise<ShownWithKeys> {
  const groups = new Map<string, { readonly source: LogApplicationSession; readonly domain: string; readonly self: boolean; readonly as?: string; neighbours: boolean; readonly rows: ShowRow[] }>()
  const zkRefs: Array<{ readonly source: LogApplicationSession; readonly ref: LogRef; readonly self: boolean }> = []
  for (const ref of refs) {
    const source = ref.log ?? app, self = ref.log === undefined && ref.as === undefined
    if (ref.zk !== undefined) {
      zkRefs.push({ source, ref, self })
      continue
    }
    const key = `${source.logId}\0${ref.domain}\0${self ? 'self' : ref.as ?? ''}`
    let group = groups.get(key)
    if (group === undefined) {
      group = { source, domain: ref.domain, self, ...(ref.as === undefined ? {} : { as: ref.as }), neighbours: ref.neighbours === true, rows: [] }
      groups.set(key, group)
    } else if (ref.neighbours === true) {
      group.neighbours = true
    }
    if (ref.fields === '*') {
      const hasOnce = ref.once !== undefined && ref.once !== null
      if (ref.once !== undefined && ref.once !== null) group.rows.push({ path: ref.path, taker: ref.once })
      const expanded = await expandWildcardPaths(source, ref.domain, ref.path, MAX_SHOWN_ROWS - (hasOnce ? 1 : 0))
      for (const leafPath of expanded) group.rows.push({ path: leafPath, taker: null })
    } else if (ref.fields !== undefined && ref.fields.length > 0) {
      if (ref.once !== undefined && ref.once !== null) group.rows.push({ path: ref.path, taker: ref.once })
      for (const field of ref.fields) group.rows.push({ path: [...ref.path, field], taker: null })
    } else {
      group.rows.push({ path: ref.path, taker: ref.once ?? null })
    }
  }
  const allRows = [...base?.rows ?? []]
  const allKeys = [...base?.keys ?? []]
  for (const group of groups.values()) {
    const built = await group.source.show(group.domain, group.rows, {
      ...(group.self ? { self: true } : group.as !== undefined ? { as: group.as } : {}),
      ...(group.neighbours ? { neighbours: true } : {}),
    })
    if (built === null) throw Object.assign(new Error(`REF_UNAVAILABLE:${group.domain}`), { code: 'REF_UNAVAILABLE' })
    allRows.push(...built.rows)
    allKeys.push(...built.keys)
  }
  for (const { source, ref, self } of zkRefs) {
    const zk = ref.zk!
    const built = await source.showZk(ref.domain, {
      anchorPath: ref.path,
      statement: zk.statement,
      stark: zk.stark,
      ...(zk.verifier === undefined ? {} : { verifier: zk.verifier }),
      ...(ref.once === undefined ? {} : { taker: ref.once }),
    }, self ? { self: true } : ref.as !== undefined ? { as: ref.as } : undefined)
    if (built === null) throw Object.assign(new Error(`REF_UNAVAILABLE:${ref.domain}`), { code: 'REF_UNAVAILABLE' })
    allRows.push(...built.rows)
    allKeys.push(...built.keys)
  }
  // Deduplicate whole keys by scheme + key bytes
  const seen = new Set<string>()
  const uniqueKeys = allKeys.filter(k => {
    const id = `${k[0]}:${bytesToHex(k[1])}`
    if (seen.has(id)) return false
    seen.add(id)
    return true
  })
  return { rows: allRows, keys: uniqueKeys }
}

/** Recursively expand `fields: '*'` under `basePath` into leaf paths (enforcing `maxLeaves`). */
async function expandWildcardPaths(source: LogApplicationSession, domain: string, basePath: Path, maxLeaves: number = MAX_SHOWN_ROWS): Promise<readonly Path[]> {
  const walk = (root: unknown, steps: readonly Step[]): unknown => {
    let cur: unknown = root
    for (const step of steps) {
      if (cur === null || cur === undefined) return undefined
      if (Array.isArray(cur) && typeof step === 'number') cur = cur[step]
      else if (cur instanceof Map) cur = cur.get(step)
      else if (typeof cur === 'object' && !(cur instanceof Uint8Array)) cur = (cur as Record<string, unknown>)[String(step)]
      else return undefined
    }
    return cur
  }
  let target: unknown
  const engine = source.session.settledEngine(domain) ?? source.session.getEngine(domain)
  if (basePath[0] === 'topic' && typeof basePath[1] === 'string') {
    target = walk(engine.getTopicState(basePath[1]), basePath.slice(2))
  } else if (basePath[0] === 'export' && typeof basePath[1] === 'string' && typeof basePath[2] === 'string') {
    const exported = await source.session.readExport(domain, basePath[1], basePath[2])
    target = walk(exported, basePath.slice(3))
  } else if (basePath[0] === 'out' && typeof basePath[1] === 'string' && typeof basePath[2] === 'string') {
    const row = engine.outboxRows().get(basePath[1])?.get(basePath[2])
    target = row === undefined ? undefined : walk({ entry: row.entry, source: row.source, author: row.author, payload: row.payload, ends: row.ends }, basePath.slice(3))
  }
  const leaves: Path[] = []
  const collect = (val: unknown, prefix: Path): void => {
    if (val !== null && typeof val === 'object' && !Array.isArray(val) && !(val instanceof Uint8Array)) {
      const entries = val instanceof Map ? [...val.entries()] : Object.entries(val as Record<string, unknown>)
      if (entries.length === 0) {
        if (leaves.length >= maxLeaves) throw Object.assign(new Error(`REF_WILDCARD_TOO_WIDE: fields '*' under ${basePath.join('/')} exceeds ${maxLeaves} leaves`), { code: 'REF_WILDCARD_TOO_WIDE' })
        leaves.push(prefix)
        return
      }
      for (const [k, v] of entries) {
        collect(v, [...prefix, typeof k === 'number' || typeof k === 'string' || k instanceof Uint8Array ? k : String(k)])
      }
      return
    }
    if (leaves.length >= maxLeaves) throw Object.assign(new Error(`REF_WILDCARD_TOO_WIDE: fields '*' under ${basePath.join('/')} exceeds ${maxLeaves} leaves`), { code: 'REF_WILDCARD_TOO_WIDE' })
    leaves.push(prefix)
  }
  if (target !== undefined) collect(target, basePath)
  return leaves.length > 0 ? leaves : [basePath]
}

/**
 * High-level builder for a `Shape::Balance` (`kind=5`) ZK `LogRef`: proves that the private
 * 16-byte fixed-width balance at `[...input.path, input.key]` in `input.domain` is `>= input.least`
 * without revealing `input.key` or the exact balance. Returns `null` if no signed root covers it yet.
 */
export async function proveBalanceRef(app: LogApplicationSession, input: ProveBalanceRefInput): Promise<LogRef | null> {
  const source = input.log ?? app
  const self = input.log === undefined && input.as === undefined
  const showOpts = self ? { self: true } : input.as !== undefined ? { as: input.as } : undefined
  const proved = await source.show(input.domain, [{ path: [...input.path, input.key], taker: null }], showOpts)
  if (proved === null || proved.rows.length === 0 || !(proved.rows[0]!.proof instanceof Uint8Array)) return null
  const mapWitness = extractMapPathWitness(proved.rows[0]!.proof, input.path, input.key)
  const purpose = typeof input.purpose === 'string' ? blake3Sync(utf8(input.purpose)) : input.purpose
  const { loadZkSeat, proveBalance } = await import('@chronolog/zk-seat')
  const runtime = await loadZkSeat()
  const bundle = await proveBalance({
    mapWitness,
    leastBalance: typeof input.least === 'bigint' ? input.least : BigInt(Math.trunc(input.least)),
    purpose,
    ...(input.paddedDepth === undefined ? {} : { paddedDepth: input.paddedDepth }),
  }, runtime)
  return {
    domain: input.domain,
    path: input.path,
    ...(input.log === undefined ? {} : { log: input.log }),
    ...(input.as === undefined ? {} : { as: input.as }),
    zk: {
      statement: bundle.statement,
      stark: bundle.proof,
      ...(input.verifier === undefined ? {} : { verifier: input.verifier }),
    },
  }
}

/**
 * High-level builder for a `Shape::MapMessage` (`kind=4`) ZK `LogRef`: proves membership of a
 * private outbox row (`out/<receiver>/<rowId>`) and binds its dual-blind nullifier `mark` to
 * `(taker, [log, domain], ['out', receiver])` so it collides identically with open `applyOutbox`.
 */
export async function proveOutboxRef(app: LogApplicationSession, input: ProveOutboxRefInput): Promise<LogRef | null> {
  const source = input.log ?? app
  const self = input.log === undefined && input.as === undefined
  const showOpts = self ? { self: true } : input.as !== undefined ? { as: input.as } : undefined
  const receiverKey = typeof input.receiver === 'string' ? input.receiver : outboxReceiverKey(input.receiver)
  const takerPath: Path = typeof input.taker === 'string' ? ['topic', input.taker] : input.taker
  const proved = await source.show(input.domain, [{ path: ['out', receiverKey, input.rowId, 'head'], taker: null }], showOpts)
  if (proved === null || proved.rows.length === 0 || !(proved.rows[0]!.proof instanceof Uint8Array)) return null
  const mapWitness = extractMapMessageWitness(proved.rows[0]!.proof, ['out', receiverKey], input.rowId)
  const context = outboxPurposeContext(takerPath, { log: hexToBytes(source.logId), domain: input.domain, map: ['out', receiverKey] })
  const purpose = typeof input.purpose === 'string' ? blake3Sync(utf8(input.purpose)) : input.purpose
  const { loadZkSeat, proveMapMessage } = await import('@chronolog/zk-seat')
  const runtime = await loadZkSeat()
  const bundle = await proveMapMessage({
    mapWitness,
    context,
    validAtMinute: input.validAtMinute ?? Math.floor(Date.now() / 60_000),
    leastAmount: input.leastAmount === undefined ? 0n : (typeof input.leastAmount === 'bigint' ? input.leastAmount : BigInt(Math.trunc(input.leastAmount))),
    msgKind: input.kind ?? 0,
    to: input.to ?? 0,
    purpose,
    ...(input.paddedDepth === undefined ? {} : { paddedDepth: input.paddedDepth }),
  }, runtime)
  return {
    domain: input.domain,
    path: ['out', receiverKey],
    once: takerPath,
    ...(input.log === undefined ? {} : { log: input.log }),
    ...(input.as === undefined ? {} : { as: input.as }),
    zk: {
      statement: bundle.statement,
      stark: bundle.proof,
      ...(input.verifier === undefined ? {} : { verifier: input.verifier }),
    },
  }
}

/**
 * Build a zero-knowledge `ShownWithKeys` anchored at `input.anchorPath` under the newest signed state
 * of `domain`, automatically extracting `anchorWitness` and private `anchorSalt` (`docs/CROSS_DOMAIN.md §4`).
 */
export async function showZk(app: LogApplicationSession, domain: string, input: ShowZkInput, options?: ShowRowsOptions): Promise<ShownWithKeys | null> {
  const open = await app.show(domain, [{ path: input.anchorPath, taker: null }], options)
  if (open === null || open.rows.length === 0) return null
  const base = open.rows[0]!
  if (!(base.proof instanceof Uint8Array)) return null
  const anchorWitness = base.proof
  const anchorSalt = extractAnchorSalt(anchorWitness)
  return {
    rows: [{
      ...base,
      rows: [{ path: input.anchorPath, taker: input.taker ?? null }],
      proof: ['zk', input.verifier ?? 'zk-shown', input.statement, input.stark, input.anchorPath, anchorWitness, anchorSalt],
    }],
    keys: open.keys,
  }
}
