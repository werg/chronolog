/**
 * Native `git-remote-chronolog` remote-helper core (docs/SOVEREIGN_UPDATES.md §3.3).
 *
 * Supports:
 *  - URLs: `chronolog://<logId>`, `chronolog+https://<host>/<logId>`, `chronolog+peer://<logId>`
 *  - Partial/lazy clones (`--filter=blob:none`, sparse checkout over `chronolog-source-tree/v1`)
 *  - Transparent chunking of >64-commit pushes with atomic final ref move
 *  - Push options (`-o ci`, `-o propose`, `-o stage=<stream>`, `-o publish`)
 *  - Lossless SHA-1 bidirectional GitHub/Git mirror planning
 */

const LOG_ID_RE = /^[0-9a-f]{64}$/u
export const GIT_REMOTE_MAX_COMMITS_PER_CHUNK = 64

export type ChronologGitTransport = 'local' | 'https' | 'peer'

export interface ParsedChronologGitUrl {
  readonly transport: ChronologGitTransport
  readonly logId: string
  readonly hostUrl: string | null
  readonly branch: string | null
}

/** A slash-separated name: no empty, `.` or `..` segment (a branch or channel stream). */
function isSegmentedName(name: string): boolean {
  return name.split('/').every(segment => segment !== '' && segment !== '.' && segment !== '..')
}

/** Parse `chronolog://<logId>`, `chronolog+https://<host>/<logId>`, or `chronolog+peer://<logId>`. */
export function parseChronologGitUrl(raw: string): ParsedChronologGitUrl {
  const parsed = parseUrl(raw)
  if (parsed.branch !== null && !isSegmentedName(parsed.branch)) {
    throw new Error(`CHRONOLOG_GIT_URL_INVALID: branch ${JSON.stringify(parsed.branch)} has an empty, . or .. segment`)
  }
  return parsed
}

function parseUrl(raw: string): ParsedChronologGitUrl {
  const trimmed = raw.trim()
  const localMatch = /^chronolog:\/\/([0-9a-f]{64})(?:\/([A-Za-z0-9._/-]+))?$/u.exec(trimmed)
  if (localMatch) {
    return { transport: 'local', logId: localMatch[1]!, hostUrl: null, branch: localMatch[2] ?? null }
  }
  const peerMatch = /^chronolog\+peer:\/\/([0-9a-f]{64})(?:\/([A-Za-z0-9._/-]+))?$/u.exec(trimmed)
  if (peerMatch) {
    return { transport: 'peer', logId: peerMatch[1]!, hostUrl: null, branch: peerMatch[2] ?? null }
  }
  const httpMatch = /^chronolog\+(https?:\/\/[^/\s]+)(?:\/logs?)?\/([0-9a-f]{64})(?:\/([A-Za-z0-9._/-]+))?$/u.exec(trimmed)
  if (httpMatch && LOG_ID_RE.test(httpMatch[2]!)) {
    return { transport: 'https', logId: httpMatch[2]!, hostUrl: httpMatch[1]!, branch: httpMatch[3] ?? null }
  }
  throw new Error(`CHRONOLOG_GIT_URL_INVALID: unsupported remote URL ${JSON.stringify(raw)}`)
}

export interface GitPushOptions {
  readonly ci: boolean
  readonly propose: boolean
  readonly publish: boolean
  readonly stageStream: string | null
  readonly forceWithLease: ReadonlyMap<string, string | null>
  readonly raw: readonly string[]
}

/** Parse `-o` / `option push-option` strings from `git push`. */
export function parseGitRemotePushOptions(options: readonly string[]): GitPushOptions {
  let ci = false
  let propose = false
  let publish = false
  let stageStream: string | null = null
  const forceWithLease = new Map<string, string | null>()
  for (const opt of options) {
    const s = opt.trim()
    if (s === 'ci' || s === 'ci=1' || s === 'ci=true') ci = true
    else if (s === 'propose' || s === 'propose=1' || s === 'propose=true') propose = true
    else if (s === 'publish' || s === 'publish=1' || s === 'publish=true') publish = true
    else if (s.startsWith('stage=')) {
      const val = s.slice('stage='.length).trim()
      const stream = val.startsWith('channel/') ? val : `channel/${val}`
      if (!isSegmentedName(stream.slice('channel/'.length))) {
        throw new Error(`CHRONOLOG_GIT_PUSH_OPTION_INVALID: stage=${val} names no stream (empty, . or .. segment)`)
      }
      stageStream = stream
    } else if (s.startsWith('cas=')) {
      const eq = s.slice(4)
      const colon = eq.indexOf(':')
      if (colon > 0) forceWithLease.set(eq.slice(0, colon), eq.slice(colon + 1) || null)
    }
  }
  return { ci, propose, publish, stageStream, forceWithLease, raw: [...options] }
}

/**
 * Split a long list of commits (oldest first) into reducer-sized storing chunks (<= 64 commits),
 * moving the target ref atomically on the final chunk only.
 */
export function chunkCommitsForPush<T>(
  commits: readonly T[],
  ref: string,
  expectedOldSha: string | null,
  newSha: string,
  maxPerChunk = GIT_REMOTE_MAX_COMMITS_PER_CHUNK,
): readonly { readonly commits: readonly T[]; readonly moveRef: boolean; readonly ref?: string; readonly expectedOldSha?: string | null; readonly newSha?: string }[] {
  if (commits.length === 0) {
    return [{ commits: [], moveRef: true, ref, expectedOldSha, newSha }]
  }
  const out: { readonly commits: readonly T[]; readonly moveRef: boolean; readonly ref?: string; readonly expectedOldSha?: string | null; readonly newSha?: string }[] = []
  for (let i = 0; i < commits.length; i += maxPerChunk) {
    const slice = commits.slice(i, i + maxPerChunk)
    const isLast = i + maxPerChunk >= commits.length
    out.push(
      isLast
        ? { commits: slice, moveRef: true, ref, expectedOldSha, newSha }
        : { commits: slice, moveRef: false },
    )
  }
  return out
}

export interface GitRemoteSessionState {
  filterBlobNone: boolean
  verbosity: number
  dryRun: boolean
  readonly pushOptions: string[]
}

/** Create fresh `gitremote-helpers(7)` protocol state. */
export function createGitRemoteState(): GitRemoteSessionState {
  return { filterBlobNone: false, verbosity: 1, dryRun: false, pushOptions: [] }
}

/** Handle one `capabilities` or `option` line of the `gitremote-helpers(7)` wire protocol. */
export function handleGitRemoteControlLine(line: string, state: GitRemoteSessionState): readonly string[] | null {
  const trimmed = line.trim()
  if (trimmed === 'capabilities') {
    return ['fetch', 'push', 'option', 'push-option', 'filter', '']
  }
  if (trimmed.startsWith('option ')) {
    const rest = trimmed.slice('option '.length)
    const space = rest.indexOf(' ')
    const name = space >= 0 ? rest.slice(0, space) : rest
    const val = space >= 0 ? rest.slice(space + 1) : ''
    if (name === 'verbosity') {
      state.verbosity = Number(val) || 1
      return ['ok']
    }
    if (name === 'dry-run') {
      state.dryRun = val === 'true'
      return ['ok']
    }
    if (name === 'filter') {
      if (val === 'blob:none') {
        state.filterBlobNone = true
        return ['ok']
      }
      return ['unsupported']
    }
    if (name === 'push-option') {
      state.pushOptions.push(val)
      return ['ok']
    }
    if (name === 'progress' || name === 'cloning') return ['ok']
    return ['unsupported']
  }
  return null
}

export interface GitMirrorPlan {
  readonly pushRefs: readonly { readonly ref: string; readonly sha: string }[]
  readonly deleteRefs: readonly string[]
  readonly inSync: readonly string[]
}

/** Compute a lossless Git ref mirror plan between canonical Chronolog refs and an external mirror (e.g. GitHub). */
export function planGitMirror(
  canonicalRefs: Readonly<Record<string, string>>,
  mirrorRefs: Readonly<Record<string, string>>,
  options: { readonly includePrefixes?: readonly string[]; readonly prune?: boolean } = {},
): GitMirrorPlan {
  const prefixes = options.includePrefixes ?? ['refs/heads/', 'refs/tags/', 'refs/releases/']
  const allowed = (ref: string) => prefixes.some(p => ref.startsWith(p))
  const pushRefs: { ref: string; sha: string }[] = []
  const inSync: string[] = []
  for (const ref of Object.keys(canonicalRefs).sort()) {
    if (!allowed(ref)) continue
    const sha = canonicalRefs[ref]!
    if (mirrorRefs[ref] === sha) inSync.push(ref)
    else pushRefs.push({ ref, sha })
  }
  const deleteRefs: string[] = []
  if (options.prune === true) {
    for (const ref of Object.keys(mirrorRefs).sort()) {
      if (allowed(ref) && !(ref in canonicalRefs)) deleteRefs.push(ref)
    }
  }
  return { pushRefs, deleteRefs, inSync }
}
