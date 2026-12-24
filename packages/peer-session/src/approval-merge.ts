/**
 * A push to a guarded branch, as the approval window shows it (docs/APPROVALS.md): what changes between the commit that is there and the
 * one that would be. Both are named by what is signed, and all below them by their hashes, so a page can hide nothing and add nothing.
 */
import { decodeUtf8 } from '@chronolog/canonical'
import type { EntryReader } from './approval-entry.js'
import { NotShown, type ObjectReader } from './approval-window.js'
import type { ShownChange } from './approval-view.js'

const SHA = /^[0-9a-f]{40}$/u, REVISION = /^[0-9a-f]{64}$/u, DIR = '40000', LINK = '120000', REPOSITORY = '160000'
/** What `source` takes for a push of a commit that is there already, and nothing beside it. */
const FIELDS = ['action', 'ref', 'newSha', 'expectedOldSha', 'expectedRevision', 'cas']

interface Item { readonly mode: string; readonly sha: string }
const text = (bytes: Uint8Array): string => { try { return decodeUtf8(bytes) } catch { throw new NotShown('A name or a commit in this is no text that can be read.') } }

/** A commit's directory, and what its author wrote. */
function readCommit(body: Uint8Array): { readonly tree: string; readonly author: string; readonly message: string } {
  const all = new TextDecoder().decode(body), end = all.indexOf('\n\n'), head = (end < 0 ? all : all.slice(0, end)).split('\n')
  const tree = /^tree ([0-9a-f]{40})$/u.exec(head[0] ?? '')?.[1]
  if (tree === undefined) throw new NotShown('The proposed commit can\'t be read.')
  return { tree, author: /^author (.*?) \d+ [+-]\d{4}$/u.exec(head.find(line => line.startsWith('author ')) ?? '')?.[1] ?? 'nobody named', message: end < 0 ? '' : all.slice(end + 2).trim() }
}

function readTree(body: Uint8Array): Map<string, Item> {
  const out = new Map<string, Item>()
  for (let at = 0; at < body.length;) {
    const space = body.indexOf(0x20, at), nul = body.indexOf(0, space)
    if (space < 0 || nul < 0 || nul + 21 > body.length) throw new NotShown('A folder in this can\'t be read.')
    const mode = text(body.subarray(at, space)), name = text(body.subarray(space + 1, nul))
    if (name === '' || name.includes('/') || out.has(name)) throw new NotShown('A folder in this can\'t be read.')
    out.set(name, { mode, sha: Array.from(body.subarray(nul + 1, nul + 21), b => b.toString(16).padStart(2, '0')).join('') })
    at = nul + 21
  }
  return out
}

const kindOf = (mode: string): string | undefined => ({ [LINK]: 'link', [REPOSITORY]: 'another repository, by its commit', '100755': 'can be run' })[mode]

/** Every file that differs between two directories, by path. */
async function changesBetween(object: ObjectReader, before: string | null, after: string | null, path = ''): Promise<ShownChange[]> {
  if (before === after) return []
  const [a, b] = await Promise.all([before, after].map(async sha => (sha === null ? new Map<string, Item>() : readTree(await object({ git: 'tree', sha })))))
  const bytesOf = async (item: Item | undefined): Promise<Uint8Array | null> =>
    item === undefined ? null : item.mode === REPOSITORY ? new TextEncoder().encode(item.sha) : object({ git: 'blob', sha: item.sha })
  const names = [...new Set([...a!.keys(), ...b!.keys()])].sort()
  return (await Promise.all(names.map(async name => {
    const [x, y] = [a!.get(name), b!.get(name)], [dirX, dirY] = [x?.mode === DIR ? x.sha : null, y?.mode === DIR ? y.sha : null]
    const [fileX, fileY] = [dirX === null ? x : undefined, dirY === null ? y : undefined], full = path + name, out: ShownChange[] = []
    if (dirX !== null || dirY !== null) out.push(...await changesBetween(object, dirX, dirY, `${full}/`))
    if (fileX?.sha === fileY?.sha && fileX?.mode === fileY?.mode) return out
    const was = fileX && kindOf(fileX.mode), is = fileY && kindOf(fileY.mode)
    const note = was === is || fileX === undefined || fileY === undefined ? is ?? was : `${was ?? 'plain file'} → ${is ?? 'plain file'}`
    return [...out, { name: full, how: fileX === undefined ? 'added' : fileY === undefined ? 'removed' : 'changed', ...(note === undefined ? {} : { note: `(${note})` }),
      open: async () => ({ before: await bytesOf(fileX), after: await bytesOf(fileY) }) } satisfies ShownChange]
  }))).flat()
}

export const readMerge: EntryReader = async ({ entry, object }) => {
  const [command] = entry.commands, input = command?.input as Record<string, unknown> | null | undefined
  if (entry.commands.length !== 1 || entry.says.length > 0 || command === undefined || typeof input !== 'object' || input === null || (input['action'] ?? command.command) !== 'push') return null
  const { ref, newSha, expectedOldSha: old, expectedRevision: revision } = input
  // Anything beside these fields, such as `force`, does something this doesn't show
  const known = Object.keys(input).every(key => FIELDS.includes(key)) && input['cas'] === true && (command.command === 'push' || input['action'] === 'push') && entry.content.length === 0
  const from = old === null && revision === null ? null : typeof old === 'string' && SHA.test(old) && typeof revision === 'string' && REVISION.test(revision) ? old : undefined
  if (!known || from === undefined || typeof ref !== 'string' || !ref.startsWith('refs/heads/') || typeof newSha !== 'string' || !SHA.test(newSha)) {
    throw new NotShown('This is a push that does more than put a commit on a branch, so it can\'t be approved here.')
  }
  const commits = await Promise.all([from, newSha].map(async sha => (sha === null ? null : readCommit(await object({ git: 'commit', sha })))))
  const next = commits[1]!, branch = ref.slice('refs/heads/'.length), changes = await changesBetween(object, commits[0]?.tree ?? null, next.tree)
  return {
    title: `Merge into ${branch}?`,
    facts: [['Repository', command.topic], ['Branch', branch], ['Is now', from ?? 'empty'], ['Becomes', newSha]],
    words: [{ who: `${next.author} wrote, says the commit`, text: next.message === '' ? '(nothing)' : next.message }],
    ...(changes.length === 0 ? { warnings: ['No file changes: only the history does.'] } : {}),
    changes, yes: `Merge into ${branch}`,
  }
}
