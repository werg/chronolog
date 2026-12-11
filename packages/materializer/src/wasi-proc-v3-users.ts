import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { digestStr } from './wasi-proc-v3-vfs.js'

type User = { readonly user: string; readonly uid: number }
type UserResult = User | User[] | null

/** Normalize once per invocation; ordering and duplicate resolution must not depend on map insertion. */
export function wasiProcUsers(context: JsonValue): (key: string) => UserResult | undefined {
  const accounts = context !== null && typeof context === 'object' && !Array.isArray(context) ? (context as Record<string, JsonValue>)['accounts'] : null
  let users: User[] | undefined
  let names: Map<string, User> | undefined
  let uids: Map<number, User> | undefined
  return key => {
    if (users === undefined) {
      users = []
      names = new Map()
      uids = new Map()
      if (accounts !== null && typeof accounts === 'object') for (const entry of Object.values(accounts)) {
        if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) continue
        const { user, uid } = entry as Record<string, JsonValue>
        if (typeof user !== 'string' || user.length === 0 || typeof uid !== 'number' || !Number.isInteger(uid) || uid < 0 || uid > 0x7fff_ffff) continue
        users.push({ user, uid })
      }
      users.sort((a, b) => a.uid - b.uid || (a.user < b.user ? -1 : a.user > b.user ? 1 : 0))
      for (const entry of users) {
        if (!names.has(entry.user)) names.set(entry.user, entry)
        if (!uids.has(entry.uid)) uids.set(entry.uid, entry)
      }
    }
    if (key === 'user:*') return users
    if (key.startsWith('user:name:') && key.length > 10) return names!.get(key.slice(10)) ?? null
    if (/^user:uid:(?:0|[1-9][0-9]{0,9})$/u.test(key)) {
      const uid = Number(key.slice(9))
      if (uid <= 0x7fff_ffff) return uids!.get(uid) ?? null
    }
    return undefined
  }
}

export const userLookupKey = (name: string | null, uid: number): string =>
  name !== null ? 'user:name:' + name : uid < 0 ? 'user:*' : 'user:uid:' + uid

export const userLookupDigest = (result: UserResult): string => digestStr(canonicalJson(result))
