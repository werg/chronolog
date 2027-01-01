import { hmacSha256Sync } from '@chronolog/crypto'
import { hex, utf8 } from './bytes.js'

/** Cloudflare's rate limiting binding has this shape: `{ take: async key => (await env.RELAY_RATE.limit({ key })).success }`. */
export interface Limiter { take(key: string): Promise<boolean> }

export function memoryLimiter({ perMinute, entries = 65_536, now = Date.now }: { readonly perMinute: number; readonly entries?: number; readonly now?: () => number }): Limiter {
  let minute = -1
  const used = new Map<string, number>()
  return {
    async take(key) {
      const at = Math.floor(now() / 60_000)
      if (at !== minute) { used.clear(); minute = at }
      const count = (used.get(key) ?? 0) + 1
      if (!used.has(key) && used.size >= entries) for (const oldest of used.keys()) { used.delete(oldest); break }
      used.set(key, count)
      return count <= perMinute
    },
  }
}

/** Remembers what a gateway has taken, until it would be refused as too old anyway. */
export interface ReplayGuard {
  /** True for the first who brings `id`. All instances of a gateway have to share it, and it has to decide in one step. */
  claim(id: string, until: number): Promise<boolean>
}

/** For one process. When it is full it takes nothing more until something has run out. */
export function memoryReplayGuard({ entries = 100_000, now = Date.now }: { readonly entries?: number; readonly now?: () => number } = {}): ReplayGuard {
  const taken = new Map<string, number>()
  return {
    async claim(id, until) {
      if (taken.has(id)) return false
      if (taken.size >= entries) for (const [old, end] of taken) if (end <= now()) taken.delete(old)
      if (taken.size >= entries) throw new Error('RELAY_REPLAY_GUARD_FULL')
      taken.set(id, until)
      return true
    },
  }
}

/** What one household or host has: an IPv4 address, or the /64 of an IPv6 address. */
export function addressBlock(address: string): string {
  const text = address.trim().toLowerCase().replace(/%.*$/u, ''), mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/u.exec(text)
  if (mapped) return mapped[1]!
  if (!text.includes(':')) return text
  const [head = '', tail] = text.split('::'), groups = head === '' ? [] : head.split(':')
  if (tail !== undefined) {
    const behind = tail === '' ? 0 : tail.split(':').length + (tail.includes('.') ? 1 : 0)
    while (groups.length < 8 - behind) groups.push('0')
    if (tail !== '') groups.push(...tail.split(':'))
  }
  return `${groups.slice(0, 4).map(group => group.replace(/^0+(?=.)/u, '')).join(':')}::/64`
}

/**
 * A name for an address that a limiter may count by, other for every hour. The secret is this instance's own and never stored. So nobody who
 * sees the limiter's keys alone learns an address. Whoever has the secret can try out all IPv4 addresses.
 */
export function addressTag(secret: Uint8Array, address: string | null, now: number): string {
  return hex(hmacSha256Sync(secret, utf8(`${Math.floor(now / 3_600_000)} ${address === null ? '' : addressBlock(address)}`)).subarray(0, 16))
}
