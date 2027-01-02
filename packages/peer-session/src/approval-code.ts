/**
 * Recovery codes (docs/APPROVALS.md, "A second way in"): a secret on paper that stands for a passkey that is lost. 32 characters in eight groups: 128 bits by
 * chance, and 18 that check them, so that one written down or typed wrongly is caught before anybody waits for it. It becomes keys in the same way as
 * a passkey's secret does (`passkeySecret`). Only the approval window makes one or reads one.
 */
import { NotShown } from './approval-view.js'
import { passkeySecret, type PasskeySecret } from './passkey.js'

/** No two that look alike, also by hand: without 0 O, 1 I L, 2 Z, 5 S, 8 B, and U beside V. */
const LETTERS = 'ACDEFGHJKMNPQRTVWXY34679'
const BASE = BigInt(LETTERS.length), LENGTH = 32, GROUP = 4, SECRET_BYTES = 16, CHECK_BITS = 18n
const USE = 'chronolog/recovery-code/v1'

const digest = async (use: string, secret: Uint8Array): Promise<Uint8Array<ArrayBuffer>> => {
  const name = new TextEncoder().encode(`${USE}/${use}`), all = new Uint8Array(name.length + 1 + secret.length)
  all.set(name)
  all.set(secret, name.length + 1)
  try { return new Uint8Array(await crypto.subtle.digest('SHA-256', all)) } finally { all.fill(0) }
}
const numberOf = (bytes: Uint8Array): bigint => bytes.reduce((n, b) => (n << 8n) | BigInt(b), 0n)
const checkOf = async (secret: Uint8Array): Promise<bigint> => numberOf((await digest('check', secret)).subarray(0, 3)) >> (24n - CHECK_BITS)

/** A new one, in its groups. */
export const newCode = (): Promise<readonly string[]> => codeOf(crypto.getRandomValues(new Uint8Array(SECRET_BYTES)))

/** The code that stands for these 16 bytes, which are wiped. */
export async function codeOf(secret: Uint8Array): Promise<readonly string[]> {
  if (secret.length !== SECRET_BYTES) throw new TypeError('a recovery code stands for 16 bytes')
  let left = (numberOf(secret) << CHECK_BITS) | await checkOf(secret), text = ''
  secret.fill(0)
  for (let i = 0; i < LENGTH; i++) { text = LETTERS[Number(left % BASE)]! + text; left /= BASE }
  return Array.from({ length: LENGTH / GROUP }, (_, i) => text.slice(i * GROUP, (i + 1) * GROUP))
}

/** What a code gives, in the way that a passkey gives it. Small letters, and whatever stands between the groups, don't matter. Rejects with `NotShown`, in words for whoever typed it. */
export async function codeSecret(typed: string): Promise<PasskeySecret> {
  const text = typed.toUpperCase().replace(/[\s\-–—.,·]/gu, ''), other = [...text].find(c => !LETTERS.includes(c))
  // What was typed is never said again but for the one character that can't be in any code
  if (other !== undefined) throw new NotShown(`There is no “${other}” in these codes. Look at that place again.`)
  if (text.length !== LENGTH) throw new NotShown(`The code has ${LENGTH} characters, and this has ${text.length}.`)
  let left = [...text].reduce((n, c) => n * BASE + BigInt(LETTERS.indexOf(c)), 0n)
  const check = left & ((1n << CHECK_BITS) - 1n), secret = new Uint8Array(SECRET_BYTES)
  left >>= CHECK_BITS
  for (let i = SECRET_BYTES - 1; i >= 0; i--) { secret[i] = Number(left & 0xffn); left >>= 8n }
  if (left !== 0n || check !== await checkOf(secret)) throw new NotShown('This isn\'t the whole code as it was written. Compare each character.')
  const bytes = await digest('secret', secret)
  secret.fill(0)
  try { return await passkeySecret(bytes) } finally { bytes.fill(0) }
}
