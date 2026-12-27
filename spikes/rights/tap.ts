/**
 * Opens today's judge for a look from outside, for this comparison only: every call of `applyStatements` is shown to `globalThis.__rights`, and can be
 * made again with the refusals that are about rights left out, to see what the change would have done.
 */
/** As much of a plugin of Vite as this one is. */
interface Plugin { readonly name: string; readonly enforce: 'pre'; transform(code: string, id: string): { readonly code: string; readonly map: null } | undefined }

const RIGHTS = ['AUTHORITY_UNAUTHORIZED', 'AUTHORITY_UNCONFIRMED', 'AUTHORITY_QUORUM_REQUIRED', 'AUTHORITY_SEALED', 'AUTHORITY_DEVICE_RETURNED', 'APPROVAL_REQUIRED', 'AUTHORITY_OLDER_KEY', 'AUTHORITY_UNGOVERNABLE', 'AUTHORITY_QUORUM_LOCKOUT']

export function tapped(code: string): string {
  const start = code.indexOf('function applyStatements('), end = code.indexOf('\n}\n', start) + 3
  if (start < 0 || end < 3) throw new Error('applyStatements is not where it was')
  let body = code.slice(start, end)
  const count = (from: string | RegExp, to: string, least = 1): void => {
    let n = 0
    body = body.replace(typeof from === 'string' ? new RegExp(from.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&'), 'gu') : from, (...m: string[]) => { n++; return to.replace(/\$(\d)/gu, (_, i: string) => m[Number(i)]!) })
    if (n < least) throw new Error(`not found: ${String(from)}`)
  }
  count('function applyStatements(', 'function applyStatements$(')
  for (const c of RIGHTS) {
    count(new RegExp(`return (reject|refuseAfter)\\('${c}'`, 'gu'), `if (!$forced('${c}')) return $1$('${c}'`, 0)
  }
  count('return refuseAfter(shut.governs', "if (!$forced('AUTHORITY_UNAUTHORIZED')) return refuseAfter(shut.governs")
  count(/\breject\(/gu, '$reject(', 20)
  count(/\breject\$\(/gu, 'reject(', 5)
  count(/\brefuseAfter\$\(/gu, 'refuseAfter(', 5)
  count(' !== null) return refused', ' != null) return refused', 20)
  count('refused === null', 'refused == null')
  count(/\b(r|missing|short|taken|full|failed|unseated) !== null\)/gu, '$1 != null)')
  return `${code.slice(0, start)}${body}
let $force = null
const $codes = new Set(${JSON.stringify(RIGHTS)})
const $forced = code => { if ($force === null || !$codes.has(code)) return false; $force.add(code); return true }
const $reject = (code, reason) => ($forced(code) ? null : reject(code, reason))
function applyStatements(genesis, regs, current, entry, assertions, nowMs, fold, check, trying = false) {
  const tap = globalThis.__rights
  const result = applyStatements$(genesis, regs, current, entry, assertions, nowMs, fold, check, trying)
  if (tap === undefined || tap.busy || $force !== null) return result
  tap.busy = true
  try {
    tap.seen({ genesis, regs, entry, assertions, nowMs, trying, result, force: () => {
      $force = new Set()
      try { return { result: applyStatements$(genesis, regs, evaluationOf(genesis, regs), entry, assertions, nowMs, undefined, check, true), codes: [...$force] } } finally { $force = null }
    } })
  } finally { tap.busy = false }
  return result
}
${code.slice(end)}`
}

export const tap = (): Plugin => ({
  name: 'tap',
  enforce: 'pre',
  transform(code, id) {
    return id.endsWith('/peer-session/src/datalog-authority.ts') ? { code: tapped(code), map: null } : undefined
  },
})
