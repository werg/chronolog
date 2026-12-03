import { inject } from 'vitest'
import profile from '../tools/coverage-profile.json' with { type: 'json' }

declare module 'vitest' {
  interface ProvidedContext {
    chronologTestProfile: 'uninstrumented' | 'v8-precise'
  }
}

function currentProfile(): 'uninstrumented' | 'v8-precise' {
  const value = inject('chronologTestProfile')
  if (value !== 'uninstrumented' && value !== 'v8-precise') throw new Error('COVERAGE_PROFILE_MISSING')
  return value
}

/** Only the named, measured harness deadlines change; logical assertions and sample sizes do not. */
export function coverageTimeout(name: keyof typeof profile.allowances, ordinaryMs: number): number {
  const allowance = profile.allowances[name]
  if (ordinaryMs !== allowance.ordinaryMs) throw new Error('COVERAGE_ORDINARY_DEADLINE_CHANGED')
  return currentProfile() === 'v8-precise' ? allowance.instrumentedMs : ordinaryMs
}

/** V8 precise coverage does not qualify the unchanged uninstrumented responsiveness ceiling. */
export function qualifiesUninstrumentedTiming(): boolean {
  return currentProfile() === 'uninstrumented'
}
