import type { LogRules } from './log-rules.js'

/** Everybody may everything, but for what `more` says. */
export const openRules = (more: Partial<LogRules> = {}, fuel = 1_000_000): LogRules =>
  ({ admit: () => ({}), standsAs: () => ({}), can: () => true, words: () => ['write'], holders: () => [], inCircle: () => false, via: () => null, only: () => [[]], fuel: () => fuel, ...more })
