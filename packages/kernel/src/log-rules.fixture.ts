import type { LogRules } from './log-rules.js'

/** Rules by which everybody writes everything, or as `more` says. */
export const openRules = (more: Partial<LogRules> = {}, fuel = 1_000_000): LogRules => ({ admit: () => ({}), person: () => null, can: () => true, fuel: () => fuel, ...more })
