import { laterCode } from './later-code.js'
import type * as LogContentProbe from './log-content-probe.js'
import type * as LogSessionAuthoring from './log-session-authoring.js'

export const recovery = () => import('./log-session-recovery.js')
/** Making batches and voting on them: loaded with an ordering key. */
export const ordering = () => import('./log-session-ordering.js')
/** Entries of keys without a right: loaded with the first program that decides itself what a key may do. */
export const trials = () => import('./log-session-trials.js')
/** Authoring and publishing entries: loaded beside the opening of a session (`LogSession.open`), then called synchronously. */
export const authoring = laterCode<typeof LogSessionAuthoring>(() => import('./log-session-authoring.js'))
/** Content publication probing: loaded with it. */
export const contentProbe = laterCode<typeof LogContentProbe>(() => import('./log-content-probe.js'))
