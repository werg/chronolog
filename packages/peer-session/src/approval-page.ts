/** The approval window as a page of its own (`@chronolog/peer-session/approval-window`, docs/APPROVALS.md): whoever serves it gives it an address, a style and nothing else. */
import { readAuthority } from './approval-authority.js'
import { alsoKind, entryKind, keyKind, objectHolds, type EntryReader } from './approval-entry.js'
import { readMerge } from './approval-merge.js'
import { startApprovalWindow, type ApprovalKind, type ApprovalWindowConfig } from './approval-window.js'

export { alsoKind, approvalPurpose, entryKind, keyKind, MAX_APPROVAL_SKEW_MS, objectHolds, type EntryAsked, type EntryReader } from './approval-entry.js'
export { NotShown, type Agreed, type ApprovalKind, type AskedFor, type ObjectReader } from './approval-window.js'
export { visible, type Shown, type ShownChange, type ShownWrite } from './approval-view.js'
export { checkedRows } from './approval-shown.js'
export { readAuthority } from './approval-authority.js'
export { readMerge } from './approval-merge.js'
export type { WayAct, WayAsked, Ways, WaysAnswer, WaysAsked, WayKey, WayReader, WayShown, WaySigner } from './approval-ways.js'
export type { SignersWayAnswer, SignersWayAsked } from './approval-signers.js'

export interface ApprovalPageConfig extends Pick<ApprovalWindowConfig, 'root' | 'passkey'> {
  /** Writes of the host's own programs, before those every host can show. */
  readonly readers?: readonly EntryReader[]
  /** Other things somebody may be asked for here. */
  readonly kinds?: readonly ApprovalKind[]
}

/** Show what a page asks, and sign it for whoever agrees. */
export function serveApprovals({ root, passkey, readers = [], kinds = [] }: ApprovalPageConfig): void {
  const all = [...readers, readMerge, readAuthority]
  startApprovalWindow({ root, passkey, holds: objectHolds, kinds: [entryKind(all), alsoKind(all), keyKind, ...kinds] })
}
