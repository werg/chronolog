export { createApplicationSession, type CreateApplicationSessionOptions } from './index.js'
export { openBrowserDevice } from './browser-device.js'
export { requestPersistentStorage, persistentStorageState, wipeBrowserProfile, browserProfileDatabases } from './browser-profile.js'
export { createApplicationOwner } from './session-owner.js'
export type * from './owner-types.js'
export { openWorkerWebRtcConnection } from './worker-transport.js'
import type { probeBrowserCapabilities as ProbeBrowserCapabilities } from './browser-capabilities.js'
export async function probeBrowserCapabilities(...args: Parameters<typeof ProbeBrowserCapabilities>) { return (await import('./browser-capabilities.js')).probeBrowserCapabilities(...args) }
export {
  serveTabWorkerOwner,
  type TabWorkerOwnedSession,
  type ServeTabWorkerOwnerOptions,
  type TabWorkerConfiguration,
  type TabWorkerOpenContext,
  type TabWorkerOwnerHandle,
  type TabWorkerScope,
  type TabWorkerServices,
} from './worker-tab-owner.js'
export { FACTS_SOURCE_STORE } from './session-types.js'
export { connectHttpSync, httpSyncFactId, HTTP_SYNC_SOURCE, stageHttpSyncFacts, type HttpSyncLink, type HttpSyncLinkOptions, type HttpSyncLinkResult } from './http-sync-link.js'
export { createBrowserReducerHost, createBrowserWasiRunLane, browserReducerEndpoint, isReducerWorkerScope, REDUCER_WORKER_NAME_PREFIX, type BrowserReducerHostOptions } from './reducer-host-browser.js'

export * from './application-binding.js'
