export { requestPersistentStorage, persistentStorageState, wipeBrowserProfile, browserProfileDatabases } from './browser-profile.js'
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
export { browserReducerEndpoint } from './reducer-endpoints.js'
export { createBrowserReducerHost, createBrowserWasiRunLane, isReducerWorkerScope, REDUCER_WORKER_NAME_PREFIX, type BrowserReducerHostOptions } from './reducer-host-browser.js'
export { defaultReducerHost, setDefaultReducerHost } from './reducer-host-default.js'
// For a bundle that serves QuickJS elsewhere: reducer workers run the host's script, and would not find it
export { provideQuickJsWasm } from '../../materializer/src/quickjs-source.js'

export * from './index.js'
