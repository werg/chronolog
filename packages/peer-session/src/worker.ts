import type { probeBrowserCapabilities as ProbeBrowserCapabilities } from './browser-capabilities.js'
export async function probeBrowserCapabilities(...args: Parameters<typeof ProbeBrowserCapabilities>) { return (await import('./browser-capabilities.js')).probeBrowserCapabilities(...args) }
export { browserReducerEndpoint } from './reducer-endpoints.js'
export { createBrowserReducerHost, type BrowserReducerHostOptions } from './reducer-host-browser.js'
export { defaultReducerHost, setDefaultReducerHost } from './reducer-host-default.js'
export * from './log-client-core.js'
