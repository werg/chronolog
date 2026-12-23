import { registerInProcessReducerEndpoint } from './reducer-host.js'
import { inProcessReducerEndpoint } from './reducer-worker.js'

// A worker host without workers serves the same protocol on this thread
registerInProcessReducerEndpoint(inProcessReducerEndpoint)
