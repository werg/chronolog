import { afterEach } from 'vitest'

// A fault that a session only reports (`reportFault`) fails the run here, as any error does that nobody caught
Object.assign(globalThis, { reportError: (error: unknown) => { queueMicrotask(() => { throw error }) } })

// A turn for the worker itself after each test. A file whose tests never wait for a timer kept it from reading what the
// main thread answers; after 60 s vitest gave the run up (`Timeout calling "onTaskUpdate"`) with every test passed
const soon = setImmediate // not a test's own clock
afterEach(() => new Promise<void>(resolve => { soon(resolve) }))
