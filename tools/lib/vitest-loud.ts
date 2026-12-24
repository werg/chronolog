// A fault that a session only reports (`reportFault`) fails the run here, as any error does that nobody caught
Object.assign(globalThis, { reportError: (error: unknown) => { queueMicrotask(() => { throw error }) } })
