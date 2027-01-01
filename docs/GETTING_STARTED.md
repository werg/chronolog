# Getting started

In a new directory with Node.js 24.5 or newer:

```sh
npm init -y
npm install @chronolog/peer-session
node node_modules/@chronolog/peer-session/examples/reducer.mjs
```

Expect `Counter: 3`. [Browser playground](https://www.gabrielpickard.com/chronolog/) · [Write your own reducer](https://www.gabrielpickard.com/chronolog/tutorial.html)

The remaining commands run from a source checkout after `pnpm install --frozen-lockfile`.

For an existing page, start with the [session read and write guide](../packages/peer-session/README.md#first-reads-and-writes). For a software update, check the [release channel and source policy](SOVEREIGN_UPDATES.md) before changing persisted data.

## Try the browser playground

Run `pnpm demo` and open the printed loopback URL. Click **Reserve seat** in both panels, then deliver one writer’s operations to the other. Watch the losing transaction and the two state roots. Start over, reverse the delivery order, or give both operations the same timestamp to exercise the entry-ID tie breaker. Each Worker owns a separate device and store. The page lets you control delivery using `session.peerEntries(domain, ids)` and `session.ingestPeerEntries(domain, entries, { keys })`.

Run `pnpm demo:build` to generate the static site in `artifacts/playground`. Serve that directory over HTTPS or loopback HTTP. All JavaScript and WASM assets are local. [Playground source](../examples/playground/)

## Write a reducer

Run `pnpm tsx examples/reducer.ts`. The example creates a log, adds this module to CAS, binds it to a topic with an initial value of zero, submits the number three, waits for materialization, and reads the resulting value.

```js
export default {
  reduce(total, tx) { return { ok: true, state: total + tx.payload }; },
  query(total) { return total; }
}
```

This code executes in the deterministic sandbox on each replica. The host chooses how to store bytes and when to submit or transmit an operation. To keep writes across restarts in Node, open a device with `openNativeDevice({ path, create: true })` from the native entrypoint. [Complete reducer example](../examples/reducer.ts) · [Device and genesis setup](../examples/local-log.ts)

## Say who may do what

Whoever may write to the topic may send every command. To keep one to those who may also change the topic's program, say what it needs:

```js
import { defineReducer } from 'chronolog/reducer'

export default defineReducer({
  initialState: 0,
  commands: {
    add: { run: (total, { by }) => ({ state: total + by }) },
    reset: { needs: 'bind', run: () => ({ state: 0 }) },
  },
})
```

`app.can('bind', { at: 'counter' })` tells an app beforehand, and a refusal names the word and the place. [Who may do what, in programs and apps](RIGHTS_IN_PROGRAMS.md)

## Compare history admission

Run `pnpm tsx examples/admission-trace.ts`. Alice's reservation reaches
the reader first. Bob's has an earlier signed time, so the reader replays
the two facts and prints `open` with Bob holding the seat. Only Alice
has delivered her reservation to the service when it votes on the log.
After synchronization the reader prints `final` with Alice holding the
seat and Bob's fact marked `refused`. The [trace](../examples/admission-trace.ts)
creates fresh identities on each run. Compare the outcomes and the
matching Bob IDs within one run.

## Let one log go by another

Run `pnpm tsx examples/people-from-home.ts`: somebody comes into a page because of what they are in their team's log, and is out when that
log lets them go. `examples/row-from-another-log.ts` takes a payment of one log in another, once, and `examples/release-line.ts` has a
page follow the releases of its program. [Going by another log](SHOWN.md) explains the three.

## Build a package from source

Run `pnpm package:session` from a clean checkout (or `pnpm package:standalone` for the modular building-block packages). The command prints the archive path to pass to `npm install` in a separate project. See [Building on Chronolog (External DX)](EXTERNAL_DX.md) and the [Session API](../packages/peer-session/README.md).
