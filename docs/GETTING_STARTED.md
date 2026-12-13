# Getting started

In a new directory with Node.js 22.15 or newer:

```sh
npm init -y
npm install @chronolog/peer-session
node node_modules/@chronolog/peer-session/examples/reducer.mjs
```

Expect `Counter: 3`. [Browser playground](https://werg.github.io/chronolog/) · [Write your own reducer](https://werg.github.io/chronolog/tutorial.html)

The remaining commands run from a source checkout after `pnpm install --frozen-lockfile`.

## Try the browser playground

Run `pnpm demo` and open the printed loopback URL. Click **Reserve seat** in both panels, then deliver one writer’s operations to the other. Watch the losing transaction and the two state roots. Start over, reverse the delivery order, or give both operations the same timestamp to exercise the public-key tie breaker. Each Worker owns a separate device and store. The page lets you control delivery using `exportFacts()` and `mergeFacts()`.

Run `pnpm demo:build` to generate the static site in `artifacts/playground`. Serve that directory over HTTPS or loopback HTTP. All JavaScript and WASM assets are local. [Playground source](../examples/playground/)

## Write a reducer

Run `pnpm tsx examples/reducer.mjs`. The example installs this module at genesis, binds it to a topic with an initial value of zero, submits the number three, waits for materialization, and reads the resulting value.

```js
export default {
  reduce(total, tx) { return { ok: true, state: total + tx.payload }; },
  query(total) { return total; }
}
```

This code executes in the deterministic sandbox on each replica. The host chooses how to store bytes and when to submit or transmit an operation. To keep writes across restarts in Node, open a device with `openNativeDevice({ path, create: true })` from the native entrypoint. [Complete reducer example](../examples/reducer.mjs) · [Device and genesis setup](../examples/local-log.mjs)

## Compare history admission

Run `pnpm tsx examples/admission-trace.mjs`. The two observers share genesis, schema, and the exact signed Alice and Bob reservations. Alice arrives first at time 20. Bob arrives later with signed time 10. Only the frontier observer receives the governance operation activating signed-frontier admission and verified checkpoint evidence closing history through 30. Open admission replays Bob first and awards him the seat. The frontier observer stores Bob’s signed fact, excludes it from execution, and keeps Alice’s row. Both state and history commitments are asserted against the checked-in fixture. The different governance inputs also contribute to the roots.

The [fixture](../examples/admission-trace.json.gz) is gzip-compressed JSON containing public genesis, signed facts, CAS nodes, evidence and expected roots. `--generate` creates fresh identities and replaces that fixture. Ordinary runs only replay it. [Trace source](../examples/admission-trace.mjs)

## Build a package from source

Run `pnpm package:session` from a clean checkout (or `pnpm package:standalone` for the modular building-block packages). The command prints the archive path to pass to `npm install` in a separate project. See [Building on Chronolog (External DX)](EXTERNAL_DX.md) and the [Session API](../packages/peer-session/README.md).
