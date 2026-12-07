# Getting started

In a new directory with Node.js 22.15 or newer:

```sh
npm init -y
npm install @chronolog/peer-session
node node_modules/@chronolog/peer-session/examples/reducer.mjs
```

Expect `Counter: 3`. For the two-process reservation example, also install `@number0/iroh@1.2.0` and run `node node_modules/@chronolog/peer-session/examples/reservations.mjs`. [Browser playground](https://werg.github.io/chronolog/) · [Write your own reducer](https://werg.github.io/chronolog/tutorial.html)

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

## Reserve a seat offline

Run `pnpm tsx examples/reservations.mjs --interactive`. Alice and Bob run in separate Node processes with independent signing keys and stores. Alice creates the schema and sends its signed facts to Bob. The peers then work independently. Each checks that the seat is free and updates its holder in a single transaction. Both queries succeed against their local histories.

Press Enter. The peers connect over QUIC and exchange missing operations. Alice authored her reservation at time 10 and Bob at time 20. Both replicas now accept Alice’s operation and reject Bob’s with `already_reserved`. His signature and operation ID still identify the original attempt. The demo asserts that both peers return the same SQL row and partition roots. Repeat with `--bob-dials` to change which writer initiates the connection. Pass `--bob-first` to give Bob the earlier signed timestamp and see the winner change. [Reservation source](../examples/reservations.mjs) · [Iroh guide](IROH.md)

## Restart and inspect a reservation

The source example gives each peer a SQLite device file in a temporary directory. Bob writes offline and exits. A new Node process reopens his device by path and his session by log ID. Alice sends only the identifiers before reconnection. Bob checks his identity, the SQL row and his original accepted receipt before either peer opens its replication link. The temporary directory is removed at exit by default. Pass `--keep` to retain it and print Bob’s database path, log ID and operation ID. After the demo exits, use those three arguments with `pnpm tsx examples/inspect-reservation.mjs DEVICE LOG_ID OP_ID` to inspect his receipt offline. The diagnostic reads the receipt and winning row from that database each time.

Run `pnpm tsx examples/reservations.mjs --json` for the diagnostic. Each JSON record contains the original receipt’s order tuple (signed millisecond timestamp, full author key, operation ID), its outcome before and after sync, and the winning tuple. The application stores `op_id()` beside the seat holder inside the successful SQL transaction. Looking up that ID with `inspectOperation` identifies the winner even when the caller has only the losing reservation ID and seat number. This causal explanation depends on the application's schema. Generic receipts report an outcome and rejection code.

## Compare history admission

Run `pnpm tsx examples/admission-trace.mjs`. The two observers share genesis, schema, and the exact signed Alice and Bob reservations. Alice arrives first at time 20. Bob arrives later with signed time 10. Only the frontier observer receives the governance operation activating signed-frontier admission and verified checkpoint evidence closing history through 30. Open admission replays Bob first and awards him the seat. The frontier observer stores Bob’s signed fact, excludes it from execution, and keeps Alice’s row. Both state and history commitments are asserted against the checked-in fixture. The different governance inputs also contribute to the roots.

The [fixture](../examples/admission-trace.json.gz) is gzip-compressed JSON containing public genesis, signed facts, CAS nodes, evidence and expected roots. `--generate` creates fresh identities and replaces that fixture. Ordinary runs only replay it. [Trace source](../examples/admission-trace.mjs)

## Build a package from source

Run `pnpm package:session` from a clean checkout (or `pnpm package:standalone` for the modular building-block packages). The command prints the archive path to pass to `npm install` in a separate project. See [Building on Chronolog (External DX)](EXTERNAL_DX.md) and the [Session API](../packages/peer-session/README.md).
