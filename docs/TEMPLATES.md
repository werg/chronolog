# Log templates: many logs from one pinned reducer set

An application that creates many logs of the same kind (one log per agent session, per
project, per customer) keeps its reducers in one **template**: the ES Module sources,
`chronolog-pkg/v1` packages or packed bundle it passes to `createLogGenesis`, plus its topic
bindings. Pinning makes the template reproducible: the same sources give the same
`cas:sha256-…` refs in every log, so any replica can tell which template version a log runs
by reading `$reducers`.

## Create a log from a template

```ts
import { createLogGenesis } from '@chronolog/peer-session'

const template = {
  imports: { 'app/session': SESSION_REDUCER_SOURCE },             // or packages / bundle
  topics: { session: { module: 'app/session' } },
}
const created = await createLogGenesis({ creator, privateLog: true, ...template })
```

Genesis is cheap: it encodes the control topics and pins the standard modules and the
template's sources into CAS in memory, with no network and no replay (a few milliseconds on
a laptop). Creating one log per session is a normal pattern, not something to batch. The
returned `casNodes` travel with the genesis; a host or peer that already holds a node keeps
one copy (content addressing), so a thousand logs from one template share their reducer
bytes.

Prefer a packed package for a template other people will reuse:
`packReducers({ entries })` from `@chronolog/pack` produces a deterministic
`chronolog-pkg/v1` DAG with a lockfile, and the same inputs produce the same package hash on
every machine. A template can also pin reducer hashes for good with
`createLogGenesis({ seals: { reducers: ['session'] } })`; a sealed topic no longer follows
template upgrades.

## Upgrade logs when the template changes

```ts
import { dryRunReducerUpgrade, planReducerSync } from '@chronolog/peer-session/kernel'

const plan = await planReducerSync({ current: await session.topic('$reducers'), ...template })
if (plan.input) {
  for (const spec of plan.changedImports) {
    const dry = await dryRunReducerUpgrade({ specifier: spec, source: template.imports[spec] })
    if (!dry.ok) throw Error(dry.error)
  }
  await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: plan.casNodes, retentions: [], evidence: [] })
  await session.submit({ visibility: 'public', operationId: `template-${version}`, updates: [{ topic: '$reducers', input: plan.input }] })
}
```

`planReducerSync` compares the template's refs and bindings with the log's current
`$reducers` and returns only what differs; `input` is `null` when the log already runs the
template. It never removes an import or a binding and does not sign. Upgrades are ordinary
public `$reducers` operations ordered like any other, so a peer that authored offline under
the old reducer converges deterministically: its operations replay under whichever reducer
the canonical order selects. Keep upgrades compatible with existing state (add tables,
columns and actions; never reinterpret stored rows), and remember that a topic's key group is
immutable once bound on a private log.

## Agents

Agents that produce logs from templates should: keep the template in the repository next to
its consumers, version it, create one log per unit of work rather than reusing a log for
unrelated work, upgrade existing logs with `planReducerSync` after a dry run, and never
change the meaning of rows a previous version wrote. Tendriller builds its page templates and
per-session companion pages on this (`tendril page new --template`, `tendril page
sync-template`).
