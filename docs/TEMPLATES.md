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
import { normalizeJsonValue } from '@chronolog/peer-session'
import {
  dryRunReducerUpgrade, planReducerSync, type ReducersStateLike, type SealsStateLike,
} from '@chronolog/peer-session/kernel'

const plan = await planReducerSync({
  current: await session.topic('$reducers') as ReducersStateLike,
  seals: await session.topic('$seals') as SealsStateLike,
  includeStandardModules: true, // optional: also diff pinned chronolog/* std modules
  ...template,
})
if (plan.input) {
  const sources: Readonly<Record<string, string>> = template.imports ?? {}
  for (const spec of plan.changedImports) {
    const source = sources[spec]
    if (source !== undefined) {
      const dry = await dryRunReducerUpgrade({ specifier: spec, source })
      if (!dry.ok) throw Error(dry.error)
    }
  }
  await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: plan.casNodes, retentions: [], evidence: [] })
  const upgrade = await session.submit({
    visibility: 'public', operationId: `template-${version}`,
    updates: [{ topic: '$reducers', input: normalizeJsonValue(plan.input) }],
  })
  const result = await upgrade.materialized()
  if (result.outcome !== 'accepted') throw Error(result.rejectionCode ?? 'Upgrade failed')
}
```

`planReducerSync` compares the template's refs and bindings with the log's current
`$reducers` and returns only what differs; `input` is `null` when the log already runs the
template. Pass `includeStandardModules: true` (or a list of `chronolog/*` specifiers) to also
upgrade pinned standard modules (`chronolog/admission`, `chronolog/groups`, etc.) to the
installed Chronolog version, and pass `seals` (`session.topic('$seals')`) so sealed topics and
their pinned imports are excluded from `input` and reported in `plan.blockedBySeals` rather than
failing at commit time. It never removes an import or a binding and does not sign. Upgrades are
ordinary public `$reducers` operations ordered like any other, so a peer that authored offline
under the old reducer converges deterministically: its operations replay under whichever reducer
the canonical order selects. Keep upgrades compatible with existing state (add tables, columns
and actions; never reinterpret stored rows), and remember that a topic's key group is immutable
once bound on a private log.

## Upgrade governance & outer-shell versions

A log can choose its upgrade posture per topic:

- **Admin-managed (default):** `chronolog/admission:adminOnlyReducers` lets administrators apply
  template and standard-module upgrades.
- **Trusted-authority-only (per topic or whole log):** configure `builders.topicPolicies` on
  `$builders` (`chronolog/builders:attestedReducers`). Listing a topic (or `'*'`) with
  `allowAdminBypass: false` (the default for listed entries) requires valid ML-DSA-65 build (and
  optional audit) claims from that topic's `authorities` even when an administrator submits the
  upgrade, and blocks topic deletion (`protected_topic_cannot_delete`). Seal `$reducers` and
  path-seal `$builders.topicPolicies` (`'frozen'` or `'append-only'`) in `$seals` so administrators
  cannot weaken or remove those policies while still choosing when to apply signed releases. The
  seal also pins the builder defaults inherited by existing authority-only entries. Set fields
  explicitly in the entries if global defaults need to remain editable. An append-only map permits
  adding new policies except where they would shadow an existing wildcard.
- **Immutable:** seal topics in `$seals.reducers` (or set `frozenReducers: true` at genesis) so
  pinned reducer hashes never change.

An ordinary reducer seal pins the whole ambient import map. `planReducerSync` reports these
blocked import edits even when the changed alias belongs to a different topic. Sealed
`closedImports: true` packages and recognized builtin-only standard modules allow unrelated
import edits.

For the **outer shell** (the Chronolog runtime itself), inspect `CHRONOLOG_RUNTIME_INFO`
(`{ version, protocol, runtime }`). A log pins exact deterministic runtime semantics;
`TopicKernel` rejects unsupported JS or builtin versions with
`UnsupportedReducerRuntimeError`. The current profile is
`quickjs-ng@0.32.0-chronolog.4`, with named application commands/queries, explicit SQLite CAS
references and `chronolog-exec/v4` continuation state. This pre-public transition provides no
legacy decoder or automatic rewrite of old application intent. Create fresh definitions with
the current pins, or declare an explicit reviewed state migration when preserving application
state is required. Ordinary template sync updates module pins within a log's existing runtime.

Administrators can set advisory `$admission.minClientVersion`; this surfaces an upgrade
recommendation and does not change pinned execution semantics.

## Agents

Agents that produce logs from templates should: check `CHANGELOG.md` (split into Outer Shell vs.
On-Log notes) and `CHRONOLOG_RUNTIME_INFO`, keep the template in the repository next to its
consumers, version it, create one log per unit of work rather than reusing a log for unrelated
work, upgrade existing logs with `planReducerSync({ current, seals, includeStandardModules, ... })`
after a dry run, and declare state migrations and their intended meaning explicitly. Tendriller builds
its page templates and per-session companion pages on this (`tendril page new --template`,
`tendril page sync-template`).
