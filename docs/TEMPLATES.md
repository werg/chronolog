# Log templates: many page logs from one set of programs

An application that creates many logs of the same kind (one per agent session, project or customer)
keeps its programs in one **template**: the domains and topics each log starts with, and the module,
export, imports and initial state each topic binds. Pinning makes the template reproducible: the
same sources give the same `cas:sha256-…` refs in every log, so any replica can tell which template
version a log runs by reading its bindings (`LogSession.bindings()`).

## Create a log from a template

```ts
import { createLog, LogSession } from '@chronolog/peer-session'
import { packReducers } from '@chronolog/pack'

// Once per template version: a deterministic chronolog-pkg/v1 DAG, the same refs on every machine
const packed = await packReducers({ entries: { 'app/session': { source: SESSION_SOURCE, name: 'session', version: '1.0.0' } } })

// Per log
const genesis = await createLog(service, {
  creator: owner,
  domains: [{ domain: 'app', isDefaultDomain: true, topics: ['session'] }],
})
const session = await LogSession.open({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox } })
await session.bootFromHost()
await session.bindTopic({ domain: 'app', topic: 'session', module: packed.imports['app/session']!, imports: packed.imports, initialState: null })
```

Put the package's CAS nodes (`packed.casNodes`) in the session's content store before binding.
`bindTopic` publishes the module, its imports, its config and its initial state to the service,
then settles a `bind` authority fact, which needs the `bind` capability. A service or peer that
already holds a node keeps one copy (content addressing), so a thousand logs from one template
share their program bytes. Genesis itself is cheap: creating one log per unit of work is a normal
pattern, not something to batch.

## Upgrade logs when the template changes

An upgrade rebinds the topic to the new module and imports. It takes effect at its authority
position: facts judged before it keep the earlier program, so replay unwinds and reapplies an
upgrade at exactly the same point on every replica. The topic keeps its state, domain and initial
state.

```ts
// Needs `bind` on the topic. Safe to call on every open: nothing is submitted when it already runs it
const { submitted, programHash } = await app.rebindTopic({ topic: 'notes', module, imports })
```

`rebindTopic` (on `LogApplicationSession`, `LogSession` and the owner worker API) submits a
`rebind` fact naming the binding as the device sees it (`from`: its program hash and
`revision`, which counts the binding's accepted changes from 0). A rebind to the program the topic
already runs changes nothing, so two devices racing the same upgrade converge. A rebind whose
`from` is no longer the binding is refused (`AUTHORITY_REBIND_STALE`), so a stale device cannot
flip a topic back, even after the topic returned to the program it saw (A→B→A). An unbound topic is refused (`AUTHORITY_REBIND_UNBOUND`; create it with
`bindTopic`), as are a sealed binding (`AUTHORITY_SEALED`) and an author without `bind`
(`AUTHORITY_UNAUTHORIZED`). A rebind may also record a new `initialState` for the binding; the
topic's live state is kept all the same, since a binding change never re-seeds a topic.

A `bind` fact only creates a topic: the log accepts the same binding again as a no-op and refuses
a different one (`AUTHORITY_BIND_EXISTS`). `bindTopic` on a topic that is already bound therefore
goes through `rebindTopic`, so existing callers get the guarded upgrade without a change.

`chronolog plan-upgrade --current bindings.json` compares a log's pins (an exported
`session.bindings()` array, or one binding's import map) with the template's packed bundle or
config and lists the specifiers that would change; `--include-std` also diffs pinned `chronolog/*`
standard modules. Bind the new version only after its tests pass against the log's current state.

## Freeze a binding

A `seal` fact freezes one action on one resource for good. Sealing `bind` on a topic
(`{ relation: 'seal', action: 'bind', resource: 'session' }`, through `LogSession.submitAuthority`)
makes its current binding permanent: later `bind` and `rebind` facts for that topic are refused
(`AUTHORITY_SEALED`), and a sealed topic no longer follows template upgrades. Sealing needs `seal`
on the target plus dominance; see [the CRDT contract](CRDT_CONTRACT.md#7-authority-domains-registries-and-seals).

## Agents

Agents that create logs from templates should check `CHANGELOG.md` (split into Outer Shell and
On-Log notes) and `CHRONOLOG_RUNTIME_INFO`, keep the template in the repository next to its
consumers, version it, create one log per unit of work rather than reusing a log for unrelated work,
plan each upgrade before binding it, and declare state migrations and their intended meaning
explicitly. Tendriller builds its page templates and per-session companion pages on this.
