# Log templates: many page logs from one set of programs

An application that creates many logs of the same kind (one per agent session, project or customer)
keeps its programs in one **template**: the domains and topics each log starts with, and the module,
export, imports and initial state each topic binds. Pinning makes the template reproducible: the
same sources give the same `cas:sha256-…` refs in every log, so any replica can tell which template
version a log runs by reading its bindings (`LogSession.bindings()`).

## Create a log from a template

This example uses an existing `service`, owner identity, fresh device
`store` and reducer source `SESSION_SOURCE`. Pack once per version and
create one genesis per new log. Keep the identity, store and genesis
for subsequent opens.

```ts
import { createLog, LogApplicationSession } from '@chronolog/peer-session'
import { packReducers } from '@chronolog/pack'

const packed = await packReducers({
  entries: { 'app/session': { source: SESSION_SOURCE, name: 'session', version: '1.0.0' } },
})
const genesis = await createLog(service, {
  creator: owner,
  domains: [{ domain: 'app', isDefaultDomain: true, topics: ['session'] }],
})
const app = await LogApplicationSession.open({ host: service, identity: owner, genesis, store })
try {
  await app.caughtUp()
  await app.cas.putManyVerified(packed.casNodes)
  await app.bindTopic({
    topic: 'session', module: packed.imports['app/session']!,
    imports: packed.imports, initialState: null,
  })
} finally {
  await app.close()
}
```

`bindTopic` publishes the module, its imports, its config and its initial state to the service,
then settles a `bind` authority fact, which needs the `bind` capability. A service or peer that
already holds a node keeps one copy (content addressing), so a thousand logs from one template
share their program bytes. Genesis itself is cheap: creating one log per unit of work is a normal
pattern, not something to batch.

## Bind many topics with one name

`account/*` stands for every topic of that name. The commands in `config.instanceCommands` make
one with their first accepted use, and it starts from the state `{}`:

```ts
await app.bindTopic({ topic: 'account/*', module, config: { instanceCommands: ['open'] } })
await app.write('account/7f3a', 'open', { name: 'Ada' })
```

Every part after the first is `*`, so `totals/*/*` is a name and `totals/eur/*` is none. A topic
can't be bound by itself once `account/*` is bound and fits it. One bound before keeps its own binding.

`topic` may also be a list, for topics that one program reads and writes together. They stay
together: a later bind names all of them, and may add more. A seal on one of them holds for the
whole binding.

## Upgrade logs when the template changes

An upgrade rebinds the topic to the new module and imports. It takes effect at its authority
position: facts judged before it keep the earlier program, so replay unwinds and reapplies an
upgrade at exactly the same point on every replica. The topic keeps its state, domain and initial
state.

```ts
// On the reopened app, with bind authority and the reviewed next bundle
await app.caughtUp()
await app.cas.putManyVerified(next.casNodes)
const { submitted, programHash } = await app.rebindTopic({
  topic: 'session', module: next.imports['app/session']!, imports: next.imports,
})
```

`rebindTopic` (on `LogApplicationSession`, `LogSession` and the owner worker API) submits a
`rebind` fact naming the binding as the device sees it (`from`: its program hash and
`revision`, which counts the binding's accepted changes from 0). A rebind to the program the topic
already runs changes nothing, so two devices racing the same upgrade converge. A rebind whose
`from` is no longer the binding is refused (`AUTHORITY_REBIND_STALE`), so a stale device cannot
flip a topic back, even after the topic returned to the program it saw (A→B→A). An unbound topic is refused (`AUTHORITY_REBIND_UNBOUND`; create it with
`bindTopic`), as are a sealed binding (`AUTHORITY_SEALED`) and an author without `bind`
(`AUTHORITY_UNAUTHORIZED`). A rebind may also record a new `initialState` for the binding; the
topic's live state is kept all the same, since a binding change never re-seeds a topic. The topics
that `account/*` made go over together, at the same place in the domain's order.

A binding can also follow a release line (`follows`): then nobody has to submit anything for an upgrade, and a release may
convert the state ([SHOWN](SHOWN.md) §9).

A `bind` fact only creates a topic: the log accepts the same binding again as a no-op and refuses
a different one (`AUTHORITY_BIND_EXISTS`). `bindTopic` on a topic that is already bound therefore
goes through `rebindTopic`.

`chronolog plan-upgrade --current bindings.json` compares a log's pins (an exported
`app.session.bindings()` array, or one binding's import map) with the template's packed bundle or
config and lists the specifiers that would change; `--include-std` also diffs pinned `chronolog/*`
standard modules. Bind the new version only after its tests pass against the log's current state.

### Move a log to this build's standard programs

Every standard program has a release number that only goes up. The first line of the program's
source states it with a hash of the number and the rest (`// chronolog/sql release 3 <hash>`), so a
changed copy is told from the program itself. A device that wants a topic to run the standard programs of its own build asks how the bound one stands to it:

```ts
import { standardProgramStanding } from '@chronolog/peer-session/log-service'

const standing = await standardProgramStanding(app, 'chronolog/sql', binding.imports['chronolog/sql'])
```

| Answer | Meaning | Move it? |
|---|---|---|
| `current` | the same program | nothing to do |
| `older` | the same program with a lower release | yes |
| `newer` | a higher release: another device has a newer build | no |
| `differs` | the same release with other text: two unreleased builds | no, and tell the user |
| `foreign` | a program of the log's own, a changed copy of a standard one, or a name this build does not ship | no |
| `unread` | its content could not be had now | no, ask again later |

Move a binding only when every standard import that is not `current` is `older`. To test this, make
a program of any release with `releaseStandardProgram(name, release, body)` from
`@chronolog/peer-session/testing`; release 0 is older than all that shipped.

Whoever changes a program in `packages/materializer/src/std/programs` raises its `release` in
`manifest.mjs`. `pnpm std:check` compares with the parent commits and refuses a changed program that
kept its number, also when a merge joins two changes to one program.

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
