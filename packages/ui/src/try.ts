/// <reference lib="dom" />
/**
 * An app by itself, with nothing around it: a log in this Worker's memory, with the app's rules, and two people with a device each. It is for trying an app out, and for tests in a
 * browser. What it runs is what a page runs (`provedApp`); only the log's service is here too, and forgets everything with the tab.
 */
import { admitAs, committeePolicy, createLogIdentity, type TopicOptions } from '@chronolog/peer-session'
import { compileWasm } from '@chronolog/peer-session/canonical'
import { MemoryBytesStore, provideQuickJsWasm } from '@chronolog/peer-session/kernel'
import { createLog, LogApplicationSession, LogService } from '@chronolog/peer-session/log-service'
import type { AppModule } from './app.js'
import { bindRules } from './bind.js'
import { bundled, ofTopic, provedApp, type MakeWorld, type WorkerContext } from './device.js'
import { serveApp } from './serve.js'
import { chosen, type Kept } from './local-verify.js'
import { bindReleases, offer, release, type Checkers } from './release.js'

/** `other`: a release that the second person offers beside it. */
export interface Given extends Checkers { readonly spec: Uint8Array; readonly release: Uint8Array; readonly other?: Uint8Array }
/** What an app is over here. `settings`: what the topics of its log set (Chronolog's TOPIC_TREE), `order` as whoever has the log orders the rest. `setUp`: with the first person's device, before the others know of anything. */
export interface TryWorld {
  settings?(order: NonNullable<TopicOptions['order']>): Readonly<Record<string, TopicOptions>>
  setUp(app: LogApplicationSession, people: readonly LogIdentity[]): Promise<MakeWorld<WorkerContext & { readonly identity: LogIdentity }>>
}
type LogIdentity = ReturnType<typeof createLogIdentity>
/** A topic with the rules of the app (`Ui.Rules`). */
export const overTopic = (topic: string, reducer: string): TryWorld => ({ async setUp(app) { await bindRules(app, topic, reducer); return ofTopic(topic) } })
const RELEASES = 'releases'
/** What a tab asks for: the device of the first or the second person, over this port. */
export interface Ask { readonly person: 0 | 1; readonly port: MessagePort }

/** `release`: what a log asks of releases and one of them, to go the whole way that a page's app goes. Without it nobody checks the app. */
export async function tryApp({ lean, code, twin }: { readonly lean: AppModule; readonly code: string; readonly twin: AppModule }, over: TryWorld, { module, release: given }: { readonly module: string; readonly release?: Given }, quickJs: Uint8Array): Promise<void> {
  const asked: Ask[] = []
  let answer = (ask: Ask): void => { asked.push(ask) }
  self.onmessage = (event: MessageEvent<Ask>) => answer(event.data)
  const wasmModule = await compileWasm(quickJs, 'ui-try')
  provideQuickJsWasm(async () => wasmModule)
  const people = [createLogIdentity(), createLogIdentity()] as const, host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const order = committeePolicy([people[0].publicKeyHex], 1, { quietMs: 0, intervalMs: 0 })
  const genesis = await createLog(host, { creator: people[0], finality: order, initialAuthority: admitAs(people[1].id, 'writer'), settings: over.settings?.(order) ?? {} })
  const apps = await Promise.all(people.map(async identity => LogApplicationSession.open({
    genesis, host, identity, store: new MemoryBytesStore(), syncIntervalMs: 200, checkpoints: { trust: 'none', publishEvery: 0 },
  })))
  await apps[0]!.sync()
  const world = await over.setUp(apps[0]!, people)
  if (given) { await bindReleases(apps[0]!, RELEASES, given, given.spec); await release(apps[0]!, RELEASES, '1'.repeat(32), given.release) }
  await apps[0]!.sync(); await apps[1]!.sync()
  if (given?.other) { await offer(apps[1]!, RELEASES, '2'.repeat(32), given.other, 'Another board'); await apps[1]!.sync(); await apps[0]!.sync() }
  // Both people are in one browser here, so what each picked is kept apart
  const keeps = (): Kept => { const all = new Map<string, string>(); return { get: async key => all.get(key) ?? null, set: async (key, value) => { if (value === null) all.delete(key); else all.set(key, value) } } }
  const served = await Promise.all(apps.map((app, i) => provedApp(given ? chosen(RELEASES, module, { kept: keeps() }) : bundled(lean, code, twin), world)({ app, identity: people[i]! })))
  answer = ({ person, port }) => { serveApp(apps[person]!, port, served[person]!) }
  asked.splice(0).forEach(answer)
}
