/** For whoever publishes a verified page (Tendriller): what its log has to be told, from the files that `ui page` makes. */
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag } from '@chronolog/peer-session/kernel'
import { asksOf, RELEASE_REDUCER, type Checkers } from '../release.js'
import { themeIssues, type UiTheme } from '../web/theme.js'
import type { Verified } from './worker.js'

export interface Files extends Checkers { readonly rules: string; readonly spec: Uint8Array; readonly release: Uint8Array; /** What else the page's log is to have, by its specifier, such as a program that the page's owner can bind later. */ readonly more?: Readonly<Record<string, Uint8Array>> }
interface Content { readonly specifier: string; readonly ref: string; readonly nodes: readonly { readonly hash: string; readonly bytes: Uint8Array }[] }
export interface Told {
  /** For `log.bind`: the topic's rules, and the topic that holds releases to the spec. */
  readonly bind: { readonly sources: Readonly<Record<string, string>>; readonly packages: readonly Content[]; readonly topics: Readonly<Record<string, { readonly module: string; readonly config: unknown }>> }
  /** The command that hands the release in, once these are bound. */
  readonly release: { readonly topic: string; readonly command: 'release'; readonly input: { readonly release: string } }
  /** In place of both, for whoever may write but not bind: it waits for an owner, who sees both numbers on a sheet (`handIn` in `release.ts`). What it names are `verified/app` and `verified/spec` of `bind`. */
  readonly handIn: { readonly topic: string; readonly command: 'handIn'; readonly input: { readonly handIn: string; readonly spec: string } }
}
export async function tell({ topic, releases, theme }: Verified & { readonly theme?: UiTheme }, { rules, spec, release, checker, second, more = {} }: Files): Promise<Told> {
  const issues = theme ? themeIssues(theme) : []
  if (issues.length > 0) throw new Error(`The theme of this page can't be used: ${issues.join('; ')}`)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), asks = await asksOf(cas, { checker, second }, spec), app = casRef((await putBlobDag(cas, release, 'public')).hash)
  const store = async (bytes: Uint8Array): Promise<string> => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const content = async (specifier: string, ref: string): Promise<Content> => ({ specifier, ref, nodes: await Promise.all([...await cas.reachable([parseCasRef(ref)])].map(async hash => ({ hash, bytes: (await cas.getRaw(hash, 'any'))! }))) })
  return {
    bind: {
      sources: { 'verified/rules': rules, 'verified/releases': RELEASE_REDUCER },
      packages: [await content('verified/checker-spec', casRef(asks.checkerSpec)), await content('verified/checker', asks.derive.descriptors[0]), await content('verified/second', asks.derive.descriptors[1]), await content('verified/spec', asks.spec), await content('verified/app', app), ...await Promise.all(Object.entries(more).map(async ([specifier, bytes]) => content(specifier, await store(bytes))))],
      topics: { [topic]: { module: 'verified/rules', config: { approves: true } }, [releases]: { module: 'verified/releases', config: asks } },
    },
    release: { topic: releases, command: 'release', input: { release: app } },
    handIn: { topic: releases, command: 'handIn', input: { handIn: app, spec: asks.spec } },
  }
}
