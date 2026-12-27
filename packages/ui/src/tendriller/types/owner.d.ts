import type { UiTheme } from './tab.js'
import type { Verified } from './worker.js'
export interface Files { readonly rules: string; readonly spec: Uint8Array; readonly release: Uint8Array; /** lean-program.wasm */ readonly checker: Uint8Array; /** lean-second.wasm */ readonly second: Uint8Array; /** What else the page's log is to have, by its specifier. */ readonly more?: Readonly<Record<string, Uint8Array>> }
export interface Told {
  /** For `log.bind`. */
  readonly bind: { readonly sources: Readonly<Record<string, string>>; readonly packages: readonly { readonly specifier: string; readonly ref: string; readonly nodes: readonly { readonly hash: string; readonly bytes: Uint8Array }[] }[]; readonly topics: Readonly<Record<string, { readonly module: string; readonly config: unknown }>> }
  /** The command that hands the release in, once these are bound. */
  readonly release: { readonly topic: string; readonly command: 'release'; readonly input: { readonly release: string } }
  /** In place of both, for whoever may write but not bind: it waits for an owner. What it names are `verified/app` and `verified/spec` of `bind`. */
  readonly handIn: { readonly topic: string; readonly command: 'handIn'; readonly input: { readonly handIn: string; readonly spec: string } }
}
/** Throws if the theme can't be read. */
export function tell(verified: Verified & { readonly theme?: UiTheme }, files: Files): Promise<Told>
