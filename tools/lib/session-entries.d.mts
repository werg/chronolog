import type { BuildResult, Metafile } from 'esbuild'

type Bundle = BuildResult<{ write: false; metafile: true }>
export declare const pureExternals: string[]
/** `./browser` takes the live view from this file. */
export declare const LIVE_VIEW: string
/** The entries that run anywhere, by name, as absolute paths. */
export declare function portableEntries(root: string): Record<string, string>
export declare function bundlePortableEntries(root: string, outdir: string): Promise<{ bundled: Bundle; browserBundled: Bundle }>
/** The source files whose code is loaded as soon as `entryPoint` (a path in `metafile`) is. */
export declare function loadedAtOnce(metafile: Metafile, entryPoint: string): Set<string>
/** Each source file an entry loads at once although it may only come later, with the imports that lead to it. */
export declare function loadedTooEarly(metafile: Metafile, entryPoints: Record<string, string>): string[]
/** The same for the package's own entries, each of which has to be there. */
export declare function entriesLoadedTooEarly(root: string, metafiles: readonly Metafile[]): string[]
