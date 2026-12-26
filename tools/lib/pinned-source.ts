import { Buffer } from 'node:buffer'
import { build } from 'esbuild'
import { readFile } from 'node:fs/promises'
import { dirname, resolve } from 'node:path'
import { fileURLToPath, URL } from 'node:url'

export const repositoryRoot = fileURLToPath(new URL('../../', import.meta.url))

export interface BundlePinnedSourceOptions {
  readonly entryPoint?: string
  readonly source?: string
  readonly modules?: Readonly<Record<string, string>>
  readonly overrides?: Readonly<Record<string, string>>
  readonly external?: boolean
}

/**
 * A verbatim program without its type annotations: a whole line holding one JSDoc `@type` comment
 * is for the type checker and is not part of the pinned source.
 */
export const stripTypeLines = (text: string): string => text.replace(/^[ \t]*\/\*\* @type \{.*\} \*\/\r?\n/gmu, '')

/**
 * Bundle auditable ordinary sources into one pinned ESM module. Only `chronolog:*` builtins remain
 * imports; `chronolog/*` programs are inlined from `modules`, or with `external` stay runtime imports.
 */
export async function bundlePinnedSource({
  entryPoint,
  source,
  modules = {},
  overrides = {},
  external = false,
}: BundlePinnedSourceOptions): Promise<string> {
  const absoluteOverrides = new Map(Object.entries(overrides).map(([name, text]) => [resolve(repositoryRoot, name), text]))
  const compiled = await build({
    absWorkingDir: repositoryRoot,
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'neutral',
    target: 'es2022',
    legalComments: 'none',
    treeShaking: true,
    ...(entryPoint
      ? { entryPoints: [resolve(repositoryRoot, entryPoint)] }
      : { stdin: { contents: source ?? '', resolveDir: repositoryRoot, sourcefile: 'pinned-entry.mjs' } }),
    plugins: [{
      name: 'closed-pinned-program',
      setup(builder) {
        builder.onResolve({ filter: /^chronolog:/ }, args => ({ path: args.path, external: true }))
        builder.onResolve({ filter: /^chronolog\// }, args => {
          if (external) return { path: args.path, external: true }
          if (!Object.hasOwn(modules, args.path)) throw Error('PINNED_MODULE_UNDECLARED:' + args.path)
          return { path: args.path, namespace: 'pinned' }
        })
        builder.onLoad({ filter: /.*/, namespace: 'pinned' }, args => ({
          contents: modules[args.path] ?? '',
          loader: 'js',
          resolveDir: repositoryRoot,
        }))
        builder.onLoad({ filter: /\.[cm]?[jt]s$/ }, async args => {
          const content = absoluteOverrides.get(args.path)
          if (content !== undefined) return { contents: content, loader: 'js', resolveDir: dirname(args.path) }
          // TypeScript resolves .js source imports to the corresponding .ts file through esbuild.
          return { contents: await readFile(args.path, 'utf8'), loader: args.path.endsWith('.ts') ? 'ts' : 'js', resolveDir: dirname(args.path) }
        })
      },
    }],
  })
  const first = compiled.outputFiles[0]
  if (!first) throw Error('PINNED_BUNDLE_EMPTY')
  const result = first.text
  if (/from\s+["'](?:node:|@chronolog\/)/u.test(result)) throw Error('PINNED_HOST_DEPENDENCY')
  return result
}

/** Load build-time constants using the same actual source modules as the runtime. */
export async function sourceConstants<T extends Record<string, unknown> = Record<string, unknown>>(source: string): Promise<T> {
  const compiled = await build({
    absWorkingDir: repositoryRoot,
    stdin: { contents: source, resolveDir: repositoryRoot, sourcefile: 'source-constants.ts' },
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'node',
    target: 'es2022',
    legalComments: 'none',
  })
  const first = compiled.outputFiles[0]
  if (!first) throw Error('SOURCE_CONSTANTS_EMPTY')
  return (await import('data:text/javascript;base64,' + Buffer.from(first.text).toString('base64'))) as T
}
