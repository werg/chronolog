import { execFileSync } from 'node:child_process'
import process from 'node:process'
import type { QuickJSWASMModule } from 'quickjs-emscripten-core'

/**
 * Makes `count` programs of blocks, loops, closures, classes, generators, patterns and methods, runs each and prints what it did, a line for each:
 * the same everywhere for one `seed`. An engine is checked by comparing it with the one of Node (`quickjs-random.test.ts`, `tools/check-quickjs.ts`).
 * What only V8 allows (`for (f() of …)`) isn't made, and of an error only the name counts. It is handed to engines as its own text, so it uses nothing from outside.
 */
export async function randomPrograms(seed: number, count: number, print: (line: string) => void): Promise<void> {
  const rnd = (n: number): number => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return (seed >>> 8) % n }
  const pick = <T>(from: readonly T[]): T => from[rnd(from.length)]!, maybe = (n: number, text: string): string => rnd(n) === 0 ? text : ''
  const names = ['a', 'b', 'c', 'd']
  let depth = 0, budget = 0, loop: boolean | 'switch' = false, label = 0, inside = '', around: string[] = [], returns = true

  const text = (): string => pick([`String(${pick(names)})`, `\`<\${${pick(names)}}>\``, "'xyz'", "'a,b,c'"])
  const list = (): string => pick([`[${value()}, 1, 2]`, `[...'abc']`, `[3, ${value()}]`, `Array.from({ length: 3 }, (_, i) => i)`])
  function value(): string {
    const v = pick(names)
    if (depth > 6) return v
    depth++
    const made = pick<() => string>([
      () => String(rnd(9)), () => String(rnd(9)), () => v, () => v, () => v, () => v, () => `(${v} + ${rnd(5)})`, () => `(typeof ${v})`, () => `(() => ${v})()`,
      () => `${text()}.${pick(['length', 'charCodeAt(1)', "indexOf('b')", 'slice(1)', 'toUpperCase()', "split(',').length", 'at(-1)', 'nothing', "replace('b', x => x + x)", "padStart(5, '-')"])}`,
      () => `${list()}.${pick(['length', 'map(x => x + 1).join()', "join('-')", 'filter(x => x).length', `reduce((x, y) => x + y, ${v})`, 'nothing', 'indexOf(1)', 'concat(4).length', `includes(${v})`])}`,
      () => `({ a: ${value()}, ${pick(names)}: ${value()}, ...{ e: 1 } }).${pick(['a', 'b', 'e'])}`, () => `Object.keys({ x: 1, 2: 2, ${maybe(2, 'x: 3, ')}[${text()}]: ${v} }).join()`,
      () => `({ get g () { return ${value()} }, set g (x) {} }).g`, () => `((x, y = ${value()}, ...z) => [x, y, z.length].join())(${value()}${maybe(2, `, ${value()}, 1`)})`,
      () => `${v}?.length`, () => `(${v} ?? ${value()})`, () => `(${v} ? ${value()} : ${value()})`, () => `(function () { return arguments.length + ${v} })(1, 2)`,
      () => `[...(function * () { yield ${value()}; ${maybe(2, 'return; ')}yield ${v} })()].join()`, () => `new (class { #p = ${value()}; get () { return this.#p } })().get()`,
    ])()
    depth--
    return made
  }
  function declaration(mine: Set<string>): string {
    const free = names.filter(name => !mine.has(name))
    if (!free.length) return `t(${value()})`
    const n = pick(free); mine.add(n)
    return pick<() => string>([
      () => `let ${n}`, () => `let ${n} = ${value()}`, () => `let ${n} = ${value()}`, () => `const ${n} = ${value()}`, () => `const ${n} = ${value()}`,
      () => `let [${n} = ${value()}] = [${maybe(2, value())}]`, () => `let [[${n} = ${value()}] = [${value()}]] = [${maybe(2, `[${value()}]`)}]`,
      () => `const { ${pick(['x', 'y'])}: ${n} = ${value()}, ...rest${n} } = { x: ${value()} }`, () => `class ${n} { static v = ${value()} }`, () => `function ${n} () { return ${value()} }`,
    ])()
  }
  const block = (): string => { const mine = new Set<string>(), out: string[] = []; for (let i = 0, n = 1 + rnd(4); i < n; i++) out.push(statement(mine)); return out.join('; ') }
  /** The body of a loop: one that `break` and `continue` may leave. */
  const turns = (head: string): string => {
    const was = loop, name = rnd(3) ? '' : `L${++label}`
    loop = true
    if (name) around.push(name)
    const made = `${name && `${name}: `}${head} { if (n++ > 60) throw 0; ${block()} }`
    if (name) around.pop()
    loop = was
    return made
  }
  function choice(): string {
    const mine = new Set<string>(), was = loop, cases: string[] = []
    loop ||= 'switch'
    for (let i = 0, n = 2 + rnd(3); i < n; i++) cases.push(`${i === 1 && !rnd(5) ? 'default' : `case ${i}`}: ${statement(mine)}; ${statement(mine)}${maybe(2, '; break')}`)
    loop = was
    return `switch (${pick(['n % 3', 'n++ % 4', String(rnd(4))])}) { ${cases.join('; ')} }`
  }
  /** A function's body: it can't leave the loop around the function. */
  const body = (kind = ''): string => {
    const was = [loop, inside, around, returns] as const
    loop = false; inside = kind; around = []; returns = kind !== 'static'
    const made = block()
    ;[loop, inside, around, returns] = was
    return made
  }
  function statement(mine: Set<string>): string {
    if (--budget < 0 || depth > 5) return `t(${value()})`
    depth++
    const v = pick(names)
    const made = pick<() => string>([
      ...Array.from({ length: 7 }, () => () => declaration(mine)), ...Array.from({ length: 3 }, () => () => `t(${value()})`), () => `${v} = ${value()}`,
      () => pick([`${v}++`, `${v} += ${value()}`, `t(--${v})`, `[${v}] = [${value()}]`, `({ x: ${v} = ${value()} } = {})`, `${v} ??= ${value()}`]), () => `{ ${block()} }`,
      () => turns(`for (let ${v} = 0; ${v} < 3; ${v}++)`), () => turns(`for (let ${v} = 0; ${v}++ < 3;)`), () => turns(`for (${pick(['let', 'const'])} ${pick([`${v} of ${list()}`, `[${v} = ${value()}] of [[], [${value()}]]`])})`),
      () => turns(`for (const ${v} in { x: ${value()}, y: 1 })`), () => turns(`while (n++ % ${2 + rnd(3)})`),
      () => turns(`for (let ${v} = 0, g = () => ${v}; ${v} < 3; ${pick([`${v}++`, `f.push(() => ${v}), ${v}++`])})`).replace('if (n++ > 60) throw 0;', 'if (n++ > 60) throw 0; f.push(g);'),
      () => inside === 'async' ? turns(`for await (const ${v} of [${value()}, 1])`) : turns(`do`) + ` while (n++ % 3)`,
      () => around.length ? `if (n++ & 1) ${pick(['continue', 'break'])} ${pick(around)}` : `t(${value()})`, () => `if (n++ & 1) ${returns ? pick(['return', 'throw']) : 'throw'} ${value()}`,
      () => `try { ${block()} } finally { ${block()} }`, choice, choice,
      () => `try { ${block()} } catch (e) { t(e.name); ${block()} }${maybe(2, ` finally { ${block()} }`)}`, () => `if (${pick(['n & 1', 'n++ & 1', value()])}) { ${block()} } else { ${block()} }`,
      () => `f.push(() => { ${maybe(2, `${v} = ${value()}; `)}return ${v} })`, () => `if (f.length && n++ < 99) t(f[${pick(['f.length - 1', '0'])}]())`,
      () => loop === true ? `if (n++ & 1) ${pick(['continue', 'break'])}` : ((at: string) => `${at}: { ${block()}; if (n++ & 1) break ${at}; ${block()} }`)(`L${++label}`),
      () => `eval(${JSON.stringify(`t(${value()})`)})`, () => `(() => { ${body()}${maybe(2, `; return t(${value()})`)} })()`,
      () => `for (const x of (function * () { ${body('generator')} })()) { if (n++ > 60) throw 0; t(x) }`, () => inside === 'generator' ? `${maybe(2, 't(')}yield ${value()}`.replace(/^t\((.*)$/su, 't($1)') : `t(${value()})`,
      () => `later.push(async () => { ${body('async')} })`, () => inside === 'async' ? pick([`await ${value()}`, `t(await ${value()})`]) : `t(${value()})`,
      () => ((at: string) => `const ${at} = class { static m () { ${body()} } ${maybe(2, `static { ${body('static')} } `)}get x () { return ${value()} } }; t(new ${at}().x); ${at}.m()`)(`K${++label}`),
    ])()
    depth--
    return made
  }

  const show = (of: unknown): string => typeof of === 'function' ? 'fn' : typeof of === 'string' ? of.replace(/class[^]*|function[^]*|\(?\(\) =>[^]*/u, 'fn').slice(0, 60) : typeof of === 'object' && of ? 'object' : String(of)
  const named = (error: unknown): string => error instanceof Error ? error.name : show(error)
  for (let i = 0; i < count; i++) {
    depth = 0; budget = 6 + rnd(30); loop = false; label = 0; inside = ''; around = []; returns = true
    // One in four is strict and doesn't have the names as parameters
    const strict = !(i & 3), program = `${strict ? '"use strict"; ' : ''}let n = 0; { ${block()} } { ${block()} }`
    const seen: string[] = [], f: unknown[] = [], later: (() => Promise<unknown>)[] = []
    let end: string
    // eslint-disable-next-line @typescript-eslint/only-throw-error -- what the programs themselves throw
    const t = (of: unknown): void => { if (seen.length > 200) throw 1; seen.push(show(of)) }
    // eslint-disable-next-line @typescript-eslint/no-implied-eval -- the programs are texts
    try { end = show((new Function('t', 'f', 'later', ...(strict ? [] : names), program) as (...args: unknown[]) => unknown)(t, f, later, 1, 2, 'x', 4)) } catch (error) { end = named(error) }
    for (const run of later.slice(0, 5)) await run().catch((error: unknown) => seen.push(named(error)))
    print(`${end} ${seen.join()}`)
  }
}

/** Its text. `tsx` puts calls of a helper of its own into it. */
const text = (): string => `(() => { const __name = of => of; return ${String(randomPrograms)} })()`

/** In a Node of its own: in a `vm` context names of one program reach the next. */
export const inNode = (seed: number, count: number): string[] =>
  execFileSync(process.execPath, ['--input-type=commonjs', '-e', `${text()}(${seed}, ${count}, line => console.log(line))`], { encoding: 'utf8', maxBuffer: 1 << 30 }).trimEnd().split('\n')

/** In a new context of `engine`, with the count of its interrupts, on which devices have to agree too. */
export function inEngine(engine: QuickJSWASMModule, seed: number, count: number): { readonly lines: string[]; readonly interrupts: number } {
  const context = engine.newContext(), { runtime } = context
  // When memory grows inside executePendingJobs(), quickjs-emscripten-core 0.32.0 no longer reads which context ran, and makes another that nobody frees
  const contexts = (runtime as unknown as { readonly contextMap: Map<unknown, unknown> }).contextMap, known = contexts.get.bind(contexts)
  contexts.get = of => known(of) ?? context
  // A default of the engine is all of the stack that our build has
  runtime.setMaxStackSize(256 * 1024)
  let interrupts = 0
  runtime.setInterruptHandler(() => { interrupts++; return false })
  try {
    context.unwrapResult(context.evalCode(`globalThis.lines = []; ${text()}(${seed}, ${count}, line => lines.push(line)); 0`)).dispose()
    context.unwrapResult(runtime.executePendingJobs())
    const lines = context.unwrapResult(context.evalCode('lines.join("\\n")')).consume(of => context.getString(of)).trimEnd().split('\n')
    context.dispose()
    return { lines, interrupts }
  } catch (cause) { throw new Error(`seed ${seed}, after ${interrupts} interrupts`, { cause }) }
}
