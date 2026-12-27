# `@chronolog/datalog`

Rules that say which rows follow from others, and an engine that keeps them up when rows change. The rights of a Chronolog log are written in it. [The rule language](../../docs/DATALOG_SPEC.md) says what a program can be and which are refused.

```ts
import { IncrementalDatalogViews, vString } from '@chronolog/datalog'

const views = new IncrementalDatalogViews(`
  relation parent(child, of) base;
  below(X, Y) :- parent(X, Y).
  below(X, Z) :- parent(X, Y), below(Y, Z).
`)
views.applyDeltaSync({ inserts: { parent: [[vString('b'), vString('a')], [vString('c'), vString('b')]] } })
views.liveLookup('below', 2, [1], [vString('a')]) // b and c
```

- `parseProgram`, `analyzeProgram`: reads and checks a program. What might not end, or asks `not` of itself, is refused.
- `IncrementalDatalogViews`: the engine. `evaluateProgram` runs it once.
- `evaluateReference`: what a program means, in a few lines, for tests to compare with.
- `topicLayers`: the order of topics that send to one another, or the circle they form.
- `checkTables`, `DerivedTables`: tables that a topic derives from the states below it. A prototype ([DERIVED_TABLES.md](../../docs/DERIVED_TABLES.md)).

No native code and no WebAssembly. It runs in Node.js, browsers and edge runtimes.
