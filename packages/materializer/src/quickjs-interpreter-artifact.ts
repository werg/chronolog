/**
 * The interpreter of JavaScript reducers that this version was built with: the hash of its body (`quickjs-interpreter.ts`), which is the
 * QuickJS WebAssembly with the prelude and the name of the host bridge in it. `quickjs-interpreter.test.ts` checks it and says the new
 * one after a change of any of them.
 */
// PIN_AFTER_RUN: the prelude has `ctx.only`
export const QUICKJS_INTERPRETER_REF = 'cas:sha256-9ec7faafca897159c2507de46fed756171b53b6beff4ceb252cdd2f113fb066c'
