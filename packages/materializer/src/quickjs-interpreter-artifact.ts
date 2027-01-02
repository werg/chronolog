/**
 * The interpreter of JavaScript reducers that this version was built with: the hash of its body (`quickjs-interpreter.ts`), which is the
 * QuickJS WebAssembly with the prelude and the name of the host bridge in it. `quickjs-interpreter.test.ts` checks it and says the new
 * one after a change of any of them.
 */
// PIN_AFTER_RUN: the prelude has `ctx.need` and `ctx.inCircle`
export const QUICKJS_INTERPRETER_REF = 'cas:sha256-2f31121c97067a5d99c3cc006aff7b5d63ff9d18d6c1675252ed55402c330c68'
