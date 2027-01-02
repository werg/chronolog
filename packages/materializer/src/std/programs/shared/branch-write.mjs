import { mayWriteBranch } from '../../../../../protocol/src/branch-policy.ts';

/** Whether a guest wrote this, and the config doesn't let guests be among those who write a branch (`guests: true`), whatever the log has given to their key. */
const keptOut = (ctx, tx) => tx.guest !== undefined && ctx.config?.guests !== true;

/** Whether the author of `tx` may write `branch`. */
export const mayWrite = (ctx, tx, branch) => !keptOut(ctx, tx) && mayWriteBranch(ctx, branch);

/** What a program answers to whoever may not. Where a right is missing, the log says which. */
export function refuseWrite(ctx, tx, branch) {
  if (keptOut(ctx, tx)) return { ok: false, code: 'guests' };
  return ctx.need('bind', { at: `branch:${branch}` });
}
