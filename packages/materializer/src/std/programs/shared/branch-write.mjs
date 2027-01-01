import { branchAdmissionOf, branchWriteAllowed } from '../../../../../protocol/src/branch-policy.ts';

/** Whether the author of `tx` may write a branch of this policy. A guest may not, even one whose key is listed, unless the config says `guests: true`. */
export function branchWrite(ctx, tx, policy, branch) {
  if (tx.guest !== undefined && ctx.config?.guests !== true) return { ok: false, code: 'guests' };
  return branchWriteAllowed(ctx, branchAdmissionOf(ctx), tx.author, policy, branch);
}

/** What a program answers to a write that `branchWrite` refused. Where a right is missing, the log says which. */
export function branchRefusal(ctx, no) {
  if (no.lacks !== undefined) ctx.need(no.lacks.word, { at: no.lacks.at });
  return { ok: false, code: no.code ?? 'branch_write_forbidden' };
}
