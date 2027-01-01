import { isCircle, isWord } from '../../../../../protocol/src/standard-constants.ts';

/**
 * Whether the author is somebody whom a config or a definition names: who holds a word (at `asking.at`, else where the program runs), who is in a circle
 * (by its id), `agent` or `confirmed`. A guest is none of them unless `guests` says so, whatever the log has given to everybody.
 */
export function holds(ctx, tx, name, asking = {}, guests = false) {
  if (tx.guest !== undefined && !guests) return false;
  if (name === 'agent') return tx.agent === true;
  if (name === 'confirmed') return tx.confirmed === true;
  return isCircle(name) ? ctx.inCircle(name) : ctx.can(name, asking);
}

/** Refuses whoever lacks `name` as the log does, if it is a word. Of a circle, or of a guest who isn't let in, the program has to say it itself. */
export function needWord(ctx, name, asking = {}) {
  if (isWord(name)) ctx.need(name, asking);
}

/**
 * Who stands above a program's own rules: whoever may bind, where the program runs or at `policy.at` (a program that stands for more than its topic
 * names the place), and who holds `policy.word` there, if the config names one.
 */
export function binds(ctx, tx, policy) {
  const asking = policy?.at === undefined ? {} : { at: policy.at };
  return ctx.can('bind', asking) || (policy?.word !== undefined && holds(ctx, tx, policy.word, asking));
}
