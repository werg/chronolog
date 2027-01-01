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
 * Who stands above a program's own rules: whoever may `bind`, or has the word that the config names in its place (`policy.word`), where the program runs
 * or at `policy.at` (a program that stands for more than its topic names the place).
 */
export function binds(ctx, tx, policy) {
  const asking = policy?.at === undefined ? {} : { at: policy.at };
  return policy?.word === undefined ? ctx.can('bind', asking) : holds(ctx, tx, policy.word, asking);
}

/**
 * The word for what a program keeps to those who run it: `bind`, or the one that the config names in its place, `policy: { word }`. It has to be one that a
 * command can need (a word of the log or one that it declares, no `do:`). Null: the config names something else.
 */
export function adminWord(config) {
  const policy = config?.policy;
  if (policy === undefined) return 'bind';
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) return null;
  const { word } = policy;
  if (word === undefined) return 'bind';
  return typeof word === 'string' && isWord(word) && !word.startsWith('do:') ? word : null;
}

/** What `describe()` says, with that word on the commands that need `bind`. A config that names no word leaves `bind`: the program refuses every command. */
export function withAdminWord(described, ctx) {
  const word = adminWord(ctx?.config) ?? 'bind';
  return { ...described, commands: described.commands.map(command => command.needs === 'bind' ? { ...command, needs: word } : command) };
}
