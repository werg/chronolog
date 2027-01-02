import { validate } from 'chronolog/schema';

/** One command/query envelope from SDK construction through pinned execution and introspection. */
const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const list = value => Array.isArray(value) ? value : value ? [value] : [];
/** What a command and a query may say of themselves. Anything else is refused: a condition under a name that nobody reads would be none. */
const COMMAND_FIELDS = ['description', 'input', 'needs', 'reads', 'pre', 'post', 'run'];
const QUERY_FIELDS = ['description', 'input', 'reads', 'run'];

function invocation(envelope, field, entries, ctx) {
  if (!object(envelope) || Object.keys(envelope).length !== 2 || !own(envelope, field) || !own(envelope, 'arguments'))
    ctx.reject('invalid_invocation');
  const name = envelope[field];
  if (typeof name !== 'string' || !own(entries, name)) ctx.reject('unknown_' + field, String(name));
  const entry = entries[name];
  const run = typeof entry === 'function' ? entry : entry && entry.run;
  if (typeof run !== 'function') ctx.reject('invalid_' + field);
  const result = validate(entry.input === undefined ? { type: 'object', properties: {} } : entry.input, envelope.arguments);
  if (!result.ok) ctx.reject(result.code, result.detail);
  return { entry, run, args: envelope.arguments };
}

/**
 * `needs` of a command is the word its author has to hold at the topic, besides `write`: `retire: { needs: 'bind', run }`. The log asks for it before the
 * program runs, and screens read it in `describe()`. `words` of the whole are those that the program makes itself, each `<ns>.<name>`, with a `label` for people and
 * how far it can be lent: `words: { 'crm.sales': { label: 'Sales', lend: 'never' } }`. The binding of its topic says the same. `reads` of a command or a query are the
 * kinds of narrowings that it looks at: `edit: { needs: 'wiki.edit', reads: ['path'], run }`, where `run` asks `isMeant(ctx.only('wiki.edit'), { path: args.path })`.
 */
export function defineReducer(spec) {
  if (!object(spec) || Object.keys(spec).some(key => !['initialState', 'commands', 'queries', 'words', 'pre', 'post'].includes(key))) throw new Error('REDUCER_SPEC_INVALID');
  const initialState = spec.initialState === undefined ? {} : spec.initialState;
  const commands = object(spec.commands) ? spec.commands : {};
  const queries = object(spec.queries) ? spec.queries : {};
  if (spec.words !== undefined && !object(spec.words)) throw new Error('REDUCER_SPEC_INVALID: words');
  for (const [entries, fields] of [[commands, COMMAND_FIELDS], [queries, QUERY_FIELDS]]) {
    for (const [name, entry] of Object.entries(entries)) {
      const unknown = object(entry) ? Object.keys(entry).find(key => !fields.includes(key)) : undefined;
      if (unknown !== undefined) throw new Error('REDUCER_SPEC_INVALID: ' + name + '.' + unknown);
    }
  }
  return {
    reduce(state, tx, ctx) {
      const current = state === null || state === undefined ? initialState : state;
      const { entry, run, args } = invocation(tx.payload, 'command', commands, ctx);
      for (const check of list(spec.pre).concat(list(entry.pre))) {
        const result = check(current, args, tx, ctx);
        if (result === false) ctx.reject('precondition_failed');
        if (result && result.ok === false) return result;
      }
      const result = run(current, args, tx, ctx);
      if (result && result.ok === false) return result;
      const nextState = object(result) && own(result, 'state') ? result.state : result;
      const events = object(result) && Array.isArray(result.events) ? result.events : [];
      for (const check of list(spec.post).concat(list(entry.post))) {
        const checked = check(nextState, args, tx, ctx, current);
        if (checked === false) ctx.reject('postcondition_failed');
        if (checked && checked.ok === false) return checked;
      }
      // Commands for other topics, which the fold hands them right after this one (docs/PARALLEL_FOLDS.md)
      const applies = object(result) && own(result, 'state') && Array.isArray(result.applies) ? result.applies : [];
      // Messages to other domains or logs, which are delivered later (docs/CROSS_DOMAIN.md)
      const outbox = object(result) && own(result, 'state') && Array.isArray(result.outbox) ? result.outbox : [];
      return { ok: true, state: nextState, ...(events.length ? { events } : {}), ...(applies.length ? { applies } : {}), ...(outbox.length ? { outbox } : {}) };
    },
    query(state, envelope, ctx) {
      const current = state === null || state === undefined ? initialState : state;
      if (envelope === null || envelope === undefined) {
        if (!own(queries, 'default')) return current;
        envelope = { query: 'default', arguments: {} };
      }
      const { run, args } = invocation(envelope, 'query', queries, ctx);
      return run(current, args, ctx);
    },
    describe() {
      const describe = entries => Object.entries(entries).map(([name, entry]) => ({
        name, description: entry.description || '',
        input: entry.input || { type: 'object', properties: {} },
        ...(entry.needs === undefined ? {} : { needs: entry.needs }),
        ...(entry.reads === undefined ? {} : { reads: entry.reads }),
      }));
      return { commands: describe(commands), queries: describe(queries), ...(spec.words === undefined ? {} : { words: spec.words }) };
    },
  };
}
/** Whether one of these lines (`ctx.only`) lets somebody mean this, which names a value of each kind that is meant. The same as `isMeant` of `@chronolog/authority`. */
export const isMeant = (lines, what) => lines.some(line => line.every(({ of, any }) => own(what, of) && any.includes(what[of])));
/** Lift one explicitly raw component into the canonical named application ABI. */
export function componentProgram(component) {
  if (!object(component) || typeof component.describe !== 'function') throw new Error('COMPONENT_DESCRIPTION_REQUIRED');
  const description = component.describe();
  if (!object(description)) throw new Error('COMPONENT_DESCRIPTION_INVALID');
  const commands = Object.create(null);
  const queries = Object.create(null);
  const argumentsObject = (args, ctx) => {
    if (!object(args)) ctx.reject('invalid_arguments');
    return args;
  };
  const declare = (entries, target, makeRun) => {
    if (!Array.isArray(entries)) throw new Error('COMPONENT_DESCRIPTION_INVALID');
    for (const entry of entries) {
      if (!object(entry) || typeof entry.name !== 'string' || entry.name.length === 0 || own(target, entry.name))
        throw new Error('COMPONENT_DESCRIPTION_INVALID');
      const { name, ...said } = entry;
      target[name] = { ...said, run: makeRun(name) };
    }
  };
  declare(description.commands, commands, name => (state, args, tx, ctx) => {
    if (typeof component.reduce !== 'function') ctx.reject('component_command_unavailable');
    return component.reduce(state, { ...tx, payload: { ...argumentsObject(args, ctx), action: name } }, ctx);
  });
  declare(description.queries, queries, name => (state, args, ctx) => {
    if (typeof component.query !== 'function') ctx.reject('component_query_unavailable');
    return component.query(state, { ...argumentsObject(args, ctx), query: name }, ctx);
  });
  const program = defineReducer({ initialState: null, commands, queries });
  return {
    ...program,
    // What a command needs, and the words, may rest on the binding's config: the component is asked again, now that it is there
    describe(state, ctx) {
      const said = program.describe(), { commands: now, words } = component.describe(state, ctx), needs = new Map(now.map(command => [command.name, command.needs]));
      return { ...said, ...(words === undefined ? {} : { words }), commands: said.commands.map(command => needs.get(command.name) === undefined ? command : { ...command, needs: needs.get(command.name) }) };
    },
    query(state, envelope, ctx) {
      // A null topic read is a deliberate diagnostic view, outside named query dispatch.
      if (envelope === null || envelope === undefined) {
        return typeof component.query === 'function' ? component.query(state, null, ctx) : state;
      }
      return program.query(state, envelope, ctx);
    },
  };
}
export default defineReducer;
