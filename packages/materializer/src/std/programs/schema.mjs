import { checkedInputSchema, validateInput } from '../../../../authority/src/input-schema.ts';

export { checkedInputSchema, validateInput };
export const validate = validateInput;

export function migrateState(state, migrations, targetVersion) {
  let cur = state && typeof state === 'object' ? state : { schemaVersion: 0 };
  let v = Number(cur.schemaVersion || 0);
  while (v < targetVersion) {
    const fn = migrations[v + 1];
    if (typeof fn !== 'function') throw new Error('SCHEMA_MIGRATION_MISSING:' + (v + 1));
    cur = { ...fn(cur), schemaVersion: v + 1 };
    v += 1;
  }
  return cur;
}

export default { validate, migrateState };
