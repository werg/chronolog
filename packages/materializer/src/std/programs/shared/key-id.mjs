/** Everybody is named by the id of their key: `tx.author`, whoever `ctx.can` asks about, and every list a program keeps (docs/ENTRY_FORMAT.md §4). */
export const KEY_ID = /^[0-9a-f]{64}$/;

/** The ids in `list`, each once, in order. */
export const idList = list => [...new Set((Array.isArray(list) ? list : []).filter(x => typeof x === 'string' && KEY_ID.test(x)))].sort();
