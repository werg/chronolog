/**
 * The command that brought about this one: the one that sent it (`applies`), else itself. What a program keeps to say what made a thing
 * names this. What only recognises the same command again keeps `tx.opId`.
 */
export const causeOf = tx => tx.from?.opId ?? tx.opId;
