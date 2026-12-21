/** The environment variable naming the run directory a contained run's processes share. */
export declare const RUN_TMPDIR_ENV: 'CHRONOLOG_RUN_TMPDIR'
/** Whether a process with this pid exists. */
export declare function pidAlive(pid: number): boolean
/** Removes `<root>/<prefix><pid>-XXXXXX` directories of dead pids that this user owns; returns their paths. */
export declare function sweepOwnedTemp(prefix: string, root?: string): string[]
/** A new `<root>/<prefix><pid>-XXXXXX` directory this process removes when it ends (root: `os.tmpdir()`). */
export declare function ownedTempDir(prefix: string, options?: { root?: string }): string
/** Removes an owned directory now. */
export declare function removeOwnedTemp(dir: string): void
/** Points TMPDIR at an owned run directory (or joins an ancestor's) and returns it. */
export declare function containTmp(prefix?: string): string
