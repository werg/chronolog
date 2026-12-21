export interface RawTempDir { path: string; line: number; text: string }
/** The one module allowed to call mkdtemp in the temp dir. */
export declare const PRIMITIVE: string
/** The raw temp-dir mkdtemp calls of one source file. */
export declare function rawTempDirs(path: string, text: string): RawTempDir[]
/** Every raw temp-dir mkdtemp call in the tracked files of the checkout at `root`. */
export declare function trackedRawTempDirs(root: string): RawTempDir[]
