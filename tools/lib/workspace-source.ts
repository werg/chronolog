// What of a source file belongs in a module's source hash.

/** A crate that joins the workspace of rust/core changes no module that is there already: its list of members is not hashed. */
export const sourceBytes = (path: string, bytes: Buffer): Buffer =>
  path === 'rust/core/Cargo.toml' ? Buffer.from(bytes.toString('utf8').replace(/^members = .*\n/mu, '')) : bytes
