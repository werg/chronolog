interface Locked { readonly name: string; readonly version: string; readonly text: string; readonly needs: readonly string[] }

/** What a Cargo.lock says of `crates` and all they are built from: not a word of the workspace's other crates, so
 *  that a hash over it stays when only those change. */
export function lockedFor(lock: string, crates: readonly string[]): string {
  const all = lock.replaceAll('\r\n', '\n').split('[[package]]\n').slice(1).map((text): Locked => {
    const field = (name: string) => new RegExp(`^${name} = "([^"]+)"`, 'mu').exec(text)?.[1] ?? ''
    const needs = /^dependencies = \[\n([^\]]*)\]/mu.exec(text)?.[1] ?? ''
    return { name: field('name'), version: field('version'), text: text.replace(/^dependencies = \[[^\]]*\]\n?/mu, '').trim(), needs: [...needs.matchAll(/"([^"]+)"/gu)].map(m => m[1]!) }
  })
  // A need gives its version only where the lock holds two of that name, which another crate can bring about
  const find = (need: string): Locked => {
    const [name, version] = need.split(' ')
    const found = all.filter(p => p.name === name && (version === undefined || p.version === version))
    if (found.length !== 1) throw new Error(`CRATE_LOCK: ${need} is in the lock ${found.length} times`)
    return found[0]!
  }
  const taken = new Map<Locked, string>()
  const take = (p: Locked): void => {
    if (taken.has(p)) return
    const needs = p.needs.map(find)
    taken.set(p, `${p.text}\nneeds ${needs.map(n => `${n.name} ${n.version}`).sort().join(', ')}\n`)
    needs.forEach(take)
  }
  crates.map(find).forEach(take)
  return [...taken.values()].sort().join('\n')
}
