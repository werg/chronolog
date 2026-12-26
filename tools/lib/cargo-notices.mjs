import { execFileSync } from 'node:child_process'
import { readFile, readdir } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import process from 'node:process'

/** Notices from the exact locked dependency graph; never query a registry while packaging. */
export async function cargoNotices(root, manifest, target) {
  const metadata = JSON.parse(execFileSync(process.execPath, ['tools/protocol-cargo.mjs', 'metadata', '--offline', '--locked',
    '--format-version', '1', '--manifest-path', manifest, '--filter-platform', target], { cwd: root, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }))
  const nodes = new Map(metadata.resolve.nodes.map(node => [node.id, node]))
  const roots = metadata.resolve.root ? [metadata.resolve.root] : (metadata.workspace_members ?? [])
  const included = new Set(), queue = [...roots]
  for (let cursor = 0; cursor < queue.length; cursor++) {
    const id = queue[cursor]
    if (included.has(id)) continue
    included.add(id)
    for (const dep of nodes.get(id)?.deps ?? []) {
      if (dep.dep_kinds.some(kind => kind.kind !== 'dev')) queue.push(dep.pkg)
    }
  }
  const sections = []
  for (const pkg of metadata.packages.filter(pkg => included.has(pkg.id)).sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))) {
    const directory = dirname(pkg.manifest_path)
    const files = (await readdir(directory, { withFileTypes: true })).filter(file => file.isFile() && /^(?:licen[cs]e|copying|copyright|notice)(?:[._-]|$)/iu.test(file.name)).map(file => file.name).sort()
    if (pkg.license_file && !files.includes(pkg.license_file)) files.push(pkg.license_file)
    const texts = await Promise.all(files.map(async file => `${file}:\n${await readFile(join(directory, file), 'utf8')}`))
    sections.push(`${pkg.name}@${pkg.version}\nLicense: ${pkg.license ?? 'see license file'}\n${pkg.repository ?? ''}\n${texts.join('\n\n')}`)
  }
  return sections.join('\n\n----------------------------------------\n\n') + '\n'
}
