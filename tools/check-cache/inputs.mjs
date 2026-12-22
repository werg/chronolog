// The recorded inputs of a check, and whether they still hold.
//
// A record is [type, path, value]; validation computes the value again from the tree as it is now:
//   f  a file's contents       sha256, or 'missing'
//   d  a directory's listing   sha256 of its sorted names and kinds
//   r  a whole tree            sha256 of every name, kind and content below it
//   p  a path's kind           file | dir | other | missing
// Paths inside the repository are stored relative to it, others absolute.
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'

/** @typedef {'f' | 'd' | 'r' | 'p'} RecordType */
/** @typedef {[type: RecordType, path: string, value: string]} InputRecord */

export const sha256 = data => createHash('sha256').update(data).digest('hex')

/** A stable JSON encoding (sorted keys), for digests. */
export function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']'
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().filter(key => value[key] !== undefined).map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}'
  }
  return JSON.stringify(value)
}

export function storedPath(root, path) {
  const rel = relative(root, path)
  if (rel === '') return '.'
  return rel === '..' || rel.startsWith('..' + sep) || isAbsolute(rel) ? path : rel.split(sep).join('/')
}

export function kindOf(path) {
  try {
    const stat = statSync(path)
    return stat.isFile() ? 'file' : stat.isDirectory() ? 'dir' : 'other'
  } catch { return 'missing' }
}

const entryKind = entry => entry.isFile() ? 'file' : entry.isDirectory() ? 'dir' : entry.isSymbolicLink() ? 'link' : 'other'
const byName = (a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0

/** Computes current values under `root`, each path once. */
export class InputReader {
  #values = new Map()
  /** @param {string} root */
  constructor(root) { this.root = root }

  /**
   * @param {RecordType} type
   * @param {string} stored
   * @returns {string}
   */
  value(type, stored) {
    const key = type + stored
    let value = this.#values.get(key)
    if (value === undefined) this.#values.set(key, value = this.#compute(type, resolve(this.root, stored)))
    return value
  }

  #compute(type, path) {
    if (type === 'p') return kindOf(path)
    try {
      if (type === 'f') return sha256(readFileSync(path))
      const entries = readdirSync(path, { withFileTypes: true }).sort(byName)
      if (type === 'd') return sha256(entries.map(entry => entryKind(entry) + ':' + entry.name).join('\n'))
      return sha256(entries.map(entry => {
        const child = storedPath(this.root, join(path, entry.name))
        const kind = kindOf(join(path, entry.name))
        return [entryKind(entry), entry.name, kind === 'dir' ? this.value('r', child) : kind === 'file' ? this.value('f', child) : kind].join(':')
      }).join('\n'))
    } catch (error) { return error.code === 'EISDIR' ? 'dir' : 'missing' }
  }

  /** @param {InputRecord} record */
  holds([type, path, value]) { return this.value(type, path) === value }
}
