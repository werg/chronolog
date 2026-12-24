import { afterEach, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag, putTreeDag } from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'
import { PackageMounts } from './wasi-proc-v3-vfs.js'

// A program that walks a package (pip, a compiler, `find`) lists each of its directories. Listing
// one looks at that directory's entries, never at every file of the package.

afterEach(() => { vi.restoreAllMocks() })

const lib = (dirs: number): Record<string, Uint8Array> =>
  Object.fromEntries(Array.from({ length: dirs }, (_, i) => [`d${i}/f${i}.py`, utf8(`x = ${i}\n`)]))

async function mounted(cas: ContentAddressedStore, name: string, dirs: number, partition: 'public' | 'private' = 'public') {
  const { ref: libRoot } = await putTreeDag(cas, lib(dirs), partition)
  const { ref } = await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { 'bin/tool': '{}' }, tool: { libRoot } }, partition)
  return { [name]: ref }
}
const mounts = (cas: ContentAddressedStore, packages: Record<string, string>) => new PackageMounts({ cas, partition: 'public', packages, pathInodes: true })

it('a listing looks at the entries of its directory, however many files the package has', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const work = async (dirs: number): Promise<number> => {
    const packages = await mounted(cas, `p${dirs}`, dirs), pkg = mounts(cas, packages)
    expect(pkg.readdir(`/p${dirs}/lib`)!.length).toBe(dirs)
    const looked = vi.spyOn(String.prototype, 'startsWith'), sliced = vi.spyOn(String.prototype, 'slice')
    const listed = pkg.readdir(`/p${dirs}/lib/d1`)
    const calls = looked.mock.calls.length + sliced.mock.calls.length
    vi.restoreAllMocks()
    // The listing, its order and each entry's kind and inode are those a stat gives
    expect(listed!.map(e => [e.name, e.kind])).toEqual([['f1.py', 'file']])
    expect(pkg.stat(`/p${dirs}/lib/d1/f1.py`)).toMatchObject({ kind: 'file', size: 6, ino: listed![0]!.ino })
    return calls
  }
  expect(await work(2000)).toBe(await work(2))

  const pkg = mounts(cas, await mounted(cas, 'p2', 2))
  expect(pkg.readdir('/p2')!.map(e => [e.name, e.kind])).toEqual([['bin', 'dir'], ['lib', 'dir']])
  expect(pkg.readdir('/p2/lib')!.map(e => e.name)).toEqual(['d0', 'd1'])
  expect(pkg.readdir('/p2/lib/d1/f1.py')).toBeNull()
  expect(pkg.stat('/p2/lib/d2')).toBeNull()
})

it('what one store told is no answer for a store, or a partition, that does not hold the package', async () => {
  const holds = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const packages = await mounted(holds, 'tool', 3)
  expect(mounts(holds, packages).stat('/tool/lib/d1/f1.py')).toMatchObject({ kind: 'file', size: 6 })

  const lacks = new ContentAddressedStore({ store: new MemoryBytesStore() })
  expect(() => mounts(lacks, packages).stat('/tool/lib/d1/f1.py')).toThrow(MissingDependencyError)
  // The whole package but one file's content: its stat faults on that file
  const { ref: libRoot } = await putTreeDag(lacks, lib(3), 'private')
  await putPackageDag(lacks, { runtime: 'wasi-proc-v3', files: { 'bin/tool': '{}' }, tool: { libRoot } }, 'private')
  expect(() => mounts(lacks, packages).readdir('/tool/lib')).toThrow(MissingDependencyError)
})
