#!/usr/bin/env node
// Builds the table by which a process finds its files (rust/file-view), in packages/materializer/src/file-view-wasm.ts. `--check` compares.
import { buildRustModule } from './lib/rust-module.ts'

await buildRustModule('file-view', 'tools/build-file-view.ts', ['whole', 'scoped', 'read', 'written', 'at', 'name_of', 'rows', 'mounted', 'listed', 'mounts', 'own', 'next'])
