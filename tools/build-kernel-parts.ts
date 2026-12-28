#!/usr/bin/env node
// Builds eventfd, signalfd, epoll and /proc of the process kernel (rust/kernel-parts), in packages/materializer/src/kernel-parts-wasm.ts. `--check` compares.
import { buildRustModule } from './lib/rust-module.ts'

await buildRustModule('kernel-parts', 'tools/build-kernel-parts.ts', [
  'count_read', 'count_write', 'count_ready', 'signals_read',
  'epoll_ring', 'epoll_open', 'epoll_ctl', 'epoll_nesting', 'epoll_gone', 'epoll_looked', 'epoll_wait', 'epoll_ready', 'epoll_woken', 'epoll_text', 'epoll_read', 'epoll_descriptions', 'epoll_info',
  'proc_walk', 'proc_names', 'proc_text', 'proc_nameless',
])
