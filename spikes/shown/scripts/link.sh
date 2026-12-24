#!/usr/bin/env bash
# The prototype is no workspace package; it borrows the ones it needs. Run `pnpm install` at the root first.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p node_modules/@chronolog node_modules/@noble
ln -sfn ../../../../packages/state-tree node_modules/@chronolog/state-tree
ln -sfn ../../../../packages/state-tree/node_modules/@noble/hashes node_modules/@noble/hashes
ln -sfn ../../../../node_modules/.pnpm/node_modules/@noble/post-quantum node_modules/@noble/post-quantum
