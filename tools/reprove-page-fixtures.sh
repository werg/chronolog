#!/usr/bin/env bash
# Re-prove the committed page-fact proof fixtures (proofs/sequence/page/fixtures) after a change to
# the page-log genesis or fact format: the receipts bind the page's log id, so a new genesis needs
# new receipts. The pinned page guests do not change.
#
#   tools/reprove-page-fixtures.sh [prove|fixtures|bundle]
#
#   prove     (default) prove the fixture witnesses already in the tree, resuming from the verified
#             checkpoints in proofs/sequence/artifacts/page-regenerate, then write the bundle
#   fixtures  mint a new page first (new log id, new witnesses; earlier checkpoints no longer apply)
#   bundle    only rewrite fixtures/receipt-bundle.json from the receipts in the tree
#
# Steps: rebuild the page provers from the pinned toolchain and refuse them unless their image ids
# equal the pins in packages/materializer/src/sequence-proof-artifact.ts, then run
# tools/regenerate-page-proof.mjs. Proving runs in a systemd scope capped at
# CHRONOLOG_PROVER_MEMORY_GIB (default 6) with segment po2 CHRONOLOG_SEGMENT_PO2 (default 18), and
# stops by itself, keeping its checkpoints, if the host drops under 4 GiB available; run the same
# command again to resume. Needs Node 24 on PATH and the proof toolchain
# (tools/install-proof-toolchain.sh; its env.sh is CHRONOLOG_RISC0_ENV).
set -euo pipefail
from="${1:-prove}"
[[ "$from" = prove || "$from" = fixtures || "$from" = bundle ]] || { echo "usage: $0 [prove|fixtures|bundle]" >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
# shellcheck source=/dev/null
source "${CHRONOLOG_RISC0_ENV:-$HOME/.cache/chronolog-risc0/env.sh}"
export CHRONOLOG_SEGMENT_PO2="${CHRONOLOG_SEGMENT_PO2:-18}"
export CHRONOLOG_PROVER_MEMORY_GIB="${CHRONOLOG_PROVER_MEMORY_GIB:-6}"
base=proofs/sequence
cargo_bin="${CHRONOLOG_PROOF_CARGO:-cargo}"

pinned() { # the pinned image id list of an export in sequence-proof-artifact.ts
  sed -n "s/^export const $1: readonly number\[\] = \(\[[0-9, ]*\]\)$/\1/p" packages/materializer/src/sequence-proof-artifact.ts
}
if [[ "$from" != bundle ]]; then
  mkdir -p "$base/artifacts"
  for stage in authenticate project; do
    features=()
    [[ "$stage" = project ]] && features=(--features project)
    CARGO_TARGET_DIR="$root/$base/target/reproducible" RUSTC_WRAPPER="$root/proofs/common/scripts/rustc-reproducible.sh" \
      RISC0_BUILD_LOCKED=1 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" \
      "$cargo_bin" +1.93.1 build --locked --manifest-path "$base/page/Cargo.toml" -p chronolog-sequence-page-prover --release "${features[@]}"
    cp "$base/target/reproducible/release/chronolog-sequence-page-prover" "$base/artifacts/page-$stage-prover"
    built="$("$base/artifacts/page-$stage-prover" image | sed -n 's/^pub const IMAGE_ID: \[u32; 8\] = \(\[[0-9, ]*\]\);$/\1/p')"
    if [[ "$stage" = authenticate ]]; then want="$(pinned SEQUENCE_PAGE_AUTH_IMAGE_ID)"; else want="$(pinned SEQUENCE_PAGE_IMAGE_ID)"; fi
    if [[ -z "$built" || "$built" != "$want" ]]; then
      echo "page-$stage prover image $built is not the pinned $want: refusing to prove" >&2
      exit 1
    fi
    echo "page-$stage prover matches its pinned image $want"
  done
fi
node tools/regenerate-page-proof.mjs --from "$from"
