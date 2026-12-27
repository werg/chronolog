#!/usr/bin/env bash
# The SP1 receipts in proofs/wasi/fixtures/proofs-sp1, made anew after a change of proofs/wasi/core, the SP1 guests or the rules.
#
#   bash proofs/wasi/scripts/sp1-receipts.sh <wasi-sp1-prover> <guests-dir> <out-dir> [name...]
#
# The guests are those of `node tools/build-sp1-guests.ts`, and have to be the pinned ones. Without names it makes all.
# What lies in <out-dir> from before is kept, so a round that was stopped goes on: delete the receipts of other guests first.
# `PLAIN_GB` (40) and `FOLDED_GB` (58) of free memory are waited for: a run of several programs took over 36 GB, and a proof that checks another receipt up to 58.
set -euo pipefail
prover=$(realpath "$1") guests=$(realpath "$2") out=$(realpath -m "$3"); shift 3; wanted=" $* "
cd "$(dirname "$0")/../../.."; mkdir -p "$out/inputs"
say() { echo "$(date +%T) $*"; }
pins=$(grep -oE "ELF_SHA256 = '[0-9a-f]{64}" packages/materializer/src/sp1-guest-artifacts.ts | cut -d"'" -f2 | sort)
[ "$pins" = "$(sha256sum "$guests"/* | cut -c1-64 | sort)" ] || { say "these are not the pinned guests"; exit 1; }
failed=0
# made <name> <GB> <command..>: the receipt in <out-dir>/<name>, unless it is there or not asked for
made() {
  local name=$1 room=$2; shift 2
  [ -e "$out/$name/receipt.bin" ] && return
  [[ "$wanted" = "  " || "$wanted" = *" $name "* ]] || return 0
  while [ "$(awk '/MemAvailable/ {print int($2 / 1048576)}' /proc/meminfo)" -lt "$room" ]; do sleep 20; done
  local since=$SECONDS; rm -rf "$out/$name.part"
  if "$prover" "$@" >"$out/$name.log" 2>&1 && mv "$out/$name.part" "$out/$name"; then say "$name: $((SECONDS - since)) s"; else say "$name FAILED: $(tail -n 1 "$out/$name.log" | cut -c1-300)"; failed=1; fi
}
# run <name> <guest> [more..]: a run's proof
run() { local name=$1 guest=$2; shift 2; made "$name" "${GB:-${PLAIN_GB:-40}}" prove "$guests/$guest" "$out/inputs/$name.json" "$out/$name.part" "$@"; }
tool() { node --import tsx tools/wasi-process-proof.ts "$@"; }

if [ ! -e "$out/st/done" ]; then
  cargo +1.94.1 run --release --locked --manifest-path proofs/wasi/compiler/Cargo.toml --example stamp_sp1 -- "$guests/wasi-sp1-base" "$guests/wasi-sp1-ref" "$out/st" \
    --quantum-chain chain wat/float.wasm 2000 3 --quantum-aot-chain "$guests/wasi-sp1-quantum-aot" chain-aot wat/float.wasm 2000 3 --heavy-sum-sort 32768 --compile-case notes >"$out/stamp.log" 2>&1 \
    || { tail -n 5 "$out/stamp.log"; exit 1; }
  touch "$out/st/done"
fi
tool sp1-inputs "$out/inputs" >"$out/inputs.log"
for name in notes pipeline call-fork filter-upper drive-cat drive-mv-dir pipe fuel-limits; do tool input $name "$out/inputs/$name.json"; done
cp "$out/inputs/notes.json" "$out/inputs/notes-ref.json"

for name in notes pipeline call-fork; do run $name wasi-sp1-base; done
if [ -e "$out/notes" ] && [ -e "$out/pipeline" ] && [ -e "$out/call-fork" ]; then
  made batch-3 "${PLAIN_GB:-40}" prove-batch "$guests/wasi-sp1-aggregator" "$out/batch-3.part" "$out/notes" "$out/pipeline" "$out/call-fork"
fi
run notes-ref wasi-sp1-ref --reference
for name in filter-upper drive-cat drive-mv-dir pipe fuel-limits cxx-exceptions; do run $name wasi-sp1-base; done
# A chain of three steps, by the interpreter and by the translated program
chain() {
  local name=$1 guest=$2 witness=$3 step
  [ -e "$out/$name/receipt.bin" ] && return
  [[ "$wanted" = "  " || "$wanted" = *" $name "* ]] || return 0
  for step in 0 1 2; do wanted="  " made "$name-step-$step" "${PLAIN_GB:-40}" prove-elf "$guest" "$out/st/$witness-step-$step.witness" "$out/$name-step-$step.part"; done
  made "$name" "${PLAIN_GB:-40}" prove-chain "$guests/wasi-sp1-aggregator" "$out/$name.part" "$out/$name-step-0" "$out/$name-step-1" "$out/$name-step-2"
}
chain chain-3 "$guests/wasi-sp1-quantum" chain
chain chain-aot-3 "$out/st/chain-aot.elf" chain-aot
if [ -e "$out/notes" ]; then
  tool sp1-inputs "$out/inputs" "$out/notes" >>"$out/inputs.log"
  GB=${FOLDED_GB:-58} run zk-verify-smoke wasi-sp1-base --deferred "$out/notes"
fi
made compile-notes "${FOLDED_GB:-58}" prove-elf "$guests/wasi-sp1-compiler" "$out/st/compile-notes.witness" "$out/compile-notes.part"
made heavy-sum-sort "${FOLDED_GB:-58}" prove-elf "$out/st/heavy-sum-sort.elf" "$out/st/heavy-sum-sort.witness" "$out/heavy-sum-sort.part"
say "done"; exit $failed
