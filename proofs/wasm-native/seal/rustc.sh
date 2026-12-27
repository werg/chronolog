#!/bin/bash
# Cargo marks what a crate says with a number made of the folder that it lies in, and the order of functions goes by that. Here it is made of the crate's name and version, so that the modules have the same bytes wherever they are built.
args=()
for a; do
  case $a in metadata=*) a=metadata=$CARGO_PKG_NAME-$CARGO_PKG_VERSION ;; esac
  args+=("$a")
done
# The folder of what a build script makes has such a number too, and stands in the messages of panics.
[ -z "${OUT_DIR:-}" ] || args+=("--remap-path-prefix=$OUT_DIR=/made")
exec "${args[@]}"
