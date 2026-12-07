#!/usr/bin/env bash
set -euo pipefail
TARGET="${1:-.}"
HT="${HYPERTS_DIR:-../hyperts}"

mkdir -p "$TARGET/node_modules/@hyperts" "$TARGET/node_modules/@types" "$TARGET/node_modules/.bin"
ln -sfn "$HT/packages/compiler" "$TARGET/node_modules/@hyperts/compiler"
ln -sfn "$HT/packages/di"       "$TARGET/node_modules/@hyperts/di"
ln -sfn "$HT/packages/schema"   "$TARGET/node_modules/@hyperts/schema"
ln -sfn "$HT/packages/simd"     "$TARGET/node_modules/@hyperts/simd"
ln -sfn "$HT/packages/sys"      "$TARGET/node_modules/@hyperts/sys"
ln -sfn "$HT/packages/threads"  "$TARGET/node_modules/@hyperts/threads"
ln -sfn "$HT/node_modules/@types/node" "$TARGET/node_modules/@types/node"
ln -sfn "$HT/node_modules/typescript"  "$TARGET/node_modules/typescript"
ln -sfn "$HT/node_modules/.bin/tsc"    "$TARGET/node_modules/.bin/tsc"
