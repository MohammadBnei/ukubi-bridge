#!/bin/sh
# Prints the packages a change can break, one per line: CI vets and tests only these.
# Usage: sh dev/affected.sh [base ref, default origin/main]
#
# Changed: a changed file is in the package (testdata included), or its code names that file by path.
# Printed: every changed package, every package that imports one (its tests' imports count), and the packages whose tests
# alone look at a changed file: they name it ("../../helm/values.yaml"), or they walk the repo and a .go file changed.
# A change to the modules or to this gate prints every package, and so does a base git cannot find.
set -eu
all() { go list ./...; exit; }
base=$(git merge-base "${1:-origin/main}" HEAD 2>/dev/null) || all
files=$(git -c core.quotePath=false diff --name-only --no-renames "$base" HEAD)
if printf '%s\n' "$files" | grep -xE 'go\.(mod|sum)|dev/affected\.sh|\.github/workflows/checks\.yml' >/dev/null; then all; fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
dir() { sed 's#/[^/]*$##'; }
: > "$tmp/changed"; : > "$tmp/rerun"
printf '%s\n' "$files" | while IFS= read -r f; do
  [ -n "$f" ] || continue
  d=$f
  while [ "$d" != "${d%/*}" ]; do d=${d%/*}; echo "$d" >> "$tmp/changed"; done
  git grep -lF "$f\"" -- '*.go' ':!*_test.go' | dir >> "$tmp/changed"
  git grep -lF "$f\"" -- '*_test.go' | dir >> "$tmp/rerun"
done
if printf '%s\n' "$files" | grep '\.go$' >/dev/null; then
  git grep -lE '(filepath|fs)\.WalkDir' -- '*_test.go' | dir >> "$tmp/rerun"
fi

# Through files, not pipes: a failing go list must stop the script, not print too few packages.
go list -m > "$tmp/mod"
go list -f '{{.ImportPath}}|{{join .Imports " "}}|{{join .TestImports " "}} {{join .XTestImports " "}}' ./... > "$tmp/pkgs"
awk -F'|' -v mod="$(cat "$tmp/mod")" -v changed="$tmp/changed" -v rerun="$tmp/rerun" '
  function touches(list,   im, n, j) {
    n = split(list, im, " ")
    for (j = 1; j <= n; j++) if (im[j] in hit) return 1
    return 0
  }
  BEGIN {
    while ((getline d < changed) > 0) hit[mod "/" d] = 1
    while ((getline d < rerun) > 0) again[mod "/" d] = 1
  }
  { pkg[NR] = $1; imports[NR] = $2; tests[NR] = $3 }
  END {
    do {
      more = 0
      for (i = 1; i <= NR; i++) if (!(pkg[i] in hit) && touches(imports[i])) { hit[pkg[i]] = 1; more = 1 }
    } while (more)
    for (i = 1; i <= NR; i++) if (pkg[i] in hit || pkg[i] in again || touches(tests[i])) print pkg[i]
  }' "$tmp/pkgs"
