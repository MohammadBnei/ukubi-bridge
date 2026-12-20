#!/bin/sh
# The Go ratchet (dev/ratchet/main.go): under a limit code is free to change; over it, a function or a package average
# may not grow, and a new function may not start over it. Limits: cognitive 20, cyclomatic 15, 50 statements, package
# average cognitive 8.
# Usage: sh dev/ratchet.sh [base ref, default origin/main]
set -eu
base=$(git merge-base "${1:-origin/main}" HEAD)
tmp=$(mktemp -d)
trap 'git worktree remove --force "$tmp/base" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
git worktree add --detach -q "$tmp/base" "$base"
here=$(pwd)
(cd dev/ratchet && GOWORK=off go vet ./... && GOWORK=off go test -count=1 ./... && GOWORK=off go build -o "$tmp/ratchet" .)
"$tmp/ratchet" "$tmp/base" "$here"
