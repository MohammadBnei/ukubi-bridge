#!/bin/sh
# Tests dev/affected.sh on throwaway commits of this repo's HEAD. Run: sh dev/affected_test.sh
set -eu
here=$(pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone -q "$here" "$tmp/r"
cp dev/affected.sh "$tmp/affected.sh"
cd "$tmp/r"
git config user.name t; git config user.email t@example.com
start=$(git rev-parse HEAD)
mod=$(go list -m)
fail=0
check() { # name want(file), packages short and space separated
  git add -A; git commit -qm "$1"
  got=$(sh "$tmp/affected.sh" "$start" | sed "s#^$mod/##" | tr '\n' ' ' | sed 's/ $//')
  if [ "$got" = "$2" ]; then echo "ok   $1"; else echo "FAIL $1: got '$got', want '$2'"; fail=1; fi
  start=$(git rev-parse HEAD)
}
every=$(go list ./... | sed "s#^$mod/##" | tr '\n' ' ' | sed 's/ $//')
echo x >> CLAUDE.md;                                  check "a doc no test names" ""
echo >> README.md;                                    check "the README" "cmd/bridge"
echo '# x' >> helm/values.yaml;                       check "the helm values" "cmd/bridge internal/auth internal/bus"
echo '// x' >> internal/auth/auth.go;                 check "a library: its importers and the repo walkers" "cmd/bridge internal/auth internal/bus internal/contract"
echo '// x' >> cmd/kwatch/main.go;                    check "kwatch" "cmd/bridge cmd/kwatch internal/contract"
echo >> internal/forgejo/testdata/pull_request_opened.json; check "testdata" "cmd/bridge internal/forgejo"
echo 'package metrics' > internal/metrics/é_test.go; check "a non-ASCII name" "cmd/bridge internal/alert internal/bus internal/contract internal/forgejo internal/ingest internal/metrics internal/store"
echo >> go.sum;                                       check "the modules" "$every"
start=nope
echo x >> CLAUDE.md;                                  check "a base git cannot find" "$every"
exit $fail
