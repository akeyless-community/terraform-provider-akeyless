#!/usr/bin/env bash
# Syncs the provider to a version of the Akeyless Go SDK: code, go.mod, version and docs.
# Usage: scripts/sync-sdk.sh [version]    (default: latest)
# The description for the pull request is written to $SYNC_REPORT (default: sync-report.md).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

module=github.com/akeylesslabs/akeyless-go/v5
report=${SYNC_REPORT:-sync-report.md}

from=$(go list -m -f '{{.Version}}' "$module")
to=$(go list -m -f '{{.Version}}' "$module@${1:-latest}")
if [[ "$from" == "$to" ]]; then
  echo "The provider already uses $to"
  exit 0
fi
echo "Syncing from $from to $to"

sdk_dir() { go mod download -json "$module@$1" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)".*/\1/p'; }
from_dir=$(sdk_dir "$from")
to_dir=$(sdk_dir "$to")

# The docs generator also rewrites pages that this sync does not touch. Generate the docs before and
# after, and apply only the difference between the two.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R docs "$work/committed"
go generate ./...
mv docs "$work/before"
cp -R "$work/committed" docs

go run ./tools/sdksync -from "$from_dir" -to "$to_dir" -write -report "$report"
go get "$module@$to"
go mod tidy
go build ./...
go vet ./akeyless/...

# A sync adds fields, so it is a new minor version.
version=$(sed -n 's/^v\([0-9]*\)\.\([0-9]*\)\.[0-9]*$/\1 \2/p' version)
read -r major minor <<<"$version"
sed "s/^v[0-9]*\.[0-9]*\.[0-9]*$/v${major}.$((minor + 1)).0/" version >version.tmp && mv version.tmp version

go generate ./...
mv docs "$work/after"
cp -R "$work/committed" docs
(cd "$work/after" && find . -type f) | while read -r page; do
  if [[ ! -f "$work/before/$page" ]]; then
    mkdir -p "$(dirname "docs/$page")"
    cp "$work/after/$page" "docs/$page"
  elif ! cmp -s "$work/before/$page" "$work/after/$page"; then
    git merge-file "docs/$page" "$work/before/$page" "$work/after/$page"
  fi
done
echo "Done. Review the changes and $report"
