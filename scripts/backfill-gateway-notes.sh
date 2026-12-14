#!/usr/bin/env bash
# Adds the Gateway line from gateway-note.mjs to the top of every published release that lacks one.
# Only prints what it would do unless DRY_RUN=false. Needs GH_TOKEN (contents: write) and the git tags.
set -euo pipefail

dry_run=${DRY_RUN:-true}

gh release list --exclude-drafts --limit 1000 --json tagName --jq '.[].tagName' | while read -r tag; do
  body=$(gh release view "$tag" --json body --jq .body </dev/null)
  if grep -q '^\*\*Gateway:\*\*' <<<"$body"; then
    echo "$tag: already has a Gateway line"
    continue
  fi
  line=$(env -u GH_TOKEN -u GITHUB_TOKEN node scripts/gateway-note.mjs "$tag" 2>/dev/null || true)
  if [ -z "$line" ]; then
    echo "$tag: no Gateway found, left as is"
    continue
  fi
  if [ "$dry_run" != false ]; then
    echo "$tag: would add: $line"
    continue
  fi
  printf '%s\n\n%s\n' "$line" "$body" | gh release edit "$tag" --notes-file -
  echo "$tag: added: $line"
done
