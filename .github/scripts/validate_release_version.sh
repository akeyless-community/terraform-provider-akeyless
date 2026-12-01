#!/bin/bash

dir_path="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
source "${dir_path}/common.sh"

# Changes to these files end up in the released provider or in the Terraform Registry docs
# (which are published from release tags), so they require a version bump.
RELEASE_FILES_REGEX='(\.go|^go\.mod|^go\.sum|^\.goreleaser\.yml)$|^docs/'
NON_RELEASE_FILES_REGEX='_test\.go$'

[[ -z "${BASE_SHA}" ]] && die "BASE_SHA is not set"

version=$(parse_version < "${GITHUB_WORKSPACE}/version")

[[ -z "$version" ]] && die "Failed to retrieve version. Please check if the version is correct and follows semantic versioning"

validate_semver "$version"

base_version=$(git show "${BASE_SHA}:version" | parse_version)

if [[ "$version" != "$base_version" ]]; then
  tag_exists "$version"
  echo "Version changed from ${base_version} to ${version}, a release will be created on merge"
  exit 0
fi

changed_files=$(git diff --name-only "${BASE_SHA}...HEAD") || die "Failed to list changed files against ${BASE_SHA}"

release_files=$(echo "$changed_files" | grep -E "$RELEASE_FILES_REGEX" | grep -vE "$NON_RELEASE_FILES_REGEX")
if [[ -n "$release_files" ]]; then
  echo "The following files affect the released provider:"
  echo "$release_files"
  die "Version ${version} was not changed. Please bump the version in the version file"
fi

echo "Version unchanged and no files affecting the released provider were changed, no release will be created"
