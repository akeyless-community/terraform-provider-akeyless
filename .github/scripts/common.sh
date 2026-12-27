#!/bin/bash

NAT='0|[1-9][0-9]*'
ALPHANUM='[0-9]*[A-Za-z-][0-9A-Za-z-]*'
IDENT="$NAT|$ALPHANUM"
FIELD='[0-9A-Za-z-]+'
  
SEMVER_REGEX="\
^[vV]?\
($NAT)\\.($NAT)\\.($NAT)\
(\\-(${IDENT})(\\.(${IDENT}))*)?\
(\\+${FIELD}(\\.${FIELD})*)?$"

function die() {
  echo $*
  exit 1
}

function validate_semver {
  local version=$1
  
  echo "Validating semver for version $version"
  if [[ ! "$version" =~ $SEMVER_REGEX ]]; then
    die "not a valid semver version!"
  fi
}

# Files that are built into the provider. A change in one of them needs a new version.
PROVIDER_FILES=('*.go' go.mod go.sum ':(exclude)*_test.go' ':(exclude)akeyless/tests' ':(exclude)scripts')

# Returns 0 when the version is new and should be released, 1 when it is already released and the
# provider did not change since. Fails when the provider changed but the version did not.
function release_needed() {
  local version=$1
  local changed

  if ! git rev-parse -q --verify "refs/tags/${version}" >/dev/null; then
    echo "Version ${version} is new"
    return 0
  fi

  changed=$(git diff --name-only "refs/tags/${version}" HEAD -- "${PROVIDER_FILES[@]}") || die "Failed to compare with tag ${version}"
  if [[ -n "${changed}" ]]; then
    echo "${changed}"
    die "Version tag ${version} already exists and the provider files above changed since. Please set a new version in the version file"
  fi

  echo "Version ${version} is already released and the provider did not change since. No new version is needed"
  return 1
}
