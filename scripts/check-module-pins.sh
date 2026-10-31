#!/usr/bin/env bash
# Enforces that every environment consumes the module version recorded in
# modules/<name>/VERSION.
#
# Terraform has no `version` argument for local module sources, so the pin lives
# in a comment next to the source and this script makes the comment load-bearing
# instead of decorative. When the modules move to their own repository the same
# rule applies to the `?ref=` in the git source URL.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
for dir in modules/*/; do
  name=$(basename "$dir")
  if [ ! -f "$dir/VERSION" ]; then
    echo "pin check: missing $dir VERSION"
    fail=1
    continue
  fi
  version=$(tr -d '[:space:]' < "$dir/VERSION")
  if [ -z "$version" ]; then
    echo "pin check: $dir VERSION is empty"
    fail=1
    continue
  fi
  for env_main in live/*/main.tf; do
    if ! grep -q "# pinned: $name @ v$version" "$env_main"; then
      echo "pin check: $env_main does not pin $name @ v$version"
      fail=1
    fi
  done
done

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "pin check: all module pins match modules/*/VERSION"
