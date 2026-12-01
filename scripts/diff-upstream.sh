#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
export GOWORK=off

# shellcheck source=scripts/lib.sh
source "$root/scripts/lib.sh"

[[ -f upstream.json ]] || exit 0

root_module=$(root_module_path)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

rc=0

while IFS= read -r name; do
  [[ -n $name ]] || continue
  module=$(jq -er --arg n "$name" '.[$n].module' upstream.json)
  version=$(jq -er --arg n "$name" '.[$n].version' upstream.json)
  sum=$(jq -er --arg n "$name" '.[$n].sum' upstream.json)
  gomod_sum=$(jq -er --arg n "$name" '.[$n].gomod_sum' upstream.json)
  raw_path=$(jq -er --arg n "$name" '.[$n].path' upstream.json)
  mapfile -t excludes < <(jq -r --arg n "$name" '.[$n].exclude // [] | .[]' upstream.json)

  dest_prefix=$(normalize_dest_prefix "$raw_path")
  if [[ -z $dest_prefix ]]; then
    target_module="$root_module"
  else
    target_module="$root_module/$dest_prefix"
  fi

  base="$work/$name"
  prepare_snapshot "$module" "$version" "$sum" "$gomod_sum" "$base" "$target_module" "${excludes[@]}" >/dev/null

  while IFS= read -r rel; do
    local_path="$rel"
    [[ -n $dest_prefix ]] && local_path="$dest_prefix/$rel"
    if [[ ! -f $local_path ]]; then
      printf 'deleted: %s\n' "$local_path"
      rc=1
    elif ! cmp -s "$base/$rel" "$local_path"; then
      git diff --no-index -- "$base/$rel" "$local_path" || true
      rc=1
    fi
  done < <(cd "$base" && find . -type f | sed 's|^\./||' | sort)
done < <(jq -r 'keys_unsorted[]' upstream.json)

exit "$rc"
