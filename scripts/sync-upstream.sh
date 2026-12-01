#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
export GOWORK=off

# shellcheck source=scripts/lib.sh
source "$root/scripts/lib.sh"

# Usage:
#   sync-upstream.sh [--allow-conflicts] [--conflicts-file PATH] [target] [version]
#   With no target, syncs every entry in upstream.json to its latest version.
allow_conflicts=false
conflicts_file=""

while (( $# > 0 )); do
  case "$1" in
    --allow-conflicts)
      allow_conflicts=true
      shift
      ;;
    --conflicts-file)
      [[ $# -ge 2 ]] || { printf 'missing value for --conflicts-file\n' >&2; exit 2; }
      conflicts_file=$2
      shift 2
      ;;
    --)
      shift
      break
      ;;
    -*)
      printf 'Unknown option: %s\n' "$1" >&2
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

if [[ ! -f upstream.json ]]; then
  printf 'upstream.json not found\n' >&2
  exit 0
fi

if (( $# == 0 )); then
  if [[ -n $conflicts_file ]]; then
    : > "$conflicts_file"
  fi
  mapfile -t all_targets < <(jq -r 'keys[]' upstream.json)
  rc=0
  for t in "${all_targets[@]}"; do
    child_args=()
    [[ $allow_conflicts == true ]] && child_args+=(--allow-conflicts)
    [[ -n $conflicts_file ]] && child_args+=(--conflicts-file "$conflicts_file")
    _SYNC_UPSTREAM_CHILD=1 "$0" "${child_args[@]}" "$t" || rc=$?
  done
  exit "$rc"
elif (( $# > 2 )); then
  printf 'usage: %s [--allow-conflicts] [--conflicts-file PATH] [target] [version]\n' "$0" >&2
  exit 2
fi

name=$1
target_version=${2:-}

if [[ -n $conflicts_file && -z ${_SYNC_UPSTREAM_CHILD:-} ]]; then
  : > "$conflicts_file"
fi

root_module=$(root_module_path)
local_label=$(basename "$root")

resolve_module_version() {
  local mod=$1 rep=$2 raw=$3 meta ver sha
  if meta=$(go mod download -json "$mod@$raw" 2>/dev/null); then
    ver=$(jq -r 'if .Error then empty else .Version // empty end' <<<"$meta")
    if [[ -n $ver ]]; then
      printf '%s\n' "$ver"
      return 0
    fi
  fi
  if sha=$(resolve_tag_sha "$rep" "$raw" 2>/dev/null); then
    meta=$(go mod download -json "$mod@$sha")
    jq -er .Version <<<"$meta"
    return 0
  fi
  printf 'Could not resolve Go module version for %s@%s (%s)\n' "$mod" "$raw" "$rep" >&2
  return 1
}

has_non_dir_ancestor() {
  local p=$1 cur="" IFS=/ part
  local -a parts
  read -r -a parts <<<"$(dirname "$p")"
  for part in "${parts[@]}"; do
    [[ -n $part && $part != . ]] || continue
    cur=${cur:+$cur/}$part
    if [[ -L $cur || ( -e $cur && ! -d $cur ) ]]; then
      return 0
    fi
  done
  return 1
}

prune_empty_dirs() {
  local dir=$1 stop=$2
  while [[ $dir != . && $dir != / && $dir != "$stop" ]]; do
    rmdir -- "$dir" 2>/dev/null || break
    dir=$(dirname "$dir")
  done
}

jq -e --arg n "$name" '.[$n] != null' upstream.json >/dev/null || {
  printf 'Unknown upstream target: %s\n' "$name" >&2
  exit 2
}

raw_path=$(jq -er --arg n "$name" '.[$n].path' upstream.json)
dest_prefix=$(normalize_dest_prefix "$raw_path")
if [[ -z $dest_prefix ]]; then
  target_module="$root_module"
else
  check_no_symlink_in_path "$dest_prefix"
  target_module="$root_module/$dest_prefix"
fi

module=$(jq -er --arg n "$name" '.[$n].module' upstream.json)
repo=$(jq -er --arg n "$name" '.[$n].repo' upstream.json)
current_version=$(jq -er --arg n "$name" '.[$n].version' upstream.json)
current_sum=$(jq -er --arg n "$name" '.[$n].sum' upstream.json)
current_gomod_sum=$(jq -er --arg n "$name" '.[$n].gomod_sum' upstream.json)
mapfile -t excludes < <(jq -r --arg n "$name" '.[$n].exclude // [] | .[]' upstream.json)

if [[ -z $target_version ]]; then
  release_json=$(github_api_get "repos/$repo/releases/latest" true)
  raw_version=""
  if [[ -n $release_json ]]; then
    raw_version=$(jq -r '.tag_name // empty' <<<"$release_json")
  else
    raw_version=$(git ls-remote "https://github.com/$repo.git" HEAD | awk '{print $1; exit}')
  fi
  [[ -n $raw_version ]] || { printf 'Could not discover latest version for %s\n' "$repo" >&2; exit 1; }
  target_version=$(resolve_module_version "$module" "$repo" "$raw_version")
else
  target_version=$(resolve_module_version "$module" "$repo" "$target_version")
fi

if [[ $target_version == "$current_version" ]]; then
  printf 'Already at %s@%s\n' "$module" "$current_version" >&2
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

prepare_snapshot "$module" "$current_version" "$current_sum" "$current_gomod_sum" "$work/base" "$target_module" "${excludes[@]}" >/dev/null
IFS=$'\t' read -r next_version next_sum next_gomod_sum next_src < <(
  prepare_snapshot "$module" "$target_version" "" "" "$work/next" "$target_module" "${excludes[@]}"
)
target_version=$next_version

mapfile -t files < <(
  {
    (cd "$work/base" && find . -type f | sed 's|^\./||')
    (cd "$work/next" && find . -type f | sed 's|^\./||')
  } | sort -u
)

conflicts=()

# Pass 1: deletions first so directory-to-file replacements clear empty directories cleanly.
for rel in "${files[@]}"; do
  [[ -f $work/base/$rel && ! -f $work/next/$rel ]] || continue
  local_path="$rel"
  [[ -n $dest_prefix ]] && local_path="$dest_prefix/$rel"
  if [[ ! -e $local_path && ! -L $local_path ]]; then
    continue
  fi
  if [[ -L $local_path || ! -f $local_path ]]; then
    printf 'Path type conflict on deleted file: %s\n' "$local_path" >&2
    conflicts+=("$local_path")
    continue
  fi
  if cmp -s "$local_path" "$work/base/$rel"; then
    rm -- "$local_path"
    prune_empty_dirs "$(dirname "$local_path")" "${dest_prefix:-.}"
  else
    printf 'Upstream deleted locally modified file: %s\n' "$local_path" >&2
    conflicts+=("$local_path")
  fi
done

# Pass 2: modifications.
for rel in "${files[@]}"; do
  [[ -f $work/base/$rel && -f $work/next/$rel ]] || continue
  if cmp -s "$work/base/$rel" "$work/next/$rel"; then
    continue
  fi
  local_path="$rel"
  [[ -n $dest_prefix ]] && local_path="$dest_prefix/$rel"
  if ! check_no_symlink_in_path "$local_path" 2>/dev/null || [[ -d $local_path ]]; then
    printf 'Path type conflict on modified file: %s\n' "$local_path" >&2
    conflicts+=("$local_path")
    continue
  fi
  if [[ ! -f $local_path ]]; then
    printf 'Upstream modified locally deleted file: %s\n' "$local_path" >&2
    conflicts+=("$local_path")
    continue
  fi
  if cmp -s "$local_path" "$work/base/$rel"; then
    cp -p -- "$work/next/$rel" "$local_path"
  elif ! git merge-file -L "$local_label" -L "upstream/$current_version" -L "upstream/$target_version" \
    "$local_path" "$work/base/$rel" "$work/next/$rel"; then
    conflicts+=("$local_path")
  fi
done

# Pass 3: additions.
for rel in "${files[@]}"; do
  [[ ! -f $work/base/$rel && -f $work/next/$rel ]] || continue
  local_path="$rel"
  [[ -n $dest_prefix ]] && local_path="$dest_prefix/$rel"
  if has_non_dir_ancestor "$local_path" || [[ -d $local_path || -L $local_path ]]; then
    printf 'Path type conflict on added file: %s\n' "$local_path" >&2
    conflicts+=("$local_path")
    continue
  fi
  mkdir -p -- "$(dirname "$local_path")"
  if [[ -f $local_path ]]; then
    if cmp -s "$local_path" "$work/next/$rel"; then
      continue
    fi
    if ! git merge-file -L "$local_label" -L "empty" -L "upstream/$target_version" \
      "$local_path" /dev/null "$work/next/$rel"; then
      conflicts+=("$local_path")
    fi
  else
    cp -p -- "$work/next/$rel" "$local_path"
  fi
done

# Merge upstream go.mod requirements without downgrading local versions.
declare -A local_deps=()
while IFS=$'\t' read -r p v; do
  [[ -n $p ]] && local_deps["$p"]=$v
done < <(go mod edit -json | jq -r '.Require // [] | .[] | "\(.Path)\t\(.Version)"')

declare -A tracked_modules=()
while IFS= read -r p; do
  [[ -n $p ]] && tracked_modules["$p"]=1
done < <(jq -r '.[].module' upstream.json)

upgrades=()
while IFS=$'\t' read -r p v; do
  [[ -n $p ]] || continue
  [[ -n ${tracked_modules[$p]:-} ]] && continue
  cur=${local_deps[$p]:-}
  if [[ -z $cur ]]; then
    upgrades+=("$p@$v")
  elif [[ $cur != "$v" ]] && [[ $(printf '%s\n%s\n' "$cur" "$v" | sort -V | tail -n1) == "$v" ]]; then
    upgrades+=("$p@$v")
  fi
done < <(go mod edit -json "$next_src/go.mod" | jq -r '.Require // [] | .[] | "\(.Path)\t\(.Version)"')

if (( ${#upgrades[@]} )); then
  if (( ${#conflicts[@]} )); then
    go get "${upgrades[@]}" || true
  else
    go get "${upgrades[@]}"
  fi
fi
if (( ${#conflicts[@]} )); then
  go mod tidy || true
else
  go mod tidy
fi

jq --arg n "$name" --arg v "$target_version" --arg s "$next_sum" --arg g "$next_gomod_sum" \
  '.[$n].version = $v | .[$n].sum = $s | .[$n].gomod_sum = $g' \
  upstream.json > upstream.json.tmp
mv upstream.json.tmp upstream.json

if [[ -n $conflicts_file ]] && (( ${#conflicts[@]} )); then
  printf '%s\n' "${conflicts[@]}" >> "$conflicts_file"
fi

if (( ${#conflicts[@]} )); then
  printf 'Sync %s %s -> %s completed with conflicts in:\n' "$name" "$current_version" "$target_version" >&2
  printf '  %s\n' "${conflicts[@]}" >&2
  if [[ $allow_conflicts != true ]]; then
    exit 1
  fi
fi

printf 'Synced %s (%s): %s -> %s\n' "$name" "$module" "$current_version" "$target_version" >&2
