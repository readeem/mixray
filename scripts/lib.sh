#!/usr/bin/env bash
set -euo pipefail

root_module_path() {
  go mod edit -json | jq -er .Module.Path
}

validate_rel_path() {
  local p=$1
  if [[ -z $p || $p == /* ]]; then
    printf 'Invalid relative path: %s\n' "$p" >&2
    return 1
  fi
  local IFS=/ part
  local -a parts
  read -r -a parts <<<"$p"
  for part in "${parts[@]}"; do
    if [[ $part == .. ]]; then
      printf 'Path traversal not allowed: %s\n' "$p" >&2
      return 1
    fi
  done
}

normalize_dest_prefix() {
  local p=$1
  p=${p#./}
  p=${p%/}
  if [[ -z $p || $p == . ]]; then
    printf '\n'
    return 0
  fi
  validate_rel_path "$p"
  printf '%s\n' "$p"
}

check_no_symlink_in_path() {
  local p=$1 cur="" IFS=/ part
  local -a parts
  read -r -a parts <<<"$p"
  for part in "${parts[@]}"; do
    [[ -n $part ]] || continue
    cur=${cur:+$cur/}$part
    if [[ -L $cur ]]; then
      printf 'Refusing to traverse symlink path: %s\n' "$cur" >&2
      return 1
    fi
  done
}

prepare_snapshot() {
  local module=$1 version=$2 want_sum=$3 want_gomod_sum=$4 dest=$5 target_module=$6
  shift 6
  local excludes=("$@")
  local meta got_version got_sum got_gomod_sum src entry name pattern glob file

  meta=$(go mod download -json "$module@$version")
  got_version=$(jq -er .Version <<<"$meta")
  got_sum=$(jq -er .Sum <<<"$meta")
  got_gomod_sum=$(jq -er .GoModSum <<<"$meta")
  src=$(jq -er .Dir <<<"$meta")

  if [[ -n $want_sum && $got_sum != "$want_sum" ]]; then
    printf 'Sum mismatch for %s@%s: want %s, got %s\n' "$module" "$version" "$want_sum" "$got_sum" >&2
    return 1
  fi
  if [[ -n $want_gomod_sum && $got_gomod_sum != "$want_gomod_sum" ]]; then
    printf 'GoModSum mismatch for %s@%s: want %s, got %s\n' "$module" "$version" "$want_gomod_sum" "$got_gomod_sum" >&2
    return 1
  fi

  mkdir -p "$dest"
  shopt -s dotglob nullglob
  for entry in "$src"/*; do
    name=$(basename "$entry")
    case "$name" in
      .git|.github|go.mod|go.sum) continue ;;
    esac
    cp -R -- "$entry" "$dest/$name"
    chmod -R u+w -- "$dest/$name"
  done
  shopt -u dotglob nullglob

  for pattern in "${excludes[@]}"; do
    [[ -n $pattern ]] || continue
    if [[ $pattern == \*\*/* ]]; then
      glob=${pattern#\*\*/}
      if [[ -z $glob || $glob == */* ]]; then
        printf 'Invalid recursive exclude pattern: %s\n' "$pattern" >&2
        return 1
      fi
      find "$dest" -name "$glob" -delete
    else
      validate_rel_path "$pattern"
      rm -rf -- "${dest:?}/${pattern:?}"
    fi
  done

  while IFS= read -r -d '' file; do
    sed -i \
      -e "s|\"$module|\"$target_module|g" \
      -e "s|//go:linkname \([^ ]*\) $module/|//go:linkname \1 $target_module/|g" \
      "$file"
  done < <(find "$dest" -name '*.go' -type f -print0)

  printf '%s\t%s\t%s\t%s\n' "$got_version" "$got_sum" "$got_gomod_sum" "$src"
}

github_api_get() {
  local endpoint=$1 allow_404=${2:-false}
  local token=${GH_TOKEN:-} response http_code body
  if [[ -z $token ]] && command -v gh >/dev/null 2>&1; then
    token=$(gh auth token 2>/dev/null || true)
  fi

  local curl_args=(-sS -H "Accept: application/vnd.github+json" -w $'\n%{http_code}')
  if [[ -n $token ]]; then
    response=$(printf 'header = "Authorization: Bearer %s"\n' "$token" | curl "${curl_args[@]}" -K - "https://api.github.com/$endpoint")
  else
    response=$(curl "${curl_args[@]}" "https://api.github.com/$endpoint")
  fi

  http_code=${response##*$'\n'}
  body=${response%$'\n'*}

  if [[ $http_code =~ ^2[0-9][0-9]$ ]]; then
    printf '%s\n' "$body"
    return 0
  fi
  if [[ $allow_404 == true && $http_code == 404 ]]; then
    return 0
  fi
  printf 'GitHub API request failed (%s) for %s\n' "$http_code" "$endpoint" >&2
  return 1
}

resolve_tag_sha() {
  local repo=$1 tag=$2 lines peeled direct
  lines=$(git ls-remote "https://github.com/$repo.git" "refs/tags/$tag^{}" "refs/tags/$tag")
  peeled=$(awk -v r="refs/tags/$tag^{}" '$2 == r { print $1; exit }' <<<"$lines")
  if [[ -n $peeled ]]; then
    printf '%s\n' "$peeled"
    return 0
  fi
  direct=$(awk -v r="refs/tags/$tag" '$2 == r { print $1; exit }' <<<"$lines")
  [[ -n $direct ]] || return 1
  printf '%s\n' "$direct"
}
