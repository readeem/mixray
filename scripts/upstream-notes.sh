#!/usr/bin/env bash
set -euo pipefail

if (( $# < 3 || $# > 4 )); then
  printf 'usage: %s <owner/repo> <before-version> <after-version> [module-path]\n' "$0" >&2
  exit 2
fi

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/lib.sh
source "$script_dir/lib.sh"

repo=$1
before=$2
after=$3
module=${4:-}

# Derive optional subdirectory tag prefix from a Go module path (e.g. github.com/o/r/sub -> sub/).
tag_prefix=""
if [[ -n $module ]]; then
  repo_lower=$(tr '[:upper:]' '[:lower:]' <<<"$repo")
  mod_lower=$(tr '[:upper:]' '[:lower:]' <<<"$module")
  if [[ $mod_lower == "github.com/$repo_lower/"* ]]; then
    sub=${module#github.com/*/}
    sub=${sub#*/}
    # Strip Go major version suffix (v2, v3, ...) when it is the final segment.
    sub=$(sed -E 's|(^|/)v[0-9]+$||' <<<"$sub")
    [[ -n $sub ]] && tag_prefix="${sub}/"
  fi
fi

version_to_ref() {
  local ver=$1
  ver=${ver%+incompatible}
  if [[ $ver =~ [-\.][0-9]{14}-([0-9a-f]{12})$ ]]; then
    printf '%s\n' "${BASH_REMATCH[1]}"
  else
    printf '%s%s\n' "$tag_prefix" "$ver"
  fi
}

is_pseudo_version() {
  local ver=${1%+incompatible}
  [[ $ver =~ [-\.][0-9]{14}-([0-9a-f]{12})$ ]]
}

before_ref=$(version_to_ref "$before")
after_ref=$(version_to_ref "$after")

before_tag=$before_ref
after_tag=$after_ref
if is_pseudo_version "$before" || is_pseudo_version "$after"; then
  tags_table=$(git ls-remote --tags "https://github.com/$repo.git" 2>/dev/null || true)
  find_tag_for_sha() {
    local sha=$1
    awk -v s="$sha" '
      index($1, s) == 1 {
        ref = $2
        sub(/^refs\/tags\//, "", ref)
        if (sub(/\^\{\}$/, "", ref)) {
          peeled = ref
        } else if (!direct) {
          direct = ref
        }
      }
      END {
        if (peeled) print peeled
        else if (direct) print direct
      }
    ' <<<"$tags_table"
  }
  if is_pseudo_version "$before"; then
    mapped=$(find_tag_for_sha "$before_ref")
    [[ -n $mapped ]] && before_tag=$mapped
  fi
  if is_pseudo_version "$after"; then
    mapped=$(find_tag_for_sha "$after_ref")
    [[ -n $mapped ]] && after_tag=$mapped
  fi
fi

releases_json=$(github_api_get "repos/$repo/releases?per_page=30" true || true)
[[ -n $releases_json ]] || releases_json='[]'

notes=$(jq -r --arg before "$before_tag" --arg after "$after_tag" '
  [ .[] | select(.draft == false and .prerelease == false) ] as $rels
  | ($rels | map(.tag_name) | index($after)) as $start
  | if $start == null then ""
    else
      ($rels[$start:] | map(.tag_name) | index($before)) as $stop
      | (if $stop == null then $rels[$start:$start+1] else $rels[$start:$start+$stop] end)[:10]
      | map(
          "### [\(.tag_name)](\(.html_url))\n\n" +
          ((.body // "") | gsub("\r\n"; "\n") | sub("^\\s+"; "") | sub("\\s+$"; ""))
        )
      | join("\n\n---\n\n")
    end
' <<<"$releases_json")

if [[ -n $notes ]]; then
  printf '## Upstream Release Notes\n\n%s\n\n' "$notes"
else
  compare_json=$(github_api_get "repos/$repo/compare/${before_ref}...${after_ref}" true || true)
  commits=""
  if [[ -n $compare_json ]]; then
    commits=$(jq -r '
      (.commits // [])[:50]
      | map("- [`\(.sha[:7])`](\(.html_url)) \((.commit.message // "") | split("\n")[0])")
      | join("\n")
    ' <<<"$compare_json")
  fi
  if [[ -n $commits ]]; then
    printf '## Upstream Commits\n\n%s\n\n' "$commits"
  fi
fi

printf '**Full Changelog:** https://github.com/%s/compare/%s...%s\n' "$repo" "$before_ref" "$after_ref"
