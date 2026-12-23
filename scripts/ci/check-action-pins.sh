#!/usr/bin/env bash
# Fail if any GitHub Action is referenced by anything other than a full
# commit SHA with its version written beside it.
#
# A tag is a pointer its owner can move, and so can anybody who takes the
# owner's account. That is how LiteLLM was compromised in 2026: its CI ran a
# security scanner's action by tag, the tag was moved to code that read the
# runner's environment, and the PyPI publishing token in that environment
# went with it. A SHA cannot be moved. The "# vX.Y.Z" comment is required
# too, because a bare SHA cannot be reviewed — nobody can tell from forty hex
# characters whether a bump went forwards, backwards or sideways to a fork.
#
# Every workflow in this repository was already pinned when this was
# written. That was a habit, and this makes it a check.
#
# Usage: scripts/ci/check-action-pins.sh [--online] [file-or-directory]...
# With no paths it reads every workflow and composite action it can find
# from the repository root, in this repository's layout and the mirror's.
#
# --online also asks GitHub, through `gh`, whether each SHA is the commit
# its comment names. Offline, a well-formed SHA with the wrong comment
# passes, and that is not hypothetical: a setup-go pin in ci.yml said
# v6.0.0 while pointing at v5.6.0, and the tools release workflow was first
# drafted with a download-artifact SHA that belonged to no release at all. CI runs
# offline, to stay off the API's rate limit; run --online when adding or
# reviewing a bump.
set -euo pipefail

online=0
if [ "${1:-}" = "--online" ]; then
  online=1
  shift
fi

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

targets=("$@")
if [ "${#targets[@]}" -eq 0 ]; then
  for d in .github/workflows scripts/mirror-files/.github/workflows action; do
    [ -e "$d" ] && targets+=("$d")
  done
fi

files=()
for t in "${targets[@]}"; do
  if [ -d "$t" ]; then
    while IFS= read -r f; do files+=("$f"); done < <(find "$t" -type f \( -name '*.yml' -o -name '*.yaml' \) | sort)
  elif [ -f "$t" ]; then
    files+=("$t")
  else
    echo "check-action-pins: $t does not exist" >&2
    exit 2
  fi
done

# Reading nothing is not a pass. Pointed at the wrong directory this would
# otherwise report every action pinned, having looked at none.
if [ "${#files[@]}" -eq 0 ]; then
  echo "check-action-pins: found no workflow or action files to read" >&2
  exit 2
fi

bad=0
seen=0
re_uses='^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*([^[:space:]#]+)[[:space:]]*(#[[:space:]]*(.*))?$'
re_pinned='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[^@]*)?@[0-9a-f]{40}$'
re_docker='^docker://[^@]+@sha256:[0-9a-f]{64}$'
re_version='^v?[0-9]+(\.[0-9]+)*([-.+][0-9A-Za-z.-]+)?([[:space:]].*)?$'

for f in "${files[@]}"; do
  n=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    [[ "$line" =~ $re_uses ]] || continue
    ref="${BASH_REMATCH[2]}"
    comment="${BASH_REMATCH[4]:-}"
    ref="${ref%\"}"; ref="${ref#\"}"; ref="${ref%\'}"; ref="${ref#\'}"
    seen=$((seen + 1))
    case "$ref" in
      ./*) continue ;;  # an action in this repository, pinned by the checkout itself
    esac
    if [[ "$ref" =~ $re_docker ]]; then
      continue
    fi
    if ! [[ "$ref" =~ $re_pinned ]]; then
      echo "$f:$n: $ref is not pinned to a full commit SHA" >&2
      bad=$((bad + 1))
      continue
    fi
    if ! [[ "$comment" =~ $re_version ]]; then
      echo "$f:$n: $ref is pinned but carries no '# vX.Y.Z' comment saying which release that SHA is" >&2
      bad=$((bad + 1))
      continue
    fi
    if [ "$online" = 1 ]; then
      repo=$(printf '%s' "${ref%@*}" | cut -d/ -f1-2)
      sha="${ref##*@}"
      tag="${comment%% *}"
      if ! actual=$(gh api "repos/$repo/commits/$tag" --jq .sha 2>/dev/null); then
        echo "$f:$n: $repo has no tag or commit $tag to check $sha against" >&2
        bad=$((bad + 1))
      elif [ "$actual" != "$sha" ]; then
        echo "$f:$n: $repo@$sha says $tag, but $tag is $actual" >&2
        bad=$((bad + 1))
      fi
    fi
  done < "$f"
done

if [ "$bad" -gt 0 ]; then
  echo "check-action-pins: $bad reference(s) are not pinned. Resolve a tag with:" >&2
  echo "  gh api repos/OWNER/REPO/commits/TAG --jq .sha" >&2
  echo "and write it as  uses: OWNER/REPO@<sha> # TAG" >&2
  exit 1
fi
if [ "$online" = 1 ]; then
  echo "check-action-pins: $seen action reference(s) in ${#files[@]} file(s), every one pinned to the commit its comment names"
else
  echo "check-action-pins: $seen action reference(s) in ${#files[@]} file(s), every one pinned to a commit"
fi
