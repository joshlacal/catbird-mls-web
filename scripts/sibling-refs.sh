#!/usr/bin/env bash
# Print the sibling commits a CI job checks out, as NAME_REF=<sha> lines for $GITHUB_ENV.
#
#   sibling-refs.sh [pinned]   the commits in tests/fixtures/chat-artifact-provenance.json ("wasmPackage")
#   sibling-refs.sh heads      each sibling's current `main` on GitHub
#
# tests/fixtures/chat-artifact-provenance.json is the only place the pinned
# sibling commits are written down. The workflows load them through this script
# and carry no copy of their own.
#
# Either mode also writes a table comparing the pins with `main` to
# $GITHUB_STEP_SUMMARY (standard error outside GitHub Actions). In `pinned` mode
# that comparison is best effort: a failed lookup never fails the job. Set
# SIBLING_REFS_OFFLINE=1 to skip network lookups (e.g., during offline tests).
set -euo pipefail

mode=${1:-pinned}
case "$mode" in pinned | heads) ;; *)
  echo "usage: sibling-refs.sh [pinned|heads]" >&2
  exit 2
  ;;
esac

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
manifest="$root/tests/fixtures/chat-artifact-provenance.json"
summary=${GITHUB_STEP_SUMMARY:-/dev/stderr}

variable() {
  case "$1" in
    Petrel) echo PETREL_REF ;;
    PetrelCatbird) echo PETREL_CATBIRD_REF ;;
    catbird-mls) echo CATBIRD_MLS_REF ;;
    catbird-atproto) echo CATBIRD_ATPROTO_REF ;;
    labyrinth) echo LABYRINTH_REF ;;
    *)
      echo "no workflow variable for sibling $1" >&2
      return 1
      ;;
  esac
}

json_revision() {
  local key=$1
  sed -n '/"wasmPackage"/,$p' "$manifest" |
    sed -nE "s/^ *\"$key\": *\"([0-9a-f]{40})\",?$/\1/p" |
    head -n 1
}

top_core=$(sed -n '1,/"wasmPackage"/p' "$manifest" |
  sed -nE 's/^ *"coreRevision": *"([0-9a-f]{40})",?$/\1/p' |
  head -n 1)
pkg_core=$(json_revision coreRevision)
if [ -z "$top_core" ] || [ "$top_core" != "$pkg_core" ]; then
  echo "coreRevision mismatch in $manifest (top=$top_core wasmPackage=$pkg_core)" >&2
  exit 1
fi

main_head() {
  git ls-remote "https://github.com/joshlacal/$1.git" refs/heads/main | cut -f1
}

# Commits on main that the pin does not have. Empty when GitHub does not answer.
commits_behind() {
  local url="https://api.github.com/repos/joshlacal/$1/compare/$2...$3"
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    curl -fsS --max-time 20 -H "Authorization: Bearer $GITHUB_TOKEN" "$url" 2>/dev/null
  else
    curl -fsS --max-time 20 "$url" 2>/dev/null
  fi |
    sed -nE 's/^ *"ahead_by": *([0-9]+),?$/\1/p' | head -n 1
}

pins=$(cat <<EOF
catbird-mls $(json_revision coreRevision)
catbird-atproto $(json_revision catbirdAtprotoRevision)
labyrinth $(json_revision labyrinthRevision)
Petrel $(json_revision petrelRevision)
PetrelCatbird $(json_revision petrelCatbirdRevision)
EOF
)

{
  echo "### Sibling commits ($mode)"
  echo
  echo "| Repository | Pinned in tests/fixtures/chat-artifact-provenance.json | main today | Commits behind main |"
  echo "|---|---|---|---|"
} >>"$summary"

while read -r name pinned; do
  if [[ ! "$pinned" =~ ^[0-9a-f]{40}$ ]]; then
    echo "missing or invalid 40-char revision for $name in $manifest" >&2
    exit 1
  fi
  var=$(variable "$name")
  head=""
  if [ "${SIBLING_REFS_OFFLINE:-0}" != "1" ]; then
    if [ "$mode" = heads ]; then
      head=$(main_head "$name")
      test -n "$head"
    else
      head=$(main_head "$name" 2>/dev/null || true)
    fi
  elif [ "$mode" = heads ]; then
    echo "heads mode requires network access (SIBLING_REFS_OFFLINE=1)" >&2
    exit 1
  fi
  behind=""
  if [ -n "$head" ]; then
    if [ "$head" = "$pinned" ]; then
      behind=0
    else
      behind=$(commits_behind "$name" "$pinned" "$head" || true)
    fi
  fi
  echo "| $name | \`${pinned:0:12}\` | \`${head:0:12}\` | ${behind:-unknown} |" >>"$summary"
  if [ "$mode" = heads ]; then echo "$var=$head"; else echo "$var=$pinned"; fi
done <<<"$pins"
