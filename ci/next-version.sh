#!/bin/bash
# Wyznacza numer nowej wersji (vMAJOR.MINOR.PATCH) na podstawie ostatniego tagu w repozytorium.
#   - domyslnie zwieksza PATCH (v3.0.0 -> v3.0.1),
#   - "#minor" w tresci commita zwieksza MINOR, "#major" zwieksza MAJOR.
# Pierwsza automatyczna wersja to v3.0.0, bo v1 i v2 wdrazalismy recznie (laboratorium 6).
#
# Uzycie: ./ci/next-version.sh "<tresc commita>"   -> wypisuje np. v3.0.1
set -euo pipefail

MSG=${1:-}
LAST=$(git tag --list 'v*.*.*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || true)

if [ -z "$LAST" ]; then
  echo "v3.0.0"
  exit 0
fi

IFS=. read -r MAJOR MINOR PATCH <<<"${LAST#v}"
if grep -q '#major' <<<"$MSG"; then
  MAJOR=$((MAJOR + 1)); MINOR=0; PATCH=0
elif grep -q '#minor' <<<"$MSG"; then
  MINOR=$((MINOR + 1)); PATCH=0
else
  PATCH=$((PATCH + 1))
fi
echo "v$MAJOR.$MINOR.$PATCH"
