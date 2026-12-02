#!/bin/bash
# Wdraza nowa wersje aplikacji bez przerwy w dzialaniu.
# Uzycie (z katalogu glownego repozytorium):  ./infra/scripts/deploy.sh v3
#
# Skrot do: ./infra/scripts/srodowisko.sh wdroz <tag>
# (to samo robi przycisk w GitHub Actions: akcja "wdroz").
set -euo pipefail
exec "$(dirname "$0")/srodowisko.sh" wdroz "${1:?Podaj tag obrazu, np. v3}"
