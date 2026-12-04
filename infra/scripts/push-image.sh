#!/bin/bash
# Buduje obraz aplikacji i wysyla go do Azure Container Registry.
# Uzycie (z katalogu glownego repozytorium):  ./infra/scripts/push-image.sh v1
#
# Zmienne opcjonalne:
#   SOURCE_IMAGE=bsiaw:ci  zamiast budowac, wysyla gotowy obraz (przetestowany w pipeline CI/CD)
#   COSIGN_SIGN=true       po wyslaniu podpisuje obraz cosignem i sprawdza podpis; dziala
#                          w GitHub Actions (podpis bez kluczy, tozsamoscia OIDC workflow)
#
# Na koncie studenckim "az acr build" (ACR Tasks) jest zablokowane, dlatego
# obraz budujemy lokalnie Dockerem.
set -euo pipefail

TAG=${1:?Podaj tag obrazu, np. v1}
ACR=$(terraform -chdir=infra/terraform output -raw acr_name)
SERVER="$ACR.azurecr.io"

az acr login --name "$ACR"
if [ -n "${SOURCE_IMAGE:-}" ]; then
  docker tag "$SOURCE_IMAGE" "$SERVER/bsiaw:$TAG"
else
  docker build --platform linux/amd64 -t "$SERVER/bsiaw:$TAG" .
fi
docker push "$SERVER/bsiaw:$TAG"
echo "Wyslano $SERVER/bsiaw:$TAG"

if [ "${COSIGN_SIGN:-false}" = true ] && [ "${GITHUB_ACTIONS:-}" = true ]; then
  # Podpisujemy skrot (digest), a nie tag, bo tag mozna przestawic na inny obraz.
  REF=$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$SERVER/bsiaw:$TAG" \
    | grep "^$SERVER/bsiaw@sha256:" | head -1)
  [ -n "$REF" ] || { echo "BLAD: brak skrotu obrazu po wyslaniu" >&2; exit 1; }
  echo "Podpisywanie $REF"
  cosign sign --yes "$REF"
  cosign verify "$REF" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp "^https://github.com/${GITHUB_REPOSITORY}/\.github/workflows/" \
    --output text >/dev/null
  echo "Podpis zweryfikowany: obraz pochodzi z workflow repozytorium $GITHUB_REPOSITORY"
fi
