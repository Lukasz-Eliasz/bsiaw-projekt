#!/bin/bash
# Buduje obraz aplikacji i wysyla go do Azure Container Registry.
# Uzycie (z katalogu glownego repozytorium):  ./infra/scripts/push-image.sh v1
#
# Na koncie studenckim "az acr build" (ACR Tasks) jest zablokowane, dlatego
# obraz budujemy lokalnie Dockerem.
set -euo pipefail

TAG=${1:?Podaj tag obrazu, np. v1}
ACR=$(terraform -chdir=infra/terraform output -raw acr_name)
SERVER="$ACR.azurecr.io"

az acr login --name "$ACR"
docker build --platform linux/amd64 -t "$SERVER/bsiaw:$TAG" .
docker push "$SERVER/bsiaw:$TAG"
echo "Wyslano $SERVER/bsiaw:$TAG"
