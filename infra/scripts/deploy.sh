#!/bin/bash
# Wdraza nowa wersje aplikacji bez przerwy w dzialaniu.
# Uzycie (z katalogu glownego repozytorium):  ./infra/scripts/deploy.sh v2
#
#  1. buduje i wysyla obraz do ACR,
#  2. zapisuje tag w release.auto.tfvars i uruchamia terraform apply:
#     zadanie migracji (ACI) wykonuje migracje bazy, nowe maszyny dostana nowy obraz,
#  3. po kolei na kazdej dzialajacej maszynie podmienia obraz i restartuje kontener.
#     Load Balancer kieruje ruch do pozostalych maszyn, wiec strona caly czas dziala.
set -euo pipefail

TAG=${1:?Podaj tag obrazu, np. v2}
TF="terraform -chdir=infra/terraform"

./infra/scripts/push-image.sh "$TAG"

echo "app_image_tag = \"$TAG\"" > infra/terraform/release.auto.tfvars
$TF apply

RG=$($TF output -raw resource_group)
VMSS=$($TF output -raw vmss_name)
IMAGE="$($TF output -raw acr_login_server)/bsiaw:$TAG"

for vm in $(az vm list -g "$RG" --query "[?virtualMachineScaleSet && ends_with(virtualMachineScaleSet.id, '/$VMSS')].name" -o tsv); do
  echo "== $vm"
  az vm run-command invoke -g "$RG" -n "$vm" --command-id RunShellScript \
    --scripts "sed -i 's#^IMAGE=.*#IMAGE=$IMAGE#' /etc/bsiaw/deploy.env && systemctl restart bsiaw && sleep 20 && curl -sf http://127.0.0.1:8000/health" \
    --query "value[0].message" -o tsv
done
