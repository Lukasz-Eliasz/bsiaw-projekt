#!/bin/bash
# Jednorazowa konfiguracja sterowania srodowiskiem z GitHub Actions.
# Uruchamia administrator subskrypcji, z katalogu glownego repozytorium, po "az login":
#
#   ./infra/scripts/github-bootstrap.sh
#
# Skrypt (mozna go bezpiecznie uruchomic ponownie):
#  1. tworzy grupe rg-bsiaw-tfstate z kontem magazynu na wspolny stan Terraform
#     (tylko logowanie Entra ID, bez kluczy konta, wersjonowanie i kosz na 14 dni),
#  2. tworzy tozsamosc id-github-bsiaw, ktorej ufa tylko workflow z galezi main
#     tego repozytorium (federacja OIDC, bez hasel i sekretow),
#  3. nadaje tej tozsamosci uprawnienia tylko do grupy zasobow projektu,
#  4. przenosi lokalny plik stanu Terraform do Azure i odklada jego kopie,
#  5. wypisuje wartosci do ustawienia w GitHub (Settings -> Secrets and variables -> Actions).
set -euo pipefail

cd "$(dirname "$0")/../.."
TFDIR=infra/terraform
REPO=${GITHUB_REPO:-Lukasz-Eliasz/bsiaw-projekt}
ID_NAME=id-github-bsiaw

log() { printf '\n== %s\n' "$*"; }
die() { echo "BLAD: $*" >&2; exit 1; }
backend() { grep -oP "^\s*$1\s*=\s*\"\K[^\"]+" "$TFDIR/versions.tf"; }

command -v jq >/dev/null || die "brak programu jq (sudo apt install jq)"
az account show -o none 2>/dev/null || die "najpierw: az login"

# Nazwy zasobow stanu bierzemy z bloku backend w versions.tf (jedno zrodlo prawdy).
RG_STATE=$(backend resource_group_name)
SA=$(backend storage_account_name)
CONTAINER=$(backend container_name)
[ -n "$RG_STATE" ] && [ -n "$SA" ] && [ -n "$CONTAINER" ] || die "brak bloku backend \"azurerm\" w $TFDIR/versions.tf"

SUB=$(az account show --query id -o tsv)
TENANT=$(az account show --query tenantId -o tsv)
RG=$(az group list --query "[?starts_with(name, 'rg-bsiaw-') && name != '$RG_STATE'].name | [0]" -o tsv)
[ -n "$RG" ] || die "nie znalazlem grupy zasobow projektu (rg-bsiaw-...)"
LOCATION=$(az group show -n "$RG" --query location -o tsv)
KV_ID=$(az keyvault list -g "$RG" --query "[0].id" -o tsv)
ACR_ID=$(az acr list -g "$RG" --query "[0].id" -o tsv)
[ -n "$KV_ID" ] && [ -n "$ACR_ID" ] || die "brak Key Vault lub ACR w grupie $RG"

ME=$(az ad signed-in-user show --query id -o tsv 2>/dev/null || true)
if [ -z "$ME" ]; then
  ME=$(az account get-access-token --query accessToken -o tsv | cut -d. -f2 \
    | python3 -c 'import sys,base64,json; s=sys.stdin.read().strip(); print(json.loads(base64.urlsafe_b64decode(s+"="*(-len(s)%4)))["oid"])')
fi
[ -n "$ME" ] || die "nie moge ustalic Object ID zalogowanego konta"

echo "Subskrypcja: $SUB"
echo "Projekt:     $RG ($LOCATION)"
echo "Stan:        $RG_STATE / $SA / $CONTAINER"
echo "Repozytorium GitHub: $REPO (galaz main)"

# Nadaje role, jesli jeszcze jej nie ma. Nowa tozsamosc bywa przez chwile
# niewidoczna dla RBAC, dlatego kilka prob.
assign() {
  local oid=$1 type=$2 role=$3 scope=$4 n
  n=$(az role assignment list --assignee "$oid" --role "$role" --scope "$scope" --query "length(@)" -o tsv 2>/dev/null || echo 0)
  if [ "${n:-0}" -gt 0 ]; then echo "  jest:   $role"; return; fi
  local err
  for _ in 1 2 3 4 5 6; do
    if err=$(az role assignment create --assignee-object-id "$oid" --assignee-principal-type "$type" \
         --role "$role" --scope "$scope" -o none 2>&1); then
      echo "  nadano: $role"; return
    fi
    if grep -q "RoleAssignmentExists" <<<"$err"; then echo "  jest:   $role"; return; fi
    sleep 15
  done
  echo "$err" >&2
  die "nie udalo sie nadac roli $role"
}

# --- 1. Magazyn na stan ---------------------------------------------------------

log "1. Konto magazynu na wspolny stan Terraform"
az group create -n "$RG_STATE" -l "$LOCATION" --tags project=bsiaw purpose=tfstate -o none
if ! az storage account show -n "$SA" -g "$RG_STATE" -o none 2>/dev/null; then
  [ "$(az storage account check-name -n "$SA" --query nameAvailable -o tsv)" = true ] \
    || die "nazwa $SA jest zajeta w Azure; zmien storage_account_name w $TFDIR/versions.tf"
  az storage account create -n "$SA" -g "$RG_STATE" -l "$LOCATION" \
    --sku Standard_LRS --kind StorageV2 --https-only true --min-tls-version TLS1_2 \
    --allow-blob-public-access false --allow-shared-key-access false -o none
fi
az storage account blob-service-properties update -n "$SA" -g "$RG_STATE" \
  --enable-versioning true --enable-delete-retention true --delete-retention-days 14 \
  --enable-container-delete-retention true --container-delete-retention-days 14 -o none
if [ "$(az storage container-rm exists --storage-account "$SA" -g "$RG_STATE" -n "$CONTAINER" --query exists -o tsv)" != true ]; then
  az storage container-rm create --storage-account "$SA" -g "$RG_STATE" -n "$CONTAINER" --public-access off -o none
fi
SA_ID=$(az storage account show -n "$SA" -g "$RG_STATE" --query id -o tsv)
STATE_SCOPE="$SA_ID/blobServices/default/containers/$CONTAINER"
echo "Gotowe: $SA/$CONTAINER"
assign "$ME" User "Storage Blob Data Contributor" "$STATE_SCOPE"

# --- 2. Tozsamosc dla GitHub Actions --------------------------------------------

log "2. Tozsamosc $ID_NAME i zaufanie do GitHub Actions"
az identity create -n "$ID_NAME" -g "$RG_STATE" -l "$LOCATION" --tags project=bsiaw -o none
CLIENT_ID=$(az identity show -n "$ID_NAME" -g "$RG_STATE" --query clientId -o tsv)
PRINCIPAL_ID=$(az identity show -n "$ID_NAME" -g "$RG_STATE" --query principalId -o tsv)
# GitHub wystawia token z niezmiennymi identyfikatorami konta i repozytorium
# (repo:wlasciciel@ID/repo@ID:ref:...), zeby po zmianie nazwy lub usunieciu repozytorium
# nikt nie mogl przejac zaufania, zakladajac repozytorium o tej samej nazwie.
# Identyfikatory pobieramy z GitHub CLI; mozna tez podac gotowy temat w GITHUB_OIDC_SUBJECT.
if [ -n "${GITHUB_OIDC_SUBJECT:-}" ]; then
  SUBJECT=$GITHUB_OIDC_SUBJECT
elif command -v gh >/dev/null && IDS=$(gh api "repos/$REPO" --jq '"\(.owner.login)@\(.owner.id)/\(.name)@\(.id)"' 2>/dev/null); then
  SUBJECT="repo:$IDS:ref:refs/heads/main"
else
  die "nie moge pobrac identyfikatorow repozytorium; zaloguj GitHub CLI (gh auth login) albo podaj GITHUB_OIDC_SUBJECT (temat z bledu AADSTS700213 w logu workflow)"
fi
if az identity federated-credential show -n github-main --identity-name "$ID_NAME" -g "$RG_STATE" -o none 2>/dev/null; then
  az identity federated-credential update -n github-main --identity-name "$ID_NAME" -g "$RG_STATE" \
    --issuer https://token.actions.githubusercontent.com --subject "$SUBJECT" --audiences api://AzureADTokenExchange -o none
else
  az identity federated-credential create -n github-main --identity-name "$ID_NAME" -g "$RG_STATE" \
    --issuer https://token.actions.githubusercontent.com --subject "$SUBJECT" --audiences api://AzureADTokenExchange -o none
fi
echo "Zaufany token: $SUBJECT"

# --- 3. Uprawnienia tozsamosci (tylko grupa projektu i kontener stanu) ----------

log "3. Uprawnienia tozsamosci GitHub Actions"
# Zasoby projektu (bez prawa do zmiany uprawnien w calej subskrypcji):
assign "$PRINCIPAL_ID" ServicePrincipal "Contributor" "/subscriptions/$SUB/resourceGroups/$RG"
# Terraform tworzy przypisania rol (tozsamosci maszyn, bramy, polityki):
assign "$PRINCIPAL_ID" ServicePrincipal "Role Based Access Control Administrator" "/subscriptions/$SUB/resourceGroups/$RG"
# Terraform tworzy przypisanie Azure Policy (monitoring maszyn):
assign "$PRINCIPAL_ID" ServicePrincipal "Resource Policy Contributor" "/subscriptions/$SUB/resourceGroups/$RG"
# Sekrety i certyfikat w Key Vault, wysylanie obrazow do ACR, stan Terraform:
assign "$PRINCIPAL_ID" ServicePrincipal "Key Vault Administrator" "$KV_ID"
assign "$PRINCIPAL_ID" ServicePrincipal "AcrPush" "$ACR_ID"
assign "$PRINCIPAL_ID" ServicePrincipal "Storage Blob Data Contributor" "$STATE_SCOPE"

# --- 4. Przeniesienie stanu -----------------------------------------------------

log "4. Stan Terraform w Azure"
echo "Czekam na dostep do kontenera (nadanie roli dziala po chwili)..."
for i in $(seq 1 24); do
  az storage blob list --auth-mode login --account-name "$SA" -c "$CONTAINER" -o none 2>/dev/null && break
  [ "$i" = 24 ] && die "brak dostepu do kontenera $CONTAINER; uruchom skrypt ponownie za kilka minut"
  sleep 10
done

if ! grep -q '^admin_object_id' "$TFDIR/terraform.tfvars"; then
  printf '\n# Object ID administratora (role Key Vault Administrator i AcrPush)\nadmin_object_id = "%s"\n' "$ME" >> "$TFDIR/terraform.tfvars"
  echo "Dopisano admin_object_id do terraform.tfvars"
fi

if [ -s "$TFDIR/terraform.tfstate" ]; then
  terraform -chdir="$TFDIR" init -input=false -migrate-state -force-copy
  N=$(terraform -chdir="$TFDIR" state list | wc -l)
  [ "$N" -gt 20 ] || die "po przeniesieniu stan ma tylko $N zasobow; nie usuwam lokalnej kopii"
  BACKUP="$HOME/bsiaw-tfstate-kopia-$(date +%Y%m%d-%H%M%S)"
  mkdir -m 700 "$BACKUP"
  mv "$TFDIR"/terraform.tfstate* "$BACKUP"/
  echo "Stan przeniesiony do Azure ($N zasobow)."
  echo "Kopia lokalnego stanu (zawiera sekrety!): $BACKUP"
  echo "Usun ja po pierwszym udanym uruchomieniu workflow: rm -rf \"$BACKUP\""
else
  terraform -chdir="$TFDIR" init -input=false -reconfigure >/dev/null
  echo "Stan juz jest w Azure ($(terraform -chdir="$TFDIR" state list | wc -l) zasobow)."
fi

# --- 5. Co ustawic w GitHub -----------------------------------------------------

log "5. Ustaw w GitHub: repozytorium -> Settings -> Secrets and variables -> Actions"
cat <<EOF
Zakladka "Variables" (zmienne, nie sa tajne):
  AZURE_CLIENT_ID        $CLIENT_ID
  AZURE_TENANT_ID        $TENANT
  AZURE_SUBSCRIPTION_ID  $SUB

Zakladka "Secrets" (sekret):
  TFVARS                 cala zawartosc pliku $TFDIR/terraform.tfvars
                         (wyswietlisz ja: cat $TFDIR/terraform.tfvars)

Albo z GitHub CLI (gh auth login):
  gh variable set AZURE_CLIENT_ID --body $CLIENT_ID -R $REPO
  gh variable set AZURE_TENANT_ID --body $TENANT -R $REPO
  gh variable set AZURE_SUBSCRIPTION_ID --body $SUB -R $REPO
  gh secret set TFVARS -R $REPO < $TFDIR/terraform.tfvars

Potem: zakladka Actions -> "Srodowisko Azure" -> Run workflow -> akcja "status".
EOF
