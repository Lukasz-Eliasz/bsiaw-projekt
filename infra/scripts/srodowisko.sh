#!/bin/bash
# Steruje srodowiskiem w Azure. Te same polecenia uruchamia przycisk w GitHub Actions
# (.github/workflows/srodowisko.yml); mozna je tez wywolac lokalnie z katalogu
# glownego repozytorium:
#
#   ./infra/scripts/srodowisko.sh status      stan srodowiska (nic nie zmienia)
#   ./infra/scripts/srodowisko.sh wlacz       uruchamia baze i cala aplikacje (ok. 25 min)
#   ./infra/scripts/srodowisko.sh wylacz      usuwa warstwe obliczeniowa i zatrzymuje baze
#   ./infra/scripts/srodowisko.sh wdroz v3    buduje obraz v3 i wdraza go bez przerwy w dzialaniu
#                                             (przy wylaczonym srodowisku tylko publikuje i zapisuje wersje)
#
# Wymaga: az (zalogowane), terraform, jq, curl; do "wdroz" takze docker.
# Lokalnie przed zmianami pyta o potwierdzenie; w GitHub Actions (CI=true) nie pyta.
#
# Zasady:
#  - wersja aplikacji jest zapisana w stanie Terraform, wiec "wlacz" zawsze uruchamia
#    ostatnio wdrozony obraz,
#  - biezacy adres IP jest na czas pracy dopisywany do zapory Key Vault i usuwany na koncu,
#  - jesli plan chcialby usunac baze, Key Vault, sekrety lub siec, skrypt przerywa prace.
set -euo pipefail

cd "$(dirname "$0")/../.."
TFDIR=infra/terraform
AUTO=${CI:-false}

tf()  { terraform -chdir="$TFDIR" "$@"; }
log() { printf '\n== %s\n' "$*"; }
die() { echo "BLAD: $*" >&2; exit 1; }

usage() {
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

# Typy zasobow, ktorych usuniecie oznaczaloby utrate danych, sekretow lub sieci.
PROTECTED='^(azurerm_resource_group|azurerm_postgresql_flexible_server|azurerm_postgresql_flexible_server_database|azurerm_key_vault|azurerm_key_vault_secret|azurerm_container_registry|azurerm_dns_zone|azurerm_log_analytics_workspace|azurerm_application_insights|azurerm_virtual_network|azurerm_subnet|azurerm_private_dns_zone|random_password|random_id|random_string)$'

# --- sprzatanie po zakonczeniu (takze po bledzie) ------------------------------

KV_TEMP_IP=""
WORKDIR=$(mktemp -d)
cleanup() {
  if [ -n "$KV_TEMP_IP" ]; then
    echo "Usuwam tymczasowy adres $KV_TEMP_IP z zapory Key Vault"
    az keyvault network-rule remove -n "$KV" -g "$RG" --ip-address "$KV_TEMP_IP/32" -o none || \
      echo "UWAGA: nie udalo sie usunac adresu $KV_TEMP_IP z zapory Key Vault" >&2
  fi
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

# --- pomocnicze -----------------------------------------------------------------

compute_running() {
  local n
  n=$(az resource list -g "$RG" --query "length([?type=='Microsoft.Network/applicationGateways' || type=='Microsoft.Compute/virtualMachineScaleSets'])" -o tsv)
  [ "${n:-0}" -gt 0 ]
}

db_state() { az postgres flexible-server show -g "$RG" -n "$PG" --query state -o tsv; }

# Czeka, az baza skonczy sie uruchamiac lub zatrzymywac.
db_wait_stable() {
  local s
  for _ in $(seq 1 60); do
    s=$(db_state)
    case "$s" in Ready|Stopped) echo "$s"; return 0 ;; esac
    echo "  baza: $s, czekam..." >&2
    sleep 20
  done
  die "baza nie osiagnela stanu Ready ani Stopped"
}

db_start() {
  if [ "$(db_wait_stable)" = Stopped ]; then
    log "Uruchamiam baze $PG (ok. 5 min)"
    az postgres flexible-server start -g "$RG" -n "$PG" -o none
  fi
  [ "$(db_wait_stable)" = Ready ] || die "baza sie nie uruchomila"
  echo "Baza: Ready"
}

db_stop() {
  if [ "$(db_wait_stable)" = Ready ]; then
    log "Zatrzymuje baze $PG"
    az postgres flexible-server stop -g "$RG" -n "$PG" -o none
  fi
  echo "Baza: $(db_state) (Azure uruchomi ja sam po 7 dniach; nocne wylaczanie zatrzyma ja ponownie)"
}

# Dopisuje biezacy adres IP do zapory Key Vault, jesli go tam nie ma, i czeka,
# az zmiana zacznie dzialac. Adres trafia tez do Terraformu (ci_ip_cidrs), zeby
# apply nie usunal go w trakcie pracy.
kv_allow_my_ip() {
  local ip rules
  ip=$(curl -fsS --max-time 10 https://api.ipify.org) || die "nie moge ustalic publicznego adresu IP"
  [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "nieprawidlowy adres IP: $ip"
  CI_VARS=(-var "ci_ip_cidrs=[\"$ip/32\"]")

  rules=$(az keyvault network-rule list -n "$KV" -g "$RG" --query "ipRules[].value" -o tsv)
  if grep -qxE "${ip//./\\.}(/32)?" <<<"$rules"; then
    echo "Adres $ip jest juz w zaporze Key Vault"
    return
  fi
  log "Dopisuje adres $ip do zapory Key Vault (tymczasowo)"
  az keyvault network-rule add -n "$KV" -g "$RG" --ip-address "$ip/32" -o none
  KV_TEMP_IP=$ip
  for _ in $(seq 1 30); do
    if az keyvault secret list --vault-name "$KV" --maxresults 1 -o none 2>/dev/null; then
      echo "Dostep do Key Vault: OK"
      return
    fi
    sleep 10
  done
  die "Key Vault nadal odrzuca polaczenia z adresu $ip"
}

# Ostatnio wdrozona wersja aplikacji, zapisana w stanie Terraform.
current_tag() {
  local t
  t=$(tf output -raw app_image_tag 2>/dev/null || true)
  if [ -z "$t" ]; then
    # Stan sprzed dodania wyjscia app_image_tag: wersja z zasobu terraform_data.
    t=$(tf state pull | jq -r '
      .resources[] | select(.type == "terraform_data" and .name == "app_release")
      | .instances[0].attributes.input | if type == "object" then .value else . end // empty')
  fi
  [ -n "$t" ] || die "nie znam wdrozonej wersji aplikacji (app_image_tag)"
  echo "$t"
}

# Plan, kontrola bezpieczenstwa i wykonanie. Argumenty: dodatkowe -var.
tf_apply() {
  local plan="$WORKDIR/tfplan" blocked summary ans
  log "Terraform: plan"
  tf plan -input=false -lock-timeout=10m -out="$plan" "${CI_VARS[@]}" "$@"

  blocked=$(tf show -json "$plan" | jq -r '
    .resource_changes[]? | select(.change.actions | index("delete")) | "\(.type) \(.address)"' \
    | awk -v re="$PROTECTED" '$1 ~ re {print "  " $2}')
  if [ -n "$blocked" ]; then
    printf 'Plan usunalby zasoby z danymi lub sekretami:\n%s\n' "$blocked" >&2
    die "przerywam bez zmian; sprawdz plan recznie"
  fi

  summary=$(tf show -json "$plan" | jq -r '
    [.resource_changes[]?.change.actions] as $a
    | "dodanie: \([$a[] | select(index("create"))] | length), zmiana: \([$a[] | select(. == ["update"])] | length), usuniecie: \([$a[] | select(index("delete"))] | length)"')
  echo "Plan: $summary"

  if [ "$AUTO" != true ]; then
    read -r -p "Zastosowac te zmiany? [t/N] " ans
    [[ $ans == [tT] ]] || die "przerwano, nic nie zmieniono"
  fi
  log "Terraform: apply"
  tf apply -input=false -lock-timeout=10m "$plan"
}

wait_healthy() {
  local agw h
  agw=$(az network application-gateway list -g "$RG" --query "[0].name" -o tsv)
  [ -n "$agw" ] || die "brak Application Gateway"
  log "Czekam, az maszyny odpowiedza bramie (do ok. 15 min)"
  for _ in $(seq 1 20); do
    h=$(az network application-gateway show-backend-health -g "$RG" -n "$agw" \
      --query "backendAddressPools[].backendHttpSettingsCollection[].servers[].health" -o tsv 2>/dev/null | sort -u | xargs)
    echo "  backend: ${h:-brak danych}"
    [ "$h" = Healthy ] && return 0
    sleep 30
  done
  die "backend bramy nie jest Healthy"
}

check_site() {
  local url host ip code hsts
  local -a resolve=()
  url=$(tf output -raw app_url)
  host=${url#https://}
  ip=$(tf output -raw app_public_ip 2>/dev/null || true)
  # Pytamy bezposrednio o adres bramy, zeby nie zalezec od pamieci podrecznej DNS.
  if [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    resolve=(--resolve "$host:443:$ip")
  fi
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "${resolve[@]}" "$url/health" || true)
  echo "Strona $url: HTTP $code"
  [ "$code" = 200 ] || return 1
  # HSTS na stronie glownej: brama i aplikacja musza wymuszac HTTPS (rok, subdomeny, preload).
  hsts=$(curl -s -o /dev/null -D - --max-time 15 "${resolve[@]}" "$url/" \
    | tr -d '\r' | grep -i '^strict-transport-security:' | cut -d' ' -f2- || true)
  echo "Naglowek HSTS: ${hsts:-brak}"
  if [[ $hsts != *max-age=31536000* || $hsts != *includeSubDomains* || $hsts != *preload* ]]; then
    echo "Brak poprawnego naglowka Strict-Transport-Security" >&2
    return 1
  fi
}

# Ochrona anti-DDoS publicznego adresu bramy (zmienna Terraform ddos_ip_protection).
ddos_state() {
  local mode
  mode=$(az network public-ip list -g "$RG" \
    --query "[?starts_with(name, 'pip-appgw')].ddosSettings.protectionMode | [0]" -o tsv 2>/dev/null || true)
  if [ "$mode" = Enabled ]; then
    echo "DDoS IP Protection (platna, ok. 0,27 USD/h)"
  else
    echo "podstawowa ochrona infrastruktury Azure (bezplatna)"
  fi
}

rolling_restart() {
  local tag=$1 vmss image vm out secrets_map
  vmss=$(tf output -raw vmss_name)
  image="$(tf output -raw acr_login_server)/bsiaw:$tag"
  # Aktualna lista sekretow z Key Vault: nowa wersja moze wymagac sekretu, ktorego nie bylo,
  # gdy maszyna powstawala (np. PASSWORD_PEPPER). Base64, zeby nic nie zepsulo cytowania.
  secrets_map=$(tf output -raw app_secrets_map | base64 -w0)
  log "Restart maszyn po kolei z obrazem $image"
  for vm in $(az vm list -g "$RG" --query "[?virtualMachineScaleSet && ends_with(virtualMachineScaleSet.id, '/$vmss')].name" -o tsv); do
    echo "== $vm"
    # Do 10 minut na start: swiezo nadane uprawnienie do nowego sekretu w Key Vault
    # moze sie rozchodzic kilka minut, a systemd ponawia start co 15 s (Restart=always).
    # Sukces dopiero, gdy odpowiada kontener z NOWYM obrazem (nie stary przed zatrzymaniem).
    out=$(az vm run-command invoke -g "$RG" -n "$vm" --command-id RunShellScript \
      --scripts "echo $secrets_map | base64 -d > /etc/bsiaw/secrets.map && sed -i 's#^IMAGE=.*#IMAGE=$image#' /etc/bsiaw/deploy.env && systemctl restart --no-block bsiaw && for i in \$(seq 1 60); do sleep 10; [ \"\$(docker inspect -f '{{.Config.Image}}' bsiaw 2>/dev/null)\" = '$image' ] && curl -sf http://127.0.0.1:8000/health && exit 0; done; journalctl -u bsiaw -n 15 --no-pager; exit 1" \
      --query "value[0].message" -o tsv)
    echo "$out"
    grep -q '"status":"ok"' <<<"$out" || die "maszyna $vm nie odpowiada po restarcie; przerywam, pozostale maszyny dzialaja na starej wersji"
  done
}

# --- start ----------------------------------------------------------------------

CMD=${1:-}
case "$CMD" in status|wlacz|wylacz|wdroz) ;; *) usage ;; esac

command -v jq >/dev/null || die "brak programu jq (sudo apt install jq)"
command -v terraform >/dev/null || die "brak programu terraform"
az account show -o none 2>/dev/null || die "nie jestes zalogowany do Azure (az login)"
[ -f "$TFDIR/terraform.tfvars" ] || die "brak $TFDIR/terraform.tfvars"

log "Terraform: wspolny stan"
tf init -input=false >/dev/null
RG=$(tf output -raw resource_group)
KV=$(tf output -raw key_vault_name)
PG=$(tf output -raw postgres_fqdn); PG=${PG%%.*}
TAG=$(current_tag)
CI_VARS=()
echo "Grupa zasobow: $RG, baza: $PG, wdrozona wersja: $TAG"

case "$CMD" in
  status)
    if compute_running; then echo "Aplikacja: WLACZONA"; else echo "Aplikacja: wylaczona"; fi
    echo "Baza: $(db_state)"
    if compute_running; then
      echo "Anti-DDoS: $(ddos_state)"
      check_site || true
    fi
    ;;

  wlacz)
    db_start
    kv_allow_my_ip
    tf_apply -var app_running=true -var "app_image_tag=$TAG"
    wait_healthy
    check_site || die "strona nie odpowiada poprawnie"
    echo "Anti-DDoS: $(ddos_state)"
    log "Srodowisko wlaczone. Pamietaj o wylaczeniu po pracy (ok. 0,6 USD za godzine)."
    ;;

  wylacz)
    if compute_running; then
      db_start   # odczyt stanu Terraform wymaga dzialajacej bazy
      kv_allow_my_ip
      tf_apply -var app_running=false -var "app_image_tag=$TAG"
    else
      echo "Warstwa obliczeniowa jest juz wylaczona"
    fi
    db_stop
    log "Srodowisko wylaczone"
    ;;

  wdroz)
    NEW=${2:-}
    [[ $NEW =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "podaj tag nowej wersji, np. v3"
    command -v docker >/dev/null || die "brak programu docker"
    log "Wysylanie obrazu $NEW do ACR"
    ./infra/scripts/push-image.sh "$NEW"
    if compute_running; then
      kv_allow_my_ip
      # Nowy tag uruchamia ponownie zadanie migracji bazy (ACI); nowe maszyny dostana nowy obraz.
      tf_apply -var app_running=true -var "app_image_tag=$NEW"
      rolling_restart "$NEW"
      check_site || die "strona nie odpowiada poprawnie"
      log "Wdrozono wersje $NEW (poprzednio $TAG)"
    else
      # Srodowisko wylaczone (poza zajeciami): nie wlaczamy drogiej warstwy obliczeniowej,
      # tylko zapisujemy nowa wersje w stanie Terraform. Uruchomi ja najblizsze "wlacz".
      log "Srodowisko jest wylaczone: zapisuje wersje $NEW do uruchomienia przy wlaczeniu"
      DB_BEFORE=$(db_wait_stable)
      db_start   # odczyt stanu Terraform wymaga dzialajacej bazy
      kv_allow_my_ip
      tf_apply -var app_running=false -var "app_image_tag=$NEW"
      if [ "$DB_BEFORE" = Stopped ]; then db_stop; fi
      log "Wersja $NEW opublikowana i zapisana (poprzednio $TAG); zostanie uruchomiona przy wlaczeniu"
    fi
    ;;
esac
