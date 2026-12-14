# Infrastruktura w Azure (Terraform)

Wdrożenie aplikacji w Microsoft Azure, region **Sweden Central**, subskrypcja
**Azure for Students**. Cała infrastruktura jest opisana w Terraformie (`infra/terraform`).

## Architektura

```
                 Internet (tylko HTTPS, port 443)
                             │
                ┌────────────▼─────────────┐  snet-appgw 10.20.0.0/24
                │ Application Gateway (L7) │  TLS 1.2+ (certyfikat z Key Vault)
                │ WAF: OWASP DRS 2.1, boty │  limit prób logowania
                └────────────┬─────────────┘
                             │ HTTP, wewnątrz sieci wirtualnej
                ┌────────────▼─────────────┐  snet-app 10.20.1.0/24
                │ Load Balancer (L4),      │  sonda /health
                │ wewnętrzny 10.20.1.250   │
                └──────┬────────────┬──────┘
                ┌──────▼───┐  ┌─────▼────┐
                │  VM 1    │  │  VM 2    │   Scale Set (2–3 maszyny, autoskalowanie)
                │  Docker  │  │  Docker  │   bez publicznych IP; SSH tylko przez Bastion
                └──────┬───┘  └─────┬────┘   wyjście do Internetu przez NAT Gateway
                       │ TLS (verify-full)
                ┌──────▼────────────────────┐  snet-db 10.20.2.0/24
                │ PostgreSQL Flexible Server │  bez dostępu publicznego, backupy, PITR
                └────────────────────────────┘

  Key Vault (sekrety, certyfikat)   ACR (obrazy)   Log Analytics + Application Insights
  Azure Bastion Developer (SSH)     ACI (migracje bazy, snet-jobs 10.20.3.0/27)
```

Front Door i Azure CDN, zaplanowane w laboratorium 3, nie są dostępne w subskrypcji
studenckiej (błąd „Free Trial and Student account is forbidden for Azure Front Door
resources”). Funkcje Front Doora przejął Application Gateway (L7, TLS, WAF), a dodatkowo
wdrożony jest Load Balancer warstwy 4.

### Wyłącznik `app_running`

Najdroższe elementy (Application Gateway, NAT Gateway, maszyny, Load Balancer) istnieją
tylko przy `app_running = true`. Przy `false` zostaje warstwa trwała: sieć, baza danych
z danymi i kopiami, Key Vault, ACR i logi. Tak wyłączamy środowisko po zajęciach
(zadanie 1c) bez utraty danych.

## Pokrycie instrukcji 4

| Punkt | Realizacja |
|---|---|
| Aplikacja webowa | Kontener z ACR na 2 maszynach (Scale Set), `compute.tf` |
| Baza z kopią zapasową | PostgreSQL Flexible Server, backup codziennie + WAL, retencja 7 dni, `database.tf` |
| Load Balancer L4 / L7 | Azure Load Balancer (wewnętrzny) / Application Gateway, `compute.tf`, `gateway.tf` |
| Certyfikat TLS | Let's Encrypt z walidacją rekordem DNS (DNS-01), przechowywany w Key Vault; TLS 1.2+ (`AppGwSslPolicy20220101S`), `certificate.tf` |
| Domena publiczna | Strefa Azure DNS (`domain_name`), rekord A wskazujący bramę; serwery DNS ustawione u rejestratora |
| Segmentacja ruchu | 4 podsieci; publiczny tylko Application Gateway |
| Filtrowanie ruchu (Zero Trust) | NSG na każdej podsieci z regułą `DenyAll`; dozwolony tylko wymieniony ruch, `network.tf` |
| 443 do LB / LB → aplikacja / baza tylko z backendu | NSG: `AllowHttpsFromInternet`, `AllowAppFromAppGateway`, `AllowPostgresFromApp` |
| Monitorowanie | Log Analytics, Application Insights, agent Azure Monitor (CPU, RAM, dysk), `monitoring.tf` |
| Certyfikaty, poświadczenia, klucze | Key Vault z RBAC; każda tożsamość czyta tylko swoje sekrety |
| Alerty kosztów | Budżet grupy zasobów (50/80/100% + prognoza) |

| Bezpieczeństwo | Realizacja |
|---|---|
| IAM, najmniejsze uprawnienia | Osobne tożsamości zarządzane dla maszyn, bramy i migracji; role na pojedynczych sekretach; `team_members` |
| Sekrety w dedykowanym narzędziu | Key Vault; maszyny pobierają sekrety przy starcie, tylko do pamięci RAM |
| HTTPS, TLS 1.2+ | Listener tylko HTTPS, polityka TLS 1.2+; połączenie z bazą też TLS (`verify-full`) |
| Brak portu 80 | Brak listenera HTTP i reguła NSG blokująca wszystko poza 443 |
| Izolacja bazy | Podsieć delegowana, brak publicznego dostępu, NSG tylko z `snet-app` i `snet-jobs` |
| Ograniczenie SSH | Maszyny bez publicznych IP, SSH tylko przez Bastion (NSG), tylko klucze, bez roota |

| Zadanie dodatkowe | Realizacja |
|---|---|
| 1. IaC | Terraform |
| 2. Autoskalowanie | Scale Out/In: 2–3 maszyny wg CPU; Scale Up/Down: zmiana `vm_size` |
| 3. CDN | Niedostępny w subskrypcji studenckiej (Front Door, Azure CDN); pliki statyczne z nagłówkiem cache |
| 4. Szyfrowanie at rest | Baza i backupy: AES-256 (klucze Azure); dyski: szyfrowanie platformy, opcjonalnie `encryption_at_host` |
| 5. WAF, Anti-DDoS | WAF na Application Gateway (OWASP DRS 2.1, boty, limit 20 POST/min na formularze logowania i haseł, ogólny limit 300 żądań/min z jednego IP); DDoS: domyślnie podstawowa ochrona infrastruktury Azure, opcjonalnie Azure DDoS IP Protection na adresie bramy (`ddos_ip_protection = true`, ok. 0,27 USD/h, tylko przy włączonym środowisku) |
| 6. Repozytorium obrazów | Azure Container Registry, logowanie tylko tożsamością (bez konta admina) |
| 7. Alerty | Nieudane logowania, niedziałająca instancja, błędy 5xx, CPU, dysk bazy, budżet |

## Wymagania

Na komputerze, z którego wdrażasz (np. maszyna wirtualna z laboratorium):

- Azure CLI: `curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash`
- Terraform 1.6+: [instrukcja instalacji](https://developer.hashicorp.com/terraform/install)
- Docker (do budowania obrazu)

## Pierwsze wdrożenie

Wszystkie polecenia uruchamiasz z katalogu głównego repozytorium.

> Stan Terraform jest trzymany w Azure (blok `backend "azurerm"` w `versions.tf`).
> Przy wdrożeniu od zera, na nowej subskrypcji, zakomentuj ten blok na czas kroków 1–5,
> a potem uruchom `./infra/scripts/github-bootstrap.sh` (sekcja „Sterowanie z GitHub
> Actions”), który utworzy magazyn stanu i przeniesie do niego lokalny plik stanu.

1. **Logowanie i ustawienia**

   ```bash
   az login
   az account show --query "{nazwa:name, id:id}"
   cp infra/terraform/terraform.tfvars.example infra/terraform/terraform.tfvars
   ```

   Uzupełnij `terraform.tfvars`: ID subskrypcji, swój publiczny adres IP
   (`curl -s https://api.ipify.org`), klucz SSH i e-mail. Zostaw `app_running = false`.

2. **Warstwa trwała** (sieć, baza, Key Vault, ACR, logi; ok. 10–15 minut)

   ```bash
   terraform -chdir=infra/terraform init
   terraform -chdir=infra/terraform apply
   ```

3. **Obraz aplikacji**

   ```bash
   ./infra/scripts/push-image.sh v1
   ```

4. **Uruchomienie aplikacji**: w `terraform.tfvars` ustaw `app_running = true`
   i dopisz `app_image_tag = "v1"`, potem:

   ```bash
   terraform -chdir=infra/terraform apply
   terraform -chdir=infra/terraform output app_url
   ```

   Utworzenie Application Gateway trwa kilkanaście minut. Maszyny potrzebują jeszcze
   kilku minut na instalację Dockera i start aplikacji. Na tym etapie certyfikat jest
   samopodpisany, więc przeglądarka pokaże ostrzeżenie.

5. **Domena i certyfikat Let's Encrypt.** Po kroku 2 (strefa DNS już istnieje):

   ```bash
   terraform -chdir=infra/terraform output dns_name_servers
   ```

   U rejestratora domeny zmień serwery DNS na 4 wypisane adresy (bez kropki na końcu).
   Sprawdź, czy zmiana już działa (powinny pojawić się adresy `azure-dns`):

   ```bash
   dig +short NS <twoja-domena> @1.1.1.1
   ```

   Gdy działa, ustaw w `terraform.tfvars` `tls_certificate = "letsencrypt"` i uruchom
   `terraform -chdir=infra/terraform apply`. Terraform utworzy tymczasowy rekord TXT,
   Let's Encrypt go sprawdzi i wystawi certyfikat, a brama zacznie go używać.
   Odnowienie: zwykłe `terraform apply`, gdy do końca ważności zostanie mniej niż 30 dni.

## Codzienna praca

Najprościej z GitHuba: **Actions → „Srodowisko Azure” → Run workflow** i wybór akcji
(opis niżej). Te same akcje można uruchomić lokalnie skryptem, który robi dokładnie to
samo co workflow:

| Co | GitHub Actions (akcja) | Lokalnie |
|---|---|---|
| Stan środowiska | `status` | `./infra/scripts/srodowisko.sh status` |
| Włączenie (baza + aplikacja, ok. 25 min) | `wlacz` | `./infra/scripts/srodowisko.sh wlacz` |
| Wyłączenie po zajęciach (dane zostają) | `wylacz` | `./infra/scripts/srodowisko.sh wylacz` |
| Nowa wersja aplikacji | `wdroz` + tag, np. `v3` | `./infra/scripts/srodowisko.sh wdroz v3` |
| Usunięcie wszystkiego | — | `terraform -chdir=infra/terraform destroy` |
| SSH na maszynę | — | Portal → maszyna `vmss-app-...` → **Connect → Bastion**, użytkownik `azureuser`, klucz prywatny |

Skrypt:

- czyta wdrożoną wersję aplikacji ze stanu Terraform, więc włączenie zawsze używa
  ostatnio wdrożonego obrazu (plik `release.auto.tfvars` nie jest już potrzebny),
- dopisuje bieżący adres IP do zapory Key Vault na czas pracy i usuwa go na końcu,
  więc zmiana adresu (inna sieć) nie blokuje już Terraformu,
- przerywa pracę, jeśli plan chciałby usunąć bazę, Key Vault, sekrety lub sieć,
- uruchamia bazę przed włączeniem i zatrzymuje ją po wyłączeniu.

Nie uruchamiaj zwykłego `terraform apply` bez skryptu: wartości `app_running`
i `app_image_tag` z `terraform.tfvars` mogą nie odpowiadać temu, co jest wdrożone.

## Sterowanie z GitHub Actions

Workflow `.github/workflows/srodowisko.yml` pozwala włączyć, wyłączyć i zaktualizować
środowisko z przeglądarki (także z telefonu), bez Azure CLI i Terraformu na własnym
komputerze. Dodatkowo codziennie o 23:00 (czas polski zimowy) wyłącza zapomniane
środowisko i zatrzymuje bazę, którą Azure sam uruchamia po 7 dniach.

**Bezpieczeństwo:**

- logowanie do Azure bez haseł i sekretów: GitHub wystawia token OIDC, a tożsamość
  `id-github-bsiaw` ufa wyłącznie tokenom z gałęzi `main` tego repozytorium
  (workflow z innej gałęzi lub z pull requestu nie dostanie dostępu),
- uprawnienia tożsamości tylko do grupy zasobów projektu: Contributor, Role Based
  Access Control Administrator (Terraform nadaje role tożsamościom maszyn), Resource
  Policy Contributor (polityka monitoringu), Key Vault Administrator, AcrPush oraz
  dostęp do kontenera ze stanem; brak uprawnień w pozostałej części subskrypcji,
- stan Terraform (zawiera sekrety) jest w koncie magazynu z wyłączonymi kluczami
  dostępu (tylko Entra ID), z wersjonowaniem i koszem na 14 dni,
- `terraform.tfvars` jest przechowywany jako sekret repozytorium `TFVARS`,
- workflow uruchamia tylko osoba z prawem zapisu do repozytorium.

**Jednorazowa konfiguracja** (administrator subskrypcji, na komputerze z obecnym
stanem Terraform):

```bash
git pull
az login
gh auth login        # GitHub CLI: skrypt pobiera z niego identyfikatory repozytorium
./infra/scripts/github-bootstrap.sh
```

Tożsamość ufa tematowi tokenu z niezmiennymi identyfikatorami konta i repozytorium
(`repo:Lukasz-Eliasz@<id>/bsiaw-projekt@<id>:ref:refs/heads/main`), więc repozytorium
założone później pod tą samą nazwą nie przejmie dostępu do Azure.

Skrypt tworzy magazyn stanu i tożsamość, nadaje uprawnienia, przenosi lokalny plik
stanu do Azure (kopię odkłada w katalogu domowym) i dopisuje `admin_object_id` do
`terraform.tfvars`. Na końcu wypisuje, co ustawić w GitHub
(**Settings → Secrets and variables → Actions**):

| Rodzaj | Nazwa | Wartość |
|---|---|---|
| Variable | `AZURE_CLIENT_ID` | Client ID tożsamości `id-github-bsiaw` |
| Variable | `AZURE_TENANT_ID` | ID katalogu (tenant) |
| Variable | `AZURE_SUBSCRIPTION_ID` | ID subskrypcji |
| Secret | `TFVARS` | cała zawartość `infra/terraform/terraform.tfvars` |

Po każdej zmianie `terraform.tfvars` zaktualizuj też sekret `TFVARS`.

**Włączenie Azure DDoS IP Protection** (płatna, ok. 0,27 USD za godzinę istnienia adresu
bramy, czyli tylko przy włączonym środowisku): dopisz do `terraform.tfvars`
`ddos_ip_protection = true` i zaktualizuj sekret:

```bash
gh secret set TFVARS -R Lukasz-Eliasz/bsiaw-projekt < infra/terraform/terraform.tfvars
```

Ochrona obejmie adres przy najbliższym `wlacz` albo `wdroz`. Stan pokazuje
`srodowisko.sh status` (wiersz „Anti-DDoS”). Wyłączenie: `ddos_ip_protection = false`.

**Inne osoby pracujące lokalnie** potrzebują roli do kontenera ze stanem
(`Storage Blob Data Contributor`) i do grupy projektu; najprościej korzystają
z przycisku w GitHubie.

## Koszty

Kredyt Azure for Students to 100 USD. Najdroższy jest Application Gateway z WAF,
rozliczany za każdą godzinę istnienia, niezależnie od ruchu. Dlatego `app_running = true`
ustawiamy tylko na czas pracy i prezentacji. Warstwa trwała kosztuje głównie przez bazę
danych; między zajęciami można ją dodatkowo zatrzymać:

```bash
az postgres flexible-server stop  -g <grupa> -n <serwer>   # Azure sam ją uruchomi po 7 dniach
az postgres flexible-server start -g <grupa> -n <serwer>
```

Aktualne wydatki: portal → **Cost Management** albo **Education → Przegląd**.
Budżet w Terraformie wysyła e-mail przy 50%, 80% i 100% kwoty `monthly_budget_usd`.

## Problemy napotkane przy wdrożeniu

| Problem | Przyczyna | Rozwiązanie |
|---|---|---|
| Brak rozmiaru `Standard_B1ms` | W Sweden Central nie ma serii B v1 | Seria B v2 (`Standard_B2ls_v2`) |
| `AllocationFailed` przy tworzeniu maszyn | Chwilowy brak `Standard_B2als_v2` (AMD) w regionie | Zmiana na `Standard_B2ls_v2` (Intel); pusty Scale Set po nieudanej próbie usunąć `az vmss delete` |
| Komentarz na forum blokowany (403) | Reguła WAF 942440 (SQL Comment Sequence) na tokenie CSRF / ciasteczku sesji | Wyjątki WAF dla `csrf_token` i `session` |
| Brak metryk CPU/RAM (`Perf`, `Heartbeat`) | Powiązanie reguły zbierania danych ze Scale Setem Flexible nie trafia do maszyn | Wbudowana Azure Policy podpina regułę do każdej maszyny |
| Pusta lista limitów i rozmiarów maszyn | Niezarejestrowany dostawca `Microsoft.Compute` na nowej subskrypcji | `az provider register --namespace Microsoft.Compute` |

## Testy (punkt 13 instrukcji)

```bash
HOST=$(terraform -chdir=infra/terraform output -raw app_url | sed 's#https://##')

# a) tylko 443: port 80 nie odpowiada (timeout), 443 tak
curl -m 10 -sv "http://$HOST/" ; echo "kod: $?"
curl -k -s -o /dev/null -w "%{http_code}\n" "https://$HOST/"

# b) TLS 1.2+: TLS 1.1 odrzucony, TLS 1.2 i 1.3 przyjęte
# (SECLEVEL=0: bez tego OpenSSL na Ubuntu 24.04 sam nie wysle TLS 1.1 i test nic nie dowodzi)
openssl s_client -connect "$HOST:443" -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' </dev/null 2>&1 | grep -E "alert|Protocol"
openssl s_client -connect "$HOST:443" -tls1_2 </dev/null 2>&1 | grep -E "Protocol|Cipher"

# WAF: próba SQL Injection kończy się 403
curl -k -s -o /dev/null -w "%{http_code}\n" "https://$HOST/forum/?category=1'%20OR%20'1'='1"
```

**d) Kopia zapasowa i test DR** (sprawdzone 24.11.2026). Zapisz czas, usuń coś w aplikacji
(np. komentarz), odtwórz bazę do chwili sprzed usunięcia i porównaj:

```bash
T=$(date -u +%Y-%m-%dT%H:%M:%SZ)          # przed "awaria"
# ... usun komentarz w przegladarce ...
az postgres flexible-server restore -g <grupa> --name <serwer>-dr --source-server <serwer> --restore-time "$T"
```

Odtworzony serwer trafia do tej samej prywatnej sieci, więc dane porównujesz z maszyny
aplikacji (Bastion), przez Pythona w kontenerze i konto `bsiaw_app`:

```bash
for host in <serwer> <serwer>-dr; do
  echo "== $host"
  sudo docker exec bsiaw python -c "
import os, psycopg
c = psycopg.connect(host='$host.postgres.database.azure.com', dbname='bsiaw', user='bsiaw_app',
    password=os.environ['DB_PASSWORD'], sslmode='verify-full', sslrootcert='/etc/ssl/certs/ca-certificates.crt')
for (t,) in c.execute('select content from recipe_comments order by id'): print('  -', t)
"
done
```

Na koniec **usuń** odtworzony serwer (jest płatny):
`az postgres flexible-server delete -g <grupa> -n <serwer>-dr --yes`.

**e) Logi i metryki.** Portal → Log Analytics `log-...` → **Logs**:

```kusto
// Nieudane logowania z Application Insights
AppTraces
| where Properties.security_event == "login_failed"
| project TimeGenerated, ip = tostring(Properties.security_ip), reason = tostring(Properties.security_reason)

// Zablokowane przez WAF
AGWFirewallLogs
| where Action == "Blocked"
| project TimeGenerated, ClientIp, RequestUri, RuleId, Message

// Liczba żądań i czasy odpowiedzi (Application Gateway)
AGWAccessLogs
| summarize zadania = count(), sredni_czas_ms = avg(TimeTaken) * 1000 by bin(TimeGenerated, 5m)

// CPU i pamięć maszyn
Perf
| where ObjectName in ("Processor", "Memory") and CounterName in ("% Processor Time", "% Used Memory")
| summarize avg(CounterValue) by Computer, CounterName, bin(TimeGenerated, 5m)
```

Przy pierwszym uruchomieniu dane w tabelach pojawiają się z opóźnieniem kilku minut.
Nazwy tabel zależą od trybu zapisu logów w Log Analytics. Jeśli którejś nie ma,
zajrzyj do `AzureDiagnostics`.
