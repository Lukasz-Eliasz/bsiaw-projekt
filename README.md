# bsiaw-projekt

Projekt z przedmiotu „Bezpieczeństwo serwerów i aplikacji Web": aplikacja webowa
z rejestracją, logowaniem, resetem hasła, weryfikacją dwuetapową i stroną dostępną
tylko dla zalogowanych użytkowników.

## Technologie

| Warstwa | Technologia |
|---|---|
| Aplikacja | Python 3.13, Flask |
| Baza danych | PostgreSQL 17 |
| ORM i migracje | SQLAlchemy, Alembic |
| Uwierzytelnianie | Flask-Login, hasła: Argon2id z solą i pieprzem, polityka zxcvbn |
| Weryfikacja dwuetapowa | TOTP (pyotp), kody QR, kody zapasowe |
| Szyfrowanie sekretów 2FA | cryptography (Fernet) |
| Formularze | Flask-WTF |
| Serwer | Gunicorn za Nginx |
| Uruchamianie | Docker Compose |
| Testy | pytest |

## Uruchomienie lokalne

Wymagany jest Docker z Docker Compose.

1. Sklonuj repozytorium i wejdź do katalogu projektu:

   ```bash
   git clone https://github.com/Lukasz-Eliasz/bsiaw-projekt.git
   cd bsiaw-projekt
   ```

2. Utwórz plik `.env` na podstawie wzoru i zamień w nim wszystkie `zmien-mnie`
   na własne wartości:

   ```bash
   cp .env.example .env
   ```

   Losową wartość wygenerujesz poleceniem `openssl rand -hex 32`, a klucz
   `TWO_FACTOR_KEY` poleceniem `openssl rand -base64 32 | tr '+/' '-_'`.
   Pliku `.env` nie commitujemy.

3. Zbuduj i uruchom kontenery:

   ```bash
   docker compose up -d --build
   ```

4. Otwórz http://localhost w przeglądarce.

Tabele w bazie tworzą się same przy starcie.

## Strony

| Adres | Opis |
|---|---|
| `/` | Strona główna |
| `/register` | Rejestracja (e-mail i hasło) |
| `/login` | Logowanie |
| `/dashboard` | Panel użytkownika, tylko po zalogowaniu |
| `/logout` | Wylogowanie |
| `/login/2fa` | Drugi krok logowania: kod z aplikacji lub kod zapasowy |
| `/forgot-password` | Prośba o link do zmiany hasła |
| `/reset-password/<token>` | Ustawienie nowego hasła |
| `/account/2fa/setup` | Włączenie weryfikacji dwuetapowej |
| `/account/2fa/disable` | Wyłączenie weryfikacji dwuetapowej |
| `/account/2fa/recovery-codes` | Nowe kody zapasowe |
| `/account/password` | Zmiana hasła (obecne hasło, przy 2FA także kod) |
| `/admin/` | Panel administratora: role i blokowanie kont (rola admin + 2FA) |
| `/api/v1/recipes/<id>/comments` | API JSON komentarzy (GET, POST) |
| `/health` | Stan połączenia z bazą |

## Wiadomości e-mail

Aplikacja wysyła e-mailem linki do zmiany hasła oraz powiadomienia o zmianie hasła
i o włączeniu lub wyłączeniu weryfikacji dwuetapowej. Domyślnie, gdy w `.env` nie ma
ustawień SMTP, wiadomości trafiają do logów aplikacji:

```bash
docker compose logs app | grep "E-MAIL"
```

Żeby wysyłać prawdziwe e-maile, uzupełnij w `.env` zmienne `SMTP_*` i `MAIL_FROM`,
a potem uruchom `docker compose up -d`. Połączenie z serwerem pocztowym jest
szyfrowane przez STARTTLS.

### Azure Communication Services

W chmurze używamy usługi Azure Communication Services Email (płatność za wysłane
wiadomości, bez abonamentu). Konfiguracja w portalu Azure:

1. Utwórz zasób **Email Communication Services** i dodaj w nim domenę
   **Azure Managed Domain** (adres nadawcy `DoNotReply@<identyfikator>.azurecomm.net`).
   Domena zarządzana przez Azure ma niskie limity wysyłki, wystarczające do testów;
   po zakupie domeny można podłączyć własną.
2. Utwórz zasób **Communication Services** i w zakładce *Email → Domains*
   połącz go z domeną z kroku 1.
3. W Microsoft Entra ID zarejestruj aplikację (*App registrations*) i utwórz dla niej
   sekret klienta.
4. W zasobie Communication Services nadaj tej aplikacji rolę z uprawnieniami
   do wysyłki e-maili (*Access control (IAM)*).
5. Ustaw zmienne:

   | Zmienna | Wartość |
   |---|---|
   | `SMTP_HOST` | `smtp.azurecomm.net` |
   | `SMTP_PORT` | `587` |
   | `SMTP_USER` | `<nazwa zasobu ACS>.<Application ID>.<Tenant ID>` |
   | `SMTP_PASSWORD` | sekret klienta z kroku 3 |
   | `MAIL_FROM` | adres nadawcy z kroku 1 |

   W Azure `SMTP_PASSWORD` nie jest wpisywany wprost: Terraform zapisuje go w Key Vault
   (zmienna `smtp_password` w `terraform.tfvars`), a maszyny pobierają go przy starcie.

## Reset hasła

Na stronie logowania kliknij „Nie pamiętasz hasła?" i podaj adres e-mail konta.
Link do zmiany hasła jest jednorazowy i ważny 15 minut. Adres strony w linku
pochodzi ze zmiennej `APP_BASE_URL` w pliku `.env`.

Jeśli konto ma włączoną weryfikację dwuetapową, oprócz nowego hasła trzeba podać
kod z aplikacji albo kod zapasowy. Samo przejęcie skrzynki e-mail nie wystarcza
więc do przejęcia konta.

## Weryfikacja dwuetapowa

1. Po zalogowaniu wejdź w zakładkę **Konto** i w kafelku „Bezpieczeństwo” kliknij „Włącz”.
2. Zeskanuj kod QR aplikacją uwierzytelniającą (np. Google Authenticator,
   Microsoft Authenticator) i wpisz kod, który pokazuje.
3. Zapisz 10 kodów zapasowych. Aplikacja pokazuje je tylko raz.

Od tej chwili logowanie wymaga hasła i 6-cyfrowego kodu z aplikacji, który zmienia się
co 30 sekund. Bez telefonu można użyć jednego z kodów zapasowych; każdy działa raz.
Nowe kody zapasowe (unieważniające stare) wygenerujesz na stronie konta.

## Podgląd bazy danych

Baza nie ma wystawionego portu. Szybki podgląd z konsoli maszyny wirtualnej:

```bash
docker compose exec db psql -U bsiaw_admin -d bsiaw
```

Żeby oglądać bazę w PyCharmie (okno **Database**), uruchom na maszynie wirtualnej
przekaźnik, który udostępnia bazę tylko lokalnie na `127.0.0.1:5433`:

```bash
docker compose --profile db-access up -d db-access   # start
docker compose stop db-access                         # stop po pracy
```

W PyCharmie: **Database → + → Data Source → PostgreSQL**, w zakładce *General*
host `localhost`, port `5433`, baza `bsiaw`, użytkownik `bsiaw_app` i hasło
`APP_DB_PASSWORD` z `.env`, a w zakładce *SSH/SSL* włącz **Use SSH tunnel**
z danymi logowania do maszyny wirtualnej (tymi samymi co w PuTTY). W zakładce
*Options* zaznacz **Read-only**, żeby przypadkiem nie zmienić danych.

## Wdrożenie w Azure

Infrastrukturę (Terraform) i instrukcję wdrożenia krok po kroku opisuje
[`infra/README.md`](infra/README.md). Poniżej: co aplikacja potrzebuje od środowiska.

### Zmienne środowiskowe

Na maszynach w Azure Terraform ustawia (`infra/terraform/compute.tf`):

| Zmienna | Wartość | Po co |
|---|---|---|
| `DB_HOST` | `<serwer>.postgres.database.azure.com` | Adres Azure Database for PostgreSQL |
| `DB_USER`, `DB_PASSWORD` | konto `bsiaw_app` | Konto aplikacji, nie administratora |
| `DB_SSLMODE` | `verify-full` | Szyfrowane połączenie z bazą, ze sprawdzeniem certyfikatu i nazwy serwera |
| `DB_SSLROOTCERT` | `/etc/ssl/certs/ca-certificates.crt` | Zaufane urzędy certyfikacji z obrazu |
| `APP_BASE_URL` | `https://<adres aplikacji>` | Adres w linkach do resetu hasła |
| `SESSION_COOKIE_SECURE` | `true` | Ciasteczko tylko przez HTTPS |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | z Key Vault | Telemetria |
| `WEB_CONCURRENCY` | `2` | Liczba procesów Gunicorna |

Sekrety (`SECRET_KEY`, `TWO_FACTOR_KEY`, `DB_PASSWORD`, `SMTP_PASSWORD`,
`APPLICATIONINSIGHTS_CONNECTION_STRING`) maszyna pobiera przy starcie z Key Vault
swoją tożsamością zarządzaną i trzyma tylko w pamięci RAM (`/run`).

### Za Application Gateway

Aplikacja działa w zwykłym trybie `ProxyFix` (jedno zaufane proxy, `FRONT_DOOR_ID` puste):
adres klienta bierze z `X-Forwarded-For`, a protokół z `X-Forwarded-Proto`. Application
Gateway dopisuje adres klienta z portem, więc reguła przepisywania nagłówków usuwa port.
Podrobić tych nagłówków się nie da, bo NSG wpuszcza na port aplikacji tylko ruch
z podsieci Application Gateway.

Tryb Front Door (`FRONT_DOOR_ID`, nagłówek `X-Azure-FDID`) zostaje w kodzie na wypadek
subskrypcji, w której Front Door jest dostępny.

### Konto aplikacji w bazie

W zarządzanym PostgreSQL skrypty z `db/init` nie uruchamiają się same, a obraz nie
zawiera `psql`. Konto `bsiaw_app` tworzy polecenie aplikacji uruchamiane z konta
administratora (w Azure robi to zadanie migracji w `infra/terraform/jobs.tf`):

```bash
APP_DB_USER=bsiaw_app APP_DB_PASSWORD=<haslo> flask bootstrap-db   # DB_* = administrator
flask db upgrade
```

Polecenie można uruchamiać wielokrotnie; przy kolejnym razie tylko aktualizuje hasło
i uprawnienia. Migracje muszą działać z tego samego konta administratora, bo prawa
dla `bsiaw_app` dotyczą tabel tworzonych przez to konto.

### Logi zdarzeń bezpieczeństwa

Każde zdarzenie to jedna linia `SECURITY {json}` w logach aplikacji, np.:

```
SECURITY {"event": "login_failed", "ip": "203.0.113.7", "user_id": 12, "reason": "bad_password", "path": "/login"}
```

| Zdarzenie | Kiedy |
|---|---|
| `login_failed` | Złe hasło (`bad_password`) lub nieistniejące konto (`unknown_account`) |
| `login_success`, `logout`, `registration` | Udane logowanie, wylogowanie, rejestracja |
| `two_factor_failed`, `two_factor_locked` | Błędny kod 2FA, blokada po 5 błędach |
| `two_factor_recovery_code_used` | Użycie kodu zapasowego |
| `two_factor_enabled`, `two_factor_disabled`, `recovery_codes_regenerated` | Zmiany ustawień 2FA |
| `password_reset_requested`, `password_reset_completed`, `password_reset_invalid_token` | Reset hasła |
| `password_changed`, `password_change_bad_password`, `password_change_locked_out` | Zmiana hasła po zalogowaniu |
| `password_hash_upgraded` | Stary hash bez pieprzu przeliczony przy logowaniu |
| `access_denied`, `role_changed`, `account_blocked`, `account_unblocked`, `login_blocked_account` | Uprawnienia (RBAC) i blokady kont |
| `recipe_deleted_by_moderator`, `comment_deleted_by_moderator` | Moderacja treści |
| `api_origin_denied`, `api_validation_failed`, `api_bad_content_type`, `api_invalid_json` | Odrzucone żądania do API |
| `csrf_failed`, `http_403`, `http_413`, `forum_rate_limited` | Odrzucone żądania |
| `origin_access_denied` | Próba wejścia z pominięciem Front Doora |

W Application Insights pola zdarzenia są w `customDimensions`, np. nieudane logowania
z ostatniej godziny według adresu IP:

```kusto
traces
| where timestamp > ago(1h) and customDimensions.security_event == "login_failed"
| summarize proby = count() by ip = tostring(customDimensions.security_ip)
| order by proby desc
```

## Testy

Testy korzystają z bazy SQLite w pamięci, więc nie wymagają Dockera ani PostgreSQL.
W terminalu PyCharma, w katalogu projektu:

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
pytest
```

Na Linuksie i macOS środowisko aktywuje się poleceniem `source .venv/bin/activate`.

## Struktura projektu

```
app/
  __init__.py     tworzenie aplikacji i podłączanie rozszerzeń
  config.py       konfiguracja ze zmiennych środowiskowych
  models.py       modele użytkownika i tokenu resetu hasła
  forms.py        formularze i walidacja
  auth.py         rejestracja, logowanie, wylogowanie, reset hasła
  account.py      włączanie i wyłączanie weryfikacji dwuetapowej
  two_factor.py   weryfikacja dwuetapowa: TOTP, kod QR, kody zapasowe
  password_reset.py  tokeny resetu hasła
  mail.py         wysyłka e-maili przez SMTP albo do logów serwera
  main.py         strona główna, panel, /health
  security.py     hashowanie haseł
  errors.py       strony błędów
  security_headers.py  nagłówki bezpieczeństwa (CSP, HSTS, X-Frame-Options, cache)
  proxy.py        zaufanie do Nginx lokalnie albo do Azure Front Door w chmurze
  audit.py        dziennik zdarzeń bezpieczeństwa
  telemetry.py    Application Insights (włączane zmienną środowiskową)
  templates/      szablony HTML
  static/         arkusz stylów
migrations/       migracje bazy danych
tests/            testy automatyczne
db/init/          konto bazy dla aplikacji (app-user.psql, także dla Azure)
nginx/            konfiguracja reverse proxy
```

## Zabezpieczenia

- Hasła są przechowywane wyłącznie jako hashe Argon2id z losową solą i **pieprzem**:
  przed Argon2id hasło przechodzi przez HMAC-SHA256 z tajnym kluczem `PASSWORD_PEPPER`
  (w Azure sekret `app-password-pepper` w Key Vault, nigdy w bazie). Wykradziona sama baza
  nie wystarcza do łamania haseł słownikiem. Zapis `$pepper-v1$argon2id$...` ma numer wersji
  pieprzu; starsze hashe bez pieprzu są przeliczane przy najbliższym logowaniu
  (`app/security.py`). Utrata pieprzu = logowanie hasłem niemożliwe (zostaje reset).
- **Polityka haseł** (`app/password_policy.py`): co najmniej 12 znaków i ocena 4 w zxcvbn
  (≥ 10¹⁰ prób): odrzucane są popularne hasła, słowa ze słownika, układy klawiatury,
  powtórzenia, ciągi, nazwa serwisu oraz hasła z nazwą użytkownika lub adresem e-mail.
  Obowiązuje przy rejestracji, resecie i zmianie hasła. Zgodnie z NIST SP 800-63B (i
  ustaleniem z prowadzącym) nie wymuszamy okresowej zmiany hasła ani reguł typu
  „duża litera + cyfra + znak specjalny”.
- **Zmiana hasła** (`/account/password`): wymaga obecnego hasła (i kodu 2FA, gdy włączone),
  nowe hasło musi być inne niż obecne; inne urządzenia są wylogowywane, właściciel dostaje
  e-mail. 5 błędnych obecnych haseł z rzędu = wylogowanie; dodatkowo limit w WAF.
- Sesja opiera się na ciasteczku z atrybutami `HttpOnly`, `Secure` i `SameSite=Strict`,
  ważnym 30 minut. Po zalogowaniu tworzona jest nowa sesja.
- Przy `SameSite=Strict` przeglądarka nie wysyła ciasteczka po kliknięciu linku na obcej
  stronie. Taką nawigację (nagłówki `Sec-Fetch-Site: cross-site`, `Sec-Fetch-Mode: navigate`)
  aplikacja przeładowuje jednorazowo z własnej strony (meta refresh, bez JavaScriptu),
  więc użytkownik zostaje zalogowany, a sesja nie jest nadpisywana (`app/samesite.py`).
- Kontrola dostępu oparta na rolach (RBAC, `app/permissions.py`): `user` edytuje i usuwa
  tylko własne wpisy, `moderator` może też usuwać cudze przepisy i komentarze (ale ich
  nie edytuje), `admin` ma panel `/admin` (zmiana ról, blokowanie kont). Panel wymaga
  roli administratora **i** włączonej weryfikacji dwuetapowej; niezalogowany i zwykły
  użytkownik dostają 403. Dozwolone role pilnuje też baza (ograniczenie `CHECK`).
  Każda odmowa dostępu (`access_denied`), usunięcie cudzej treści i zmiana roli lub blokady
  trafia do dziennika zdarzeń bezpieczeństwa.
- Zablokowane konto nie może się zalogować, a jego sesje wygasają od razu
  (zwiększenie `session_version`). Administrator nie zmieni roli ani nie zablokuje siebie.
- Pierwszego administratora nadaje się poleceniem `flask set-role <email> admin`
  (lokalnie: `docker compose exec app flask set-role ...`; w Azure przez Bastion na
  maszynie: `sudo docker exec bsiaw flask set-role ...`).
- Komunikacja frontend ↔ API (`app/api.py`, `/api/v1/recipes/<id>/comments`, używane przez
  `static/comments.js` do dodawania komentarzy bez przeładowania strony):
  - **CORS / źródło żądania**: API odpowiada tylko własnemu źródłu strony i źródłom z
    `CORS_ALLOWED_ORIGINS` (domyślnie `APP_BASE_URL`). Obcy `Origin` (także w preflight
    `OPTIONS`) i żądanie oznaczone przez przeglądarkę jako wysłane z innej strony
    (`Sec-Fetch-Site`) dostają 403. Nigdy `Access-Control-Allow-Origin: *`; zawsze `Vary: Origin`.
  - **Format**: wymagany `Content-Type: application/json` (inaczej 415), treść musi być
    obiektem JSON (inaczej 400), limit 64 KB (413).
  - **Schemat** (pydantic, tryb strict): tylko znane pola (np. dopisane `user_id` czy `role`
    → 400), typy bez automatycznej konwersji, limity długości i zakresów; treść przechodzi
    tę samą sanityzację co formularze.
  - **Sesja i CSRF**: ciasteczko sesji (`SameSite=Strict`) i token CSRF w nagłówku `X-CSRFToken`.
  - **Odpowiedzi**: zawsze obiekt JSON, błędy w jednym formacie bez szczegółów technicznych
    i bez odsyłania danych wejściowych; frontend wstawia treść tylko przez `textContent`.
  - Odrzucone żądania (`api_origin_denied`, `api_validation_failed`, `api_bad_content_type`,
    `csrf_failed`) trafiają do dziennika zdarzeń bezpieczeństwa.
- Wszystkie zapytania do bazy przechodzą przez ORM.
- Każdy formularz, także wylogowanie, jest chroniony tokenem CSRF.
- Aplikacja łączy się z bazą jako konto z prawami tylko do odczytu i zapisu danych.
  Strukturę bazy zmienia wyłącznie kontener `migrate` z konta administratora.
- Komunikat przy błędnym logowaniu i przy prośbie o reset hasła nie zdradza,
  czy konto istnieje.
- Token resetu hasła ma 256 bitów losowości, jest jednorazowy, ważny 15 minut,
  a w bazie przechowywany jest tylko jego skrót SHA-256. Nowy token unieważnia poprzednie.
- Link do resetu jest budowany z adresu w konfiguracji, a nie z nagłówka `Host`,
  co chroni przed przechwyceniem tokenu przez podmieniony nagłówek.
- Zmiana hasła wylogowuje użytkownika ze wszystkich urządzeń.
- Weryfikacja dwuetapowa używa kodów TOTP (RFC 6238). Sekret TOTP ma 160 bitów
  losowości i jest przechowywany w bazie w postaci zaszyfrowanej kluczem
  `TWO_FACTOR_KEY` (Fernet), więc wyciek bazy lub kopii zapasowej go nie ujawnia.
- Każdy kod TOTP działa tylko raz: aplikacja zapamiętuje numer ostatnio użytego
  30-sekundowego okna. Akceptowane jest okno bieżące oraz po jednym sąsiednim,
  żeby niewielka różnica zegara w telefonie nie blokowała logowania.
- Po 5 błędnych kodach z rzędu drugi krok jest blokowany na 15 minut. Licznik jest
  wspólny dla logowania, resetu hasła, wyłączania 2FA i generowania kodów zapasowych.
- Kody zapasowe mają ok. 49 bitów losowości, są jednorazowe, a w bazie przechowywane
  są tylko ich skróty HMAC-SHA256.
- Strony z kodem QR i kodami zapasowymi mają nagłówek `Cache-Control: no-store`.
  Kod QR jest obrazkiem z naszej domeny, więc działa z polityką CSP `img-src 'self'`.
- Wyłączenie weryfikacji dwuetapowej wymaga hasła i kodu.
- O zmianie hasła oraz włączeniu i wyłączeniu 2FA właściciel konta dostaje e-mail.
- Baza i aplikacja nie mają wystawionych portów; na zewnątrz dostępny jest tylko Nginx.
- Nagłówki bezpieczeństwa ustawia sama aplikacja, więc działają tak samo lokalnie
  i w Azure: `Content-Security-Policy` w modelu „domyślnie nic” (`default-src 'none'`
  i jawnie `script-src`, `style-src`, `img-src`, `font-src`, `connect-src` = `'self'`,
  `frame-src`/`object-src`/`frame-ancestors` = `'none'`, bez `unsafe-inline`/`unsafe-eval`,
  plus Trusted Types), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`,
  `Cross-Origin-Resource-Policy`, `Cross-Origin-Embedder-Policy`, a przy HTTPS także HSTS
  (`max-age=31536000; includeSubDomains; preload`). W Azure ten sam nagłówek HSTS
  dokleja Application Gateway, a `srodowisko.sh` sprawdza go po każdym włączeniu i wdrożeniu.
- Strony aplikacji mają `Cache-Control: no-store`, więc nie trafiają do cache
  przeglądarki ani Front Doora; pliki statyczne są cache'owane przez godzinę.
- Limit rozmiaru żądania to 64 KB (kod 413).
- W Azure aplikacja przyjmuje wyłącznie ruch z naszego Front Doora (nagłówek
  `X-Azure-FDID`), więc nie da się ominąć WAF, wchodząc pod adres `*.azurewebsites.net`.
- Połączenie z bazą w Azure jest szyfrowane (TLS, zmienne `DB_SSLMODE`, `DB_SSLROOTCERT`).
- Zdarzenia bezpieczeństwa (nieudane logowania, błędne kody 2FA, blokady, błędy CSRF,
  odmowy dostępu) trafiają do logów jako osobne wpisy, bez haseł, kodów i adresów e-mail.
- Szczegóły błędów trafiają do logów serwera, a użytkownik widzi ogólny komunikat.

## Proces CI/CD

Pipeline jest w `.github/workflows/cicd.yml` (GitHub Actions) i uruchamia się sam:

- **pull request do `main`**: etapy 1–3, bez dostępu do Azure,
- **push do `main`** (scalenie PR): etapy 1–6, z wdrożeniem na produkcję.

```mermaid
flowchart LR
    A[Commit i pull request] --> B[1. Testy jednostkowe\npytest + Bandit]
    M[Scalenie do main] --> B
    B --> C[2. Budowa obrazu\nDocker]
    C --> D[3. Srodowisko dev\nTrivy, testy integracyjne,\nOWASP ZAP, wydajnosc]
    D -->|tylko push do main| E[4. Wersja vX.Y.Z\ntag w Git]
    E --> F[5. Logowanie OIDC,\npush do ACR, podpis cosign]
    F --> G[Terraform + restart\nmaszyn po kolei]
    G --> H[6. Powiadomienie\nDiscord]
```

| Etap | Co robi |
|---|---|
| 1. Testy jednostkowe i analiza kodu | `pytest` (wszystkie testy) i Bandit; błąd o ważności średniej lub wyższej przerywa pipeline |
| 2. Budowa obrazu | `docker build`; obraz zapisany jako artefakt i używany w kolejnych etapach bez ponownej budowy |
| 3. Testy w środowisku dev | Trivy (podatności CRITICAL/HIGH z dostępną poprawką przerywają pipeline), `docker compose` z PostgreSQL i Nginx, `ci/integration_test.py`, OWASP ZAP baseline, `ci/perf_test.py` |
| 4. Wersja | `ci/next-version.sh`: kolejny tag `vX.Y.Z` (`#minor` lub `#major` w treści commita zmienia wyższy numer) |
| 5. Wdrożenie | workflow „Srodowisko Azure”, akcja `wdroz`: push obrazu do ACR, podpis i weryfikacja cosign, Terraform i restart maszyn po kolei. Przy wyłączonym środowisku wersja jest tylko publikowana i zapisywana, a uruchamia ją najbliższe `wlacz` |
| 6. Powiadomienie | wiadomość na Discordzie, jeśli ustawiony jest sekret `DISCORD_WEBHOOK` |

Wdrożyć może tylko gałąź `main`: tożsamość `id-github-bsiaw` w Azure ufa wyłącznie
tokenom OIDC z tej gałęzi, więc workflow uruchomiony z innej gałęzi nie zaloguje się do Azure.
Pipeline nie przechowuje żadnych haseł do chmury; środowisko dev dostaje losowe hasła
generowane przy każdym uruchomieniu.
