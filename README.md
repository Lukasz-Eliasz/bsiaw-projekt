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
| Uwierzytelnianie | Flask-Login, hasła hashowane Argon2id |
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

   W Azure App Service `SMTP_PASSWORD` nie jest wpisywany wprost, tylko pobierany
   z Key Vault.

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
  templates/      szablony HTML
  static/         arkusz stylów
migrations/       migracje bazy danych
tests/            testy automatyczne
db/init/          skrypt tworzący konto bazy dla aplikacji
nginx/            konfiguracja reverse proxy
```

## Zabezpieczenia

- Hasła są przechowywane wyłącznie jako hashe Argon2id z losową solą.
- Sesja opiera się na ciasteczku z atrybutami `HttpOnly`, `Secure` i `SameSite=Lax`,
  ważnym 30 minut. Po zalogowaniu tworzona jest nowa sesja.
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
  Kod QR jest obrazkiem z naszej domeny, więc działa z polityką CSP `default-src 'self'`.
- Wyłączenie weryfikacji dwuetapowej wymaga hasła i kodu.
- O zmianie hasła oraz włączeniu i wyłączeniu 2FA właściciel konta dostaje e-mail.
- Baza i aplikacja nie mają wystawionych portów; na zewnątrz dostępny jest tylko Nginx.
- Szczegóły błędów trafiają do logów serwera, a użytkownik widzi ogólny komunikat.
