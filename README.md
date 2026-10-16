# bsiaw-projekt

Projekt z przedmiotu „Bezpieczeństwo serwerów i aplikacji Web": aplikacja webowa
z rejestracją, logowaniem i stroną dostępną tylko dla zalogowanych użytkowników.

## Technologie

| Warstwa | Technologia |
|---|---|
| Aplikacja | Python 3.13, Flask |
| Baza danych | PostgreSQL 17 |
| ORM i migracje | SQLAlchemy, Alembic |
| Uwierzytelnianie | Flask-Login, hasła hashowane Argon2id |
| Formularze | Flask-WTF |
| Serwer | Gunicorn za Nginx |
| Uruchamianie | Docker Compose |

## Uruchomienie lokalne

Wymagany jest Docker z Docker Compose (na Windowsie i macOS: Docker Desktop).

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

   Losową wartość wygenerujesz poleceniem `openssl rand -hex 32`.
   Pliku `.env` nie commitujemy.

3. Zbuduj i uruchom kontenery:

   ```bash
   docker compose up -d --build
   ```

4. Otwórz http://localhost w przeglądarce.

Tabele w bazie tworzą się same przy starcie (kontener `migrate`).

## Strony

| Adres | Opis |
|---|---|
| `/` | Strona główna |
| `/register` | Rejestracja (e-mail i hasło) |
| `/login` | Logowanie |
| `/dashboard` | Panel użytkownika, tylko po zalogowaniu |
| `/logout` | Wylogowanie (tylko metodą POST) |
| `/health` | Stan połączenia z bazą |

## Struktura projektu

```
app/
  __init__.py     tworzenie aplikacji i podłączanie rozszerzeń
  config.py       konfiguracja ze zmiennych środowiskowych
  models.py       model użytkownika (ORM)
  forms.py        formularze i walidacja
  auth.py         rejestracja, logowanie, wylogowanie
  main.py         strona główna, panel, /health
  security.py     hashowanie haseł
  errors.py       strony błędów
  templates/      szablony HTML
  static/         arkusz stylów
migrations/       migracje bazy danych
db/init/          skrypt tworzący konto bazy dla aplikacji
nginx/            konfiguracja reverse proxy
```

## Zabezpieczenia

- Hasła są przechowywane wyłącznie jako hashe Argon2id z losową solą.
- Sesja opiera się na ciasteczku z atrybutami `HttpOnly`, `Secure` i `SameSite=Lax`,
  ważnym 30 minut. Po zalogowaniu tworzona jest nowa sesja.
- Wszystkie zapytania do bazy przechodzą przez ORM (zapytania parametryzowane).
- Każdy formularz, także wylogowanie, jest chroniony tokenem CSRF.
- Aplikacja łączy się z bazą jako konto z prawami tylko do odczytu i zapisu danych.
  Strukturę bazy zmienia wyłącznie kontener `migrate` z konta administratora.
- Komunikat przy błędnym logowaniu nie zdradza, czy konto istnieje.
- Baza i aplikacja nie mają wystawionych portów; na zewnątrz dostępny jest tylko Nginx.
- Szczegóły błędów trafiają do logów serwera, a użytkownik widzi ogólny komunikat.
