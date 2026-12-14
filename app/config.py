import os
from datetime import timedelta

from sqlalchemy import URL


def _env_flag(name: str, default: bool) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    return value in ("1", "true", "yes")


def _db_query() -> dict:
    """Parametry TLS polaczenia z baza. W Azure PostgreSQL wymaga szyfrowanego polaczenia."""
    query = {}
    if os.environ.get("DB_SSLMODE"):
        query["sslmode"] = os.environ["DB_SSLMODE"]          # np. require albo verify-full
    if os.environ.get("DB_SSLROOTCERT"):
        query["sslrootcert"] = os.environ["DB_SSLROOTCERT"]  # np. system (systemowe CA)
    return query


def from_environment() -> dict:
    """Cala konfiguracja pochodzi ze zmiennych srodowiskowych, nic nie jest wpisane w kodzie."""
    return {
        "SECRET_KEY": os.environ["SECRET_KEY"],
        # URL.create sam koduje znaki specjalne w hasle.
        "SQLALCHEMY_DATABASE_URI": URL.create(
            "postgresql+psycopg",
            username=os.environ["DB_USER"],
            password=os.environ["DB_PASSWORD"],
            host=os.environ.get("DB_HOST", "db"),
            port=int(os.environ.get("DB_PORT", "5432")),
            database=os.environ["DB_NAME"],
            query=_db_query(),
        ),
        # pool_pre_ping: restart bazy nie wywraca aplikacji.
        "SQLALCHEMY_ENGINE_OPTIONS": {"pool_pre_ping": True},
        # Ciasteczko sesji tylko przez HTTPS. HttpOnly i SameSite=Strict ustawia create_app.
        "SESSION_COOKIE_SECURE": _env_flag("SESSION_COOKIE_SECURE", True),
        "PERMANENT_SESSION_LIFETIME": timedelta(minutes=30),
        # ID profilu Azure Front Door (naglowek X-Azure-FDID). Ustawione: aplikacja przyjmuje
        # tylko ruch z Front Doora. Puste: tryb lokalny za Nginx. Opis w app/proxy.py.
        "FRONT_DOOR_ID": os.environ.get("FRONT_DOOR_ID", "").strip(),
        # Ile sekund przegladarka ma pamietac, zeby laczyc sie tylko po HTTPS (0 = wylaczone).
        "HSTS_SECONDS": int(os.environ.get("HSTS_SECONDS") or "31536000"),
        "HSTS_INCLUDE_SUBDOMAINS": _env_flag("HSTS_INCLUDE_SUBDOMAINS", True),
        "HSTS_PRELOAD": _env_flag("HSTS_PRELOAD", True),
        # Adres strony uzywany w linkach do resetu hasla. Nie budujemy go z naglowka Host,
        # bo atakujacy moglby go podmienic i przechwycic token (password reset poisoning).
        "APP_BASE_URL": os.environ.get("APP_BASE_URL", "http://localhost:8080").rstrip("/"),
        # Zrodla (scheme://host[:port]), z ktorych przegladarka moze wywolywac API (app/api.py).
        # Puste: tylko APP_BASE_URL. Kilka po przecinku.
        "CORS_ALLOWED_ORIGINS": os.environ.get("CORS_ALLOWED_ORIGINS", "").strip(),
        # Klucz do szyfrowania sekretow TOTP i skrotow kodow zapasowych (klucz Fernet).
        # Wygenerujesz go poleceniem:
        # python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
        "TWO_FACTOR_KEY": os.environ["TWO_FACTOR_KEY"],
        # Pieprz hasel (app/security.py): tajny klucz HMAC, co najmniej 32 znaki, tylko w
        # Key Vault / .env, nigdy w bazie. Zmiana lub utrata blokuje logowanie wszystkim
        # kontom z pieprzem (zostaje reset hasla). Wygenerujesz go: openssl rand -hex 32
        "PASSWORD_PEPPER": os.environ["PASSWORD_PEPPER"],
        # Wysylka e-maili. Puste SMTP_HOST: wiadomosci trafiaja do logow serwera.
        "SMTP_HOST": os.environ.get("SMTP_HOST", ""),
        "SMTP_PORT": int(os.environ.get("SMTP_PORT") or "587"),
        "SMTP_USER": os.environ.get("SMTP_USER", ""),
        "SMTP_PASSWORD": os.environ.get("SMTP_PASSWORD", ""),
        "MAIL_FROM": os.environ.get("MAIL_FROM") or os.environ.get("SMTP_USER", ""),
    }
