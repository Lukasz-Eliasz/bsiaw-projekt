import os
from datetime import timedelta

from sqlalchemy import URL


def _env_flag(name: str, default: bool) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    return value in ("1", "true", "yes")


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
        ),
        # pool_pre_ping: restart bazy nie wywraca aplikacji.
        "SQLALCHEMY_ENGINE_OPTIONS": {"pool_pre_ping": True},
        # Ciasteczko sesji:
        "SESSION_COOKIE_HTTPONLY": True,   # niedostepne dla JavaScriptu (ochrona przed kradzieza przez XSS)
        "SESSION_COOKIE_SAMESITE": "Lax",  # nie jest wysylane w zadaniach POST z obcych stron
        "SESSION_COOKIE_SECURE": _env_flag("SESSION_COOKIE_SECURE", True),  # tylko przez HTTPS
        "PERMANENT_SESSION_LIFETIME": timedelta(minutes=30),
    }
