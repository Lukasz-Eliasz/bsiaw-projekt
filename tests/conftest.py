import re

import pytest

from app import create_app
from app.extensions import db

PASSWORD = "Bardzo-dlugie-haslo-1"


def make_config(**overrides) -> dict:
    """Konfiguracja testowa: baza SQLite w pamieci, wiec testy nie wymagaja PostgreSQL ani Dockera."""
    config = {
        "TESTING": True,
        "SECRET_KEY": "klucz-testowy",
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "WTF_CSRF_ENABLED": False,
        "SESSION_COOKIE_SECURE": False,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "APP_BASE_URL": "http://localhost:8080",
        "TWO_FACTOR_KEY": "uVJ4cbbdwqP6mF3Rk-2V4m5JxWzI1rgLq5S0bJ6zg1E=",
    }
    config.update(overrides)
    return config


def _build(config):
    app = create_app(config)
    with app.app_context():
        db.create_all()
    # Kontekst nie jest trzymany przez caly test: kazde zadanie dostaje wlasny,
    # tak jak na prawdziwym serwerze.
    yield app
    with app.app_context():
        db.drop_all()


def first_user(app):
    from sqlalchemy import select
    from app.models import User

    with app.app_context():
        return db.session.scalar(select(User))


def update_user(app, **fields):
    from sqlalchemy import select
    from app.models import User

    with app.app_context():
        user = db.session.scalar(select(User))
        for name, value in fields.items():
            setattr(user, name, value)
        db.session.commit()


@pytest.fixture
def app():
    yield from _build(make_config())


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def csrf_app():
    yield from _build(make_config(WTF_CSRF_ENABLED=True))


def register(client, email="jan@example.com", password=PASSWORD, confirm=None, username=None):
    return client.post(
        "/register",
        data={
            "username": username if username is not None else email.split("@")[0].replace("+", "-"),
            "email": email,
            "password": password,
            "confirm": password if confirm is None else confirm,
        },
    )


def login(client, email="jan@example.com", password=PASSWORD, next_url=None):
    url = "/login" if next_url is None else f"/login?next={next_url}"
    return client.post(url, data={"email": email, "password": password})


def csrf_token(html: str) -> str:
    return re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html).group(1)
