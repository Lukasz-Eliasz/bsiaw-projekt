"""Przygotowanie do chmury: naglowki, tryb Front Door, logi bezpieczenstwa, konfiguracja bazy."""
import json
import logging

import pytest

from app.extensions import db
from app.models import Recipe

from .conftest import PASSWORD, _build, login, make_config, register

FDID = "a0a0a0a0-bbbb-cccc-dddd-e1e1e1e1e1e1"
FD_HEADERS = {"X-Azure-FDID": FDID, "X-Azure-ClientIP": "203.0.113.7", "X-Forwarded-Proto": "https"}


def security_events(caplog) -> list[dict]:
    return [
        json.loads(r.getMessage().removeprefix("SECURITY "))
        for r in caplog.records
        if r.name == "app.security"
    ]


@pytest.fixture
def fd_app():
    yield from _build(make_config(FRONT_DOOR_ID=FDID))


# --- Naglowki bezpieczenstwa ---------------------------------------------

def test_csp_domyslnie_nic_i_jawne_zrodla(client):
    directives = dict(
        part.strip().split(" ", 1) for part in client.get("/").headers["Content-Security-Policy"].split(";")
    )
    assert directives["default-src"] == "'none'"
    for name in ("script-src", "style-src", "img-src", "font-src", "connect-src", "form-action", "base-uri"):
        assert directives[name] == "'self'", name
    for name in ("frame-src", "object-src", "frame-ancestors"):
        assert directives[name] == "'none'", name
    # Zadnych wyjatkow oslabiajacych ochrone przed XSS.
    assert "unsafe" not in client.get("/").headers["Content-Security-Policy"]


def test_naglowki_bezpieczenstwa(client):
    response = client.get("/")
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert response.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert response.headers["Cross-Origin-Embedder-Policy"] == "require-corp"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "same-origin"
    assert response.headers["Cache-Control"] == "no-store"


def test_hsts_tylko_przez_https(client):
    assert "Strict-Transport-Security" not in client.get("/").headers
    secure = client.get("/", base_url="https://localhost")
    assert secure.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains; preload"


def test_hsts_za_proxy_z_x_forwarded_proto(client):
    # Na produkcji TLS konczy sie na Application Gateway; aplikacja rozpoznaje HTTPS
    # po naglowku X-Forwarded-Proto (ProxyFix), wiec tez wysyla HSTS.
    response = client.get("/", headers={"X-Forwarded-Proto": "https"})
    assert "preload" in response.headers["Strict-Transport-Security"]


@pytest.mark.parametrize(
    "seconds, subdomains, preload, expected",
    [
        (0, True, True, None),                                      # HSTS wylaczone
        (31536000, False, True, "max-age=31536000"),                # preload wymaga includeSubDomains
        (86400, True, True, "max-age=86400; includeSubDomains"),    # preload wymaga co najmniej roku
        (31536000, True, False, "max-age=31536000; includeSubDomains"),
        (63072000, True, True, "max-age=63072000; includeSubDomains; preload"),
    ],
)
def test_wartosc_naglowka_hsts(seconds, subdomains, preload, expected):
    from app.security_headers import hsts_header_value

    assert hsts_header_value(seconds, subdomains, preload) == expected


def test_pliki_statyczne_w_cache(client):
    response = client.get("/static/style.css")
    assert response.status_code == 200
    assert "no-store" not in response.headers.get("Cache-Control", "")
    assert "max-age=3600" in response.headers["Cache-Control"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"


# --- Tryb Front Door -----------------------------------------------------

def test_bez_front_doora_odrzucone(fd_app, caplog):
    client = fd_app.test_client()
    with caplog.at_level(logging.WARNING, logger="app.security"):
        assert client.get("/").status_code == 403
        assert client.get("/", headers={"X-Azure-FDID": "inny-front-door"}).status_code == 403
    assert security_events(caplog)[0]["event"] == "origin_access_denied"


def test_przez_front_door_przepuszczone(fd_app):
    client = fd_app.test_client()
    response = client.get("/", headers=FD_HEADERS)
    assert response.status_code == 200
    # X-Forwarded-Proto: https od App Service, wiec aplikacja wie, ze jest za HTTPS.
    assert "Strict-Transport-Security" in response.headers


def test_health_bez_naglowka(fd_app):
    client = fd_app.test_client()
    assert client.get("/health").status_code == 200
    assert client.post("/health").status_code == 403


def test_adres_klienta_z_front_doora(fd_app, caplog):
    client = fd_app.test_client()
    spoofed = {**FD_HEADERS, "X-Forwarded-For": "6.6.6.6"}
    with caplog.at_level(logging.INFO, logger="app.security"):
        client.post("/login", data={"email": "nikt@example.com", "password": "zle-haslo-x"}, headers=spoofed)
    event = security_events(caplog)[-1]
    assert event["event"] == "login_failed"
    assert event["ip"] == "203.0.113.7"   # z X-Azure-ClientIP, nie z podrobionego X-Forwarded-For


def test_lokalnie_proxyfix_za_nginx(client, caplog):
    with caplog.at_level(logging.INFO, logger="app.security"):
        client.post("/login", data={"email": "nikt@example.com", "password": "zle-haslo-x"},
                    headers={"X-Forwarded-For": "198.51.100.4"})
    assert security_events(caplog)[-1]["ip"] == "198.51.100.4"


# --- Logi bezpieczenstwa -------------------------------------------------

def test_log_nieudanego_logowania(client, caplog):
    register(client)
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="app.security"):
        login(client, password="zle-haslo-zle")
        login(client, email="nikt@example.com")
        login(client)
    events = security_events(caplog)
    assert [e["event"] for e in events] == ["login_failed", "login_failed", "login_success"]
    assert events[0]["reason"] == "bad_password" and events[0]["user_id"] == 1
    assert events[1]["reason"] == "unknown_account" and "user_id" not in events[1]
    # W logach nie ma hasel ani adresow e-mail.
    text = caplog.text
    assert PASSWORD not in text and "zle-haslo-zle" not in text and "@example.com" not in text


def test_log_blednych_kodow_2fa_i_blokady(app, client, caplog):
    from .test_two_factor import user_with_2fa

    user_with_2fa(app, client)
    login(client)
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="app.security"):
        for _ in range(5):
            client.post("/login/2fa", data={"code": "000000"})
    names = [e["event"] for e in security_events(caplog)]
    assert names.count("two_factor_failed") == 5
    assert names[-1] == "two_factor_locked"


def test_log_csrf(csrf_app, caplog):
    client = csrf_app.test_client()
    with caplog.at_level(logging.WARNING, logger="app.security"):
        assert client.post("/login", data={"email": "a@b.pl", "password": "x"}).status_code == 400
    assert security_events(caplog)[-1]["event"] == "csrf_failed"


# --- Limity --------------------------------------------------------------

def test_limit_rozmiaru_zadania(client):
    register(client)
    login(client)
    response = client.post("/forum/", data={"category": "Zupy", "title": "Zupa", "content": "x" * 70_000})
    assert response.status_code == 413


def test_ogromny_parent_id_nie_daje_bledu_500(client, app):
    register(client)
    login(client)
    with app.app_context():
        recipe = Recipe(user_id=1, category="Zupy", title="Rosół", content="Gotować trzy godziny na wolnym ogniu.")
        db.session.add(recipe)
        db.session.commit()
        recipe_id = recipe.id
    response = client.post(
        f"/forum/{recipe_id}",
        data={"content": "Świetny przepis!", "parent_id": "99999999999999999999"},
    )
    assert response.status_code != 500


# --- Konfiguracja bazy ---------------------------------------------------

def test_tls_do_bazy_ze_zmiennych(monkeypatch):
    from app import config

    for name, value in {
        "SECRET_KEY": "x", "TWO_FACTOR_KEY": "x", "PASSWORD_PEPPER": "p" * 32, "DB_USER": "u", "DB_PASSWORD": "p",
        "DB_NAME": "bsiaw", "DB_SSLMODE": "verify-full", "DB_SSLROOTCERT": "system",
    }.items():
        monkeypatch.setenv(name, value)
    uri = config.from_environment()["SQLALCHEMY_DATABASE_URI"]
    assert uri.query == {"sslmode": "verify-full", "sslrootcert": "system"}


def test_bez_zmiennych_tls_domyslne_polaczenie(monkeypatch):
    from app import config

    for name in ("DB_SSLMODE", "DB_SSLROOTCERT"):
        monkeypatch.delenv(name, raising=False)
    for name, value in {"SECRET_KEY": "x", "TWO_FACTOR_KEY": "x", "PASSWORD_PEPPER": "p" * 32, "DB_USER": "u", "DB_PASSWORD": "p", "DB_NAME": "b"}.items():
        monkeypatch.setenv(name, value)
    assert config.from_environment()["SQLALCHEMY_DATABASE_URI"].query == {}


def test_formularze_dzialaja_za_front_doorem():
    """Za Front Doorem aplikacja dostaje Host *.azurewebsites.net, a przegladarka wysyla
    Referer z domena publiczna. Ochrona CSRF przy HTTPS porownuje jedno z drugim."""
    for app in _build(make_config(FRONT_DOOR_ID=FDID, WTF_CSRF_ENABLED=True)):
        client = app.test_client()
        headers = {**FD_HEADERS, "X-Forwarded-Host": "forum.example.pl"}
        page = client.get("/login", base_url="https://bsiaw-app.azurewebsites.net", headers=headers)
        from .conftest import csrf_token

        response = client.post(
            "/login",
            base_url="https://bsiaw-app.azurewebsites.net",
            data={"csrf_token": csrf_token(page.text), "email": "nikt@example.com", "password": "zle-haslo-12"},
            headers={**headers, "Referer": "https://forum.example.pl/login"},
        )
        # 401 = formularz przyjety, tylko dane logowania zle; 400 oznaczaloby odrzucenie CSRF.
        assert response.status_code == 401
