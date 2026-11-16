import re
import time
from datetime import timedelta

import pyotp
import pytest
from sqlalchemy import select

from app.extensions import db
from app.models import RecoveryCode
from app.timeutil import utcnow

from .conftest import PASSWORD, first_user, login, register, update_user


@pytest.fixture(autouse=True)
def notices(monkeypatch):
    """Przechwytuje powiadomienia e-mail o zmianach zabezpieczen."""
    sent = []
    monkeypatch.setattr("app.mail.send_security_notice", lambda email, what: sent.append(what) or True)
    return sent


def secret_of(app) -> str:
    from app import two_factor

    with app.app_context():
        return two_factor._decrypt(first_user(app).totp_secret)


def code(app, offset: int = 0) -> str:
    """Kod TOTP z przesunieciem o `offset` okien 30-sekundowych."""
    return pyotp.TOTP(secret_of(app)).at(time.time() + 30 * offset)


def enable_2fa(app, client) -> list[str]:
    """Wlacza 2FA i zwraca kody zapasowe pokazane uzytkownikowi."""
    client.get("/account/2fa/setup")
    response = client.post("/account/2fa/setup", data={"code": code(app)})
    assert response.status_code == 200
    return re.findall(r"<code>([A-Z0-9]{5}-[A-Z0-9]{5})</code>", response.text)


def user_with_2fa(app, client) -> list[str]:
    register(client)
    login(client)
    codes = enable_2fa(app, client)
    client.post("/logout")
    return codes


def wrong(value: str) -> str:
    return f"{(int(value) + 1) % 1_000_000:06d}"


# --- Wlaczanie -----------------------------------------------------------

def test_wlaczenie_wymaga_kodu_z_aplikacji(app, client, notices):
    register(client)
    login(client)
    page = client.get("/account/2fa/setup")
    assert page.status_code == 200
    assert page.headers["Cache-Control"] == "no-store"
    assert not first_user(app).two_factor_enabled

    client.post("/account/2fa/setup", data={"code": code(app)})
    assert first_user(app).two_factor_enabled
    assert "Włączona" in client.get("/dashboard").text
    assert len(notices) == 1


def test_bledny_kod_nie_wlacza_2fa(app, client):
    register(client)
    login(client)
    client.get("/account/2fa/setup")
    response = client.post("/account/2fa/setup", data={"code": wrong(code(app))})
    assert response.status_code == 400
    assert not first_user(app).two_factor_enabled


def test_sekret_zaszyfrowany_w_bazie(app, client):
    register(client)
    login(client)
    client.get("/account/2fa/setup")
    stored = first_user(app).totp_secret
    secret = secret_of(app)
    assert len(secret) == 32 and secret not in stored   # w bazie nie ma sekretu otwartym tekstem


def test_kod_qr(app, client):
    register(client)
    login(client)
    client.get("/account/2fa/setup")
    response = client.get("/account/2fa/qr.svg")
    assert response.status_code == 200
    assert response.mimetype == "image/svg+xml"
    assert response.headers["Cache-Control"] == "no-store"
    assert b"<svg" in response.data


def test_kod_qr_niedostepny_po_wlaczeniu(app, client):
    user_with_2fa(app, client)
    login(client)
    client.post("/login/2fa", data={"code": code(app, 1)})
    assert client.get("/account/2fa/qr.svg").status_code == 404


def test_kody_zapasowe_jako_skroty(app, client):
    codes = user_with_2fa(app, client)
    assert len(codes) == 10 and len(set(codes)) == 10
    with app.app_context():
        hashes = db.session.scalars(select(RecoveryCode.code_hash)).all()
    assert len(hashes) == 10
    assert all(len(h) == 64 for h in hashes)
    assert not set(c.replace("-", "") for c in codes) & set(hashes)


# --- Logowanie -----------------------------------------------------------

def test_samo_haslo_nie_wystarcza(app, client):
    user_with_2fa(app, client)
    response = login(client)
    assert response.headers["Location"] == "/login/2fa"
    assert client.get("/dashboard").status_code == 302


def test_logowanie_z_kodem(app, client):
    user_with_2fa(app, client)
    login(client)
    response = client.post("/login/2fa", data={"code": code(app, 1)})
    assert response.headers["Location"] == "/forum/"
    assert client.get("/dashboard").status_code == 200


def test_bledny_kod(app, client):
    user_with_2fa(app, client)
    login(client)
    response = client.post("/login/2fa", data={"code": wrong(code(app, 1))})
    assert response.status_code == 401
    assert "Nieprawidłowy kod." in response.text
    assert client.get("/dashboard").status_code == 302


def test_kod_jest_jednorazowy(app, client):
    user_with_2fa(app, client)
    login(client)
    used = code(app, 1)
    client.post("/login/2fa", data={"code": used})
    client.post("/logout")

    login(client)
    assert client.post("/login/2fa", data={"code": used}).status_code == 401


def test_kod_z_odleglego_okna_odrzucony(app, client):
    user_with_2fa(app, client)
    login(client)
    assert client.post("/login/2fa", data={"code": code(app, -5)}).status_code == 401


def test_kod_zapasowy_dziala_raz(app, client):
    codes = user_with_2fa(app, client)
    login(client)
    assert client.post("/login/2fa", data={"code": codes[0].lower()}).status_code == 302
    client.post("/logout")

    login(client)
    assert client.post("/login/2fa", data={"code": codes[0]}).status_code == 401
    assert client.post("/login/2fa", data={"code": codes[1]}).status_code == 302
    assert "Pozostałe kody zapasowe: 8 z 10" in client.get("/dashboard").text


def test_piec_bledow_blokuje_drugi_krok(app, client):
    user_with_2fa(app, client)
    login(client)
    good = code(app, 1)
    for _ in range(4):
        assert client.post("/login/2fa", data={"code": wrong(good)}).status_code == 401
    response = client.post("/login/2fa", data={"code": wrong(good)})
    assert response.headers["Location"].endswith("/login")
    assert first_user(app).two_factor_locked_until is not None

    # W czasie blokady nawet poprawny kod nie dziala.
    login(client)
    response = client.post("/login/2fa", data={"code": good})
    assert response.headers["Location"].endswith("/login")
    assert client.get("/dashboard").status_code == 302

    # Po uplywie blokady mozna sie zalogowac.
    update_user(app, two_factor_locked_until=utcnow() - timedelta(seconds=1))
    login(client)
    assert client.post("/login/2fa", data={"code": good}).headers["Location"] == "/forum/"


def test_krok_2fa_bez_hasla_niedostepny(client):
    response = client.get("/login/2fa")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_krok_2fa_wygasa(app, client):
    user_with_2fa(app, client)
    login(client)
    with client.session_transaction() as s:
        s["2fa_deadline"] = time.time() - 1
    response = client.post("/login/2fa", data={"code": code(app, 1)})
    assert response.headers["Location"].endswith("/login")


# --- Wylaczanie i nowe kody zapasowe -------------------------------------

def logged_in_with_2fa(app, client) -> list[str]:
    codes = user_with_2fa(app, client)
    login(client)
    client.post("/login/2fa", data={"code": code(app, 1)})
    return codes


def test_wylaczenie_wymaga_hasla_i_kodu(app, client, notices):
    codes = logged_in_with_2fa(app, client)
    assert client.post("/account/2fa/disable", data={"password": "zle-haslo-zle", "code": codes[0]}).status_code == 401
    assert client.post("/account/2fa/disable", data={"password": PASSWORD, "code": "000000"}).status_code == 401
    assert first_user(app).two_factor_enabled

    assert client.post("/account/2fa/disable", data={"password": PASSWORD, "code": codes[0]}).status_code == 302
    user = first_user(app)
    assert not user.two_factor_enabled and user.totp_secret is None
    with app.app_context():
        assert db.session.scalar(select(RecoveryCode)) is None
    assert notices[-1].startswith("Na Twoim koncie wyłączono")


def test_ponowne_wlaczenie_daje_nowy_sekret(app, client):
    codes = logged_in_with_2fa(app, client)
    old = secret_of(app)
    client.post("/account/2fa/disable", data={"password": PASSWORD, "code": codes[0]})
    client.get("/account/2fa/setup")
    assert secret_of(app) != old


def test_nowe_kody_zapasowe_uniewazniaja_stare(app, client):
    old_codes = logged_in_with_2fa(app, client)
    response = client.post("/account/2fa/recovery-codes", data={"code": old_codes[0]})
    assert response.status_code == 200
    new_codes = re.findall(r"<code>([A-Z0-9]{5}-[A-Z0-9]{5})</code>", response.text)
    assert len(new_codes) == 10
    client.post("/logout")

    login(client)
    assert client.post("/login/2fa", data={"code": old_codes[1]}).status_code == 401
    assert client.post("/login/2fa", data={"code": new_codes[0]}).status_code == 302


# --- Wysylka przez SMTP --------------------------------------------------

def test_wysylka_przez_smtp(monkeypatch):
    from .conftest import _build, make_config

    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, context):
            sent.append(("starttls",))

        def login(self, user, password):
            sent.append(("login", user))

        def send_message(self, message):
            sent.append(("send", message["To"], message.get_content()))

    monkeypatch.setattr("app.mail.smtplib.SMTP", FakeSMTP)
    config = make_config(SMTP_HOST="smtp.azurecomm.net", SMTP_PORT=587, SMTP_USER="zasob.aplikacja.tenant",
                         SMTP_PASSWORD="x", MAIL_FROM="DoNotReply@example.azurecomm.net")
    for app in _build(config):
        from app import mail
        with app.app_context():
            assert mail.send_password_reset("jan@example.com", "https://example.com/reset-password/abc")

    assert sent[0] == ("connect", "smtp.azurecomm.net", 587)
    assert ("starttls",) in sent   # polaczenie szyfrowane przed logowaniem
    assert sent.index(("starttls",)) < sent.index(("login", "zasob.aplikacja.tenant"))
    assert sent[-1][1] == "jan@example.com" and "reset-password/abc" in sent[-1][2]
