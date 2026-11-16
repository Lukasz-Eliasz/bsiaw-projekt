from datetime import timedelta

import pytest
from sqlalchemy import select

from app.extensions import db
from app.models import PasswordResetToken
from app.timeutil import utcnow

from .conftest import PASSWORD, first_user, login, register

NEW_PASSWORD = "Zupelnie-nowe-haslo-2"


@pytest.fixture
def sent(monkeypatch):
    """Przechwytuje "wyslane e-maile" zamiast zapisywac je w logach."""
    messages = []
    monkeypatch.setattr("app.mail.send_password_reset", lambda email, link: messages.append((email, link)) or True)
    return messages


def request_reset(client, email="jan@example.com"):
    return client.post("/forgot-password", data={"email": email})


def token_path(sent):
    _, link = sent[-1]
    assert link.startswith("http://localhost:8080/reset-password/")
    return link.removeprefix("http://localhost:8080")


def test_pelny_reset_hasla(client, sent):
    register(client)
    request_reset(client)
    path = token_path(sent)

    response = client.post(path, data={"password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    assert response.status_code == 302

    assert login(client, password=PASSWORD).status_code == 401
    assert login(client, password=NEW_PASSWORD).status_code == 302


def test_token_przechowywany_jako_skrot(app, client, sent):
    register(client)
    request_reset(client)
    token = token_path(sent).rsplit("/", 1)[1]
    with app.app_context():
        record = db.session.scalar(select(PasswordResetToken))
    assert record.token_hash != token
    assert len(record.token_hash) == 64


def test_token_jest_jednorazowy(client, sent):
    register(client)
    request_reset(client)
    path = token_path(sent)
    client.post(path, data={"password": NEW_PASSWORD, "confirm": NEW_PASSWORD})

    response = client.post(path, data={"password": "Inne-dlugie-haslo-3", "confirm": "Inne-dlugie-haslo-3"})
    assert response.status_code == 302
    assert "/forgot-password" in response.headers["Location"]
    assert login(client, password=NEW_PASSWORD).status_code == 302


def test_wygasly_token_odrzucony(app, client, sent):
    register(client)
    request_reset(client)
    path = token_path(sent)
    with app.app_context():
        record = db.session.scalar(select(PasswordResetToken))
        record.expires_at = utcnow() - timedelta(seconds=1)
        db.session.commit()

    response = client.get(path)
    assert response.status_code == 302
    assert "/forgot-password" in response.headers["Location"]


def test_nowy_token_uniewaznia_poprzedni(client, sent):
    register(client)
    request_reset(client)
    old_path = token_path(sent)
    request_reset(client)
    assert client.get(old_path).status_code == 302
    assert client.get(token_path(sent)).status_code == 200


def test_losowy_token_odrzucony(client):
    response = client.get("/reset-password/zmyslony-token")
    assert response.status_code == 302


def test_brak_informacji_czy_konto_istnieje(client, sent):
    register(client)
    existing = request_reset(client, "jan@example.com")
    missing = request_reset(client, "nikt@example.com")
    assert existing.status_code == missing.status_code == 302
    assert len(sent) == 1   # wiadomosc tylko do istniejacego konta


def test_zmiana_hasla_wylogowuje_inne_sesje(app, client, sent):
    register(client)
    other_device = app.test_client()
    login(other_device)
    assert other_device.get("/dashboard").status_code == 200

    request_reset(client)
    client.post(token_path(sent), data={"password": NEW_PASSWORD, "confirm": NEW_PASSWORD})

    assert other_device.get("/dashboard").status_code == 302


def test_walidacja_nowego_hasla(app, client, sent):
    register(client)
    request_reset(client)
    response = client.post(token_path(sent), data={"password": "krotkie", "confirm": "krotkie"})
    assert response.status_code == 400
    assert first_user(app).session_version == 0


# --- Konto z wlaczonym 2FA -----------------------------------------------

def setup_2fa_and_request_reset(app, client, sent):
    from .test_two_factor import code, user_with_2fa

    recovery = user_with_2fa(app, client)
    request_reset(client)
    return token_path(sent), recovery, code


def test_reset_z_2fa_wymaga_kodu(app, client, sent):
    path, recovery, code = setup_2fa_and_request_reset(app, client, sent)
    assert "kod z aplikacji" in client.get(path).text

    # Bez kodu formularz nie przechodzi, a haslo sie nie zmienia.
    response = client.post(path, data={"password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    assert response.status_code == 400
    assert login(client, password=NEW_PASSWORD).status_code == 401


def test_reset_z_2fa_blednym_kodem(app, client, sent):
    path, recovery, code = setup_2fa_and_request_reset(app, client, sent)
    response = client.post(path, data={"password": NEW_PASSWORD, "confirm": NEW_PASSWORD, "code": "000000"})
    assert response.status_code == 401
    assert first_user(app).two_factor_failed_attempts == 1
    # Token nadal dziala, mozna poprawic kod.
    assert client.get(path).status_code == 200


def test_reset_z_2fa_kodem_z_aplikacji(app, client, sent):
    path, recovery, code = setup_2fa_and_request_reset(app, client, sent)
    response = client.post(path, data={"password": NEW_PASSWORD, "confirm": NEW_PASSWORD, "code": code(app, 1)})
    assert response.status_code == 302
    assert login(client, password=NEW_PASSWORD).headers["Location"] == "/login/2fa"


def test_reset_z_2fa_kodem_zapasowym(app, client, sent):
    path, recovery, code = setup_2fa_and_request_reset(app, client, sent)
    response = client.post(path, data={"password": NEW_PASSWORD, "confirm": NEW_PASSWORD, "code": recovery[0]})
    assert response.status_code == 302
    assert login(client, password=NEW_PASSWORD).status_code == 302


def test_powiadomienie_o_zmianie_hasla(client, sent, monkeypatch):
    notices = []
    monkeypatch.setattr("app.mail.send_security_notice", lambda email, what: notices.append((email, what)) or True)
    register(client)
    request_reset(client)
    client.post(token_path(sent), data={"password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    assert notices == [("jan@example.com", "Hasło do Twojego konta zostało zmienione.")]
