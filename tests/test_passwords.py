"""Hasla: polityka (zxcvbn), pieprz przed Argon2id, zmiana hasla po zalogowaniu."""
import json

import pytest
from argon2 import PasswordHasher

from app.password_policy import CONTAINS_PERSONAL, TOO_WEAK, password_problem
from app.security import PEPPER_PREFIX, hash_password, needs_rehash, verify_password

from .conftest import PASSWORD, _build, first_user, login, make_config, register, update_user

NEW_PASSWORD = "Zielona-herbata-z-imbirem-7"


def security_events(caplog) -> list[dict]:
    return [
        json.loads(r.getMessage().removeprefix("SECURITY "))
        for r in caplog.records
        if r.name == "app.security"
    ]


# --- Polityka hasel ---------------------------------------------------------

@pytest.mark.parametrize(
    "password",
    [
        "password1234",            # popularne haslo + ciag cyfr
        "qwertyuiop123",           # uklad klawiatury
        "zaq12wsxcde3",            # uklad klawiatury w pionie
        "Aaaaaaaaaaaa",            # powtorzenia
        "123456789012",            # ciag cyfr
        "iloveyou1234",            # popularne haslo
        "haslo1234567",            # slowo serwisu + ciag
        "Kowalski1234!",           # nazwisko + ciag + znak: 12+ znakow, a wciaz slabe
        "forumgastronomiczne1",    # nazwa serwisu
    ],
)
def test_slabe_hasla_odrzucone(password):
    assert password_problem(password) == TOO_WEAK


@pytest.mark.parametrize(
    "password",
    [PASSWORD, NEW_PASSWORD, "Pomidorowa-zupa-z-ryzem", "correct horse battery staple", "Kot-Na-Dachu-7"],
)
def test_mocne_hasla_przyjete(password):
    assert password_problem(password, email="jan@example.com", username="jan") is None


@pytest.mark.parametrize(
    "password, email, username",
    [
        ("Kucharz-Mistrz-2026!", "kucharz@example.com", "kucharz"),   # nazwa uzytkownika
        ("Haslo-Zupelnie-Kowalski-9", "jan.kowalski@example.com", "jk"),  # czesc adresu e-mail
        ("Moje-JAN.KOWALSKI@EXAMPLE.COM", "jan.kowalski@example.com", "jk"),  # caly e-mail, inna wielkosc liter
    ],
)
def test_haslo_z_danymi_uzytkownika_odrzucone(password, email, username):
    assert password_problem(password, email=email, username=username) == CONTAINS_PERSONAL


@pytest.mark.parametrize("length", [72, 73, 100, 128])
def test_dlugie_hasla_bez_bledu(length):
    # zxcvbn odrzuca wyjatkiem teksty dluzsze niz 72 znaki; dopuszczamy do 128.
    strong = ("Zielona-herbata-z-imbirem-i-miodem-" * 4)[:length]
    assert password_problem(strong) is None


def test_wzorzec_zap_format_string_bez_bledu():
    # Payload z reguly ZAP 30002, ktory w CI wywolal blad 500 na /register.
    payload = ("ZAP" + "%n%s" * 30)[:128]
    assert password_problem(payload) in (None, TOO_WEAK)


def test_rejestracja_z_haslem_128_znakow(app, client):
    password = ("Zielona-herbata-z-imbirem-i-miodem-" * 4)[:128]
    response = register(client, password=password)
    assert response.status_code == 302
    assert first_user(app) is not None


def test_rejestracja_ze_slabym_haslem(app, client):
    response = register(client, password="password1234")
    assert response.status_code == 400
    assert "zbyt łatwe do odgadnięcia" in response.text
    assert first_user(app) is None


def test_rejestracja_z_nazwa_w_hasle(app, client):
    response = register(client, email="kucharz@example.com", password="Kucharz-Mistrz-2026!")
    assert response.status_code == 400
    assert "nazwy użytkownika" in response.text


def test_za_krotkie_haslo_jeden_komunikat(client):
    response = register(client, password="krotkie")
    assert "Hasło musi mieć od 12 do 128 znaków." in response.text
    assert "zbyt łatwe" not in response.text


def test_reset_hasla_tez_sprawdza_polityke(app, client, monkeypatch):
    sent = []
    monkeypatch.setattr("app.mail.send_password_reset", lambda email, link: sent.append(link) or True)
    register(client)
    client.post("/forgot-password", data={"email": "jan@example.com"})
    path = sent[-1].removeprefix("http://localhost:8080")
    response = client.post(path, data={"password": "qwertyuiop123", "confirm": "qwertyuiop123"})
    assert response.status_code == 400
    assert "zbyt łatwe" in response.text


# --- Pieprz -------------------------------------------------------------------

def test_hash_z_pieprzem(app):
    with app.app_context():
        stored = hash_password(PASSWORD)
        assert stored.startswith(PEPPER_PREFIX + "$argon2id$")
        assert verify_password(stored, PASSWORD)
        assert not verify_password(stored, PASSWORD + "x")
        assert not needs_rehash(stored)


def test_bez_pieprzu_hash_jest_bezuzyteczny(app):
    """Wykradziona baza bez pieprzu: haslo nie pasuje do samego hashu Argon2."""
    with app.app_context():
        stored = hash_password(PASSWORD)
    inner = stored[len(PEPPER_PREFIX):]
    with pytest.raises(Exception):
        PasswordHasher().verify(inner, PASSWORD)


def test_inny_pieprz_nie_pasuje():
    stored = None
    for app in _build(make_config()):
        with app.app_context():
            stored = hash_password(PASSWORD)
    for app in _build(make_config(PASSWORD_PEPPER="inny-pieprz-" + "x" * 32)):
        with app.app_context():
            assert not verify_password(stored, PASSWORD)


def test_za_krotki_pieprz_blokuje_start():
    with pytest.raises(RuntimeError, match="PASSWORD_PEPPER"):
        next(_build(make_config(PASSWORD_PEPPER="krotki")))


def test_stare_haslo_bez_pieprzu_przeliczane_przy_logowaniu(app, client, caplog):
    register(client)
    legacy = PasswordHasher().hash(PASSWORD)  # zapis sprzed wprowadzenia pieprzu
    update_user(app, password_hash=legacy)
    with app.app_context():
        assert needs_rehash(legacy)

    assert login(client).status_code == 302
    upgraded = first_user(app).password_hash
    assert upgraded.startswith(PEPPER_PREFIX + "$")
    assert "password_hash_upgraded" in [e["event"] for e in security_events(caplog)]
    client.post("/logout")
    assert login(client).status_code == 302


def test_brak_konta_nadal_liczy_hash(app):
    with app.app_context():
        assert verify_password(None, PASSWORD) is False


# --- Zmiana hasla po zalogowaniu ----------------------------------------------

@pytest.fixture
def logged(app, client):
    register(client)
    login(client)
    return client


@pytest.fixture
def notices(monkeypatch):
    sent = []
    monkeypatch.setattr("app.mail.send_security_notice", lambda email, what: sent.append(what) or True)
    return sent


def change(client, current=PASSWORD, new=NEW_PASSWORD, confirm=None, **extra):
    return client.post("/account/password", data={
        "current_password": current, "password": new, "confirm": confirm or new, **extra,
    })


def test_zmiana_hasla(app, logged, notices, caplog):
    other_device = app.test_client()
    login(other_device)

    response = change(logged)
    assert response.status_code == 302 and response.headers["Location"] == "/dashboard"
    # Biezaca sesja dziala, inne urzadzenie zostalo wylogowane.
    assert logged.get("/dashboard").status_code == 200
    assert other_device.get("/dashboard").status_code == 302
    assert notices == ["Hasło do Twojego konta zostało zmienione."]
    assert "password_changed" in [e["event"] for e in security_events(caplog)]

    logged.post("/logout")
    assert login(logged, password=PASSWORD).status_code == 401
    assert login(logged, password=NEW_PASSWORD).status_code == 302


def test_zmiana_wymaga_logowania(client):
    response = client.get("/account/password")
    assert response.status_code == 302 and "/login" in response.headers["Location"]


def test_strona_zmiany_hasla_bez_cache(logged):
    response = logged.get("/account/password")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert 'autocomplete="current-password"' in response.text


def test_bledne_obecne_haslo(app, logged, caplog):
    response = change(logged, current="Zupelnie-bledne-haslo-1")
    assert response.status_code == 401
    assert "Nieprawidłowe obecne hasło." in response.text
    assert verify_with_app(app, PASSWORD)
    assert "password_change_bad_password" in [e["event"] for e in security_events(caplog)]


def test_piec_blednych_prob_wylogowuje(app, logged, caplog):
    for _ in range(4):
        assert change(logged, current="Zupelnie-bledne-haslo-1").status_code == 401
    response = change(logged, current="Zupelnie-bledne-haslo-1")
    assert response.status_code == 302 and response.headers["Location"] == "/login"
    assert logged.get("/dashboard").status_code == 302
    assert "password_change_locked_out" in [e["event"] for e in security_events(caplog)]


def test_nowe_haslo_musi_spelniac_polityke(app, logged):
    response = change(logged, new="qwertyuiop123")
    assert response.status_code == 400
    assert "zbyt łatwe" in response.text
    assert verify_with_app(app, PASSWORD)


def test_nowe_haslo_nie_moze_zawierac_nazwy(app, client):
    register(client, email="kucharz@example.com")
    login(client, email="kucharz@example.com")
    response = change(client, new="Kucharz-Mistrz-2026!")
    assert response.status_code == 400
    assert "nazwy użytkownika" in response.text


def test_nowe_haslo_inne_niz_obecne(app, logged):
    response = change(logged, new=PASSWORD)
    assert response.status_code == 400
    assert "inne niż obecne" in response.text


def test_hasla_musza_byc_takie_same(logged):
    response = change(logged, confirm="Inne-zupelnie-haslo-42")
    assert response.status_code == 400
    assert "Hasła nie są takie same." in response.text


def test_zmiana_z_2fa_wymaga_kodu(app, client, notices):
    from .test_two_factor import code, user_with_2fa

    recovery = user_with_2fa(app, client)
    login(client)
    client.post("/login/2fa", data={"code": code(app, 1)})
    assert client.get("/dashboard").status_code == 200

    assert "kod z aplikacji" in client.get("/account/password").text
    assert change(client).status_code == 400                         # bez kodu
    assert change(client, code="000000").status_code == 401           # zly kod
    assert verify_with_app(app, PASSWORD)
    assert change(client, code=recovery[0]).status_code == 302         # kod zapasowy
    assert verify_with_app(app, NEW_PASSWORD)


def verify_with_app(app, password) -> bool:
    with app.app_context():
        return verify_password(first_user(app).password_hash, password)
