from datetime import timedelta

import pytest

from app.timeutil import utcnow

from .conftest import PASSWORD, first_user, login, register, update_user


@pytest.fixture
def codes(monkeypatch):
    """Przechwytuje kody "wysylane e-mailem"; ostatni kod jest na koncu listy."""
    sent = []
    monkeypatch.setattr("app.mail.send_two_factor_code", lambda email, code: sent.append(code) or True)
    return sent


def enable_2fa(client, codes):
    client.post("/account/2fa/send")
    response = client.post("/account/2fa/setup", data={"code": codes[-1]})
    assert response.status_code == 302


def user_with_2fa(app, client, codes):
    register(client)
    login(client)
    enable_2fa(client, codes)
    client.post("/logout")
    # Pozwala od razu wyslac kolejny kod, bez czekania minuty.
    update_user(app, two_factor_code_sent_at=None)


def wrong(code: str) -> str:
    return f"{(int(code) + 1) % 1_000_000:06d}"


# --- Wlaczanie i wylaczanie ----------------------------------------------

def test_wlaczenie_wymaga_kodu_z_e_maila(app, client, codes):
    register(client)
    login(client)
    client.post("/account/2fa/send")
    assert len(codes) == 1 and len(codes[0]) == 6 and codes[0].isdigit()
    assert not first_user(app).two_factor_enabled

    client.post("/account/2fa/setup", data={"code": codes[0]})
    assert first_user(app).two_factor_enabled
    assert "Włączona" in client.get("/dashboard").text


def test_bledny_kod_nie_wlacza_2fa(app, client, codes):
    register(client)
    login(client)
    client.post("/account/2fa/send")
    response = client.post("/account/2fa/setup", data={"code": wrong(codes[0])})
    assert response.status_code == 400
    assert not first_user(app).two_factor_enabled


def test_kod_przechowywany_jako_skrot(app, client, codes):
    register(client)
    login(client)
    client.post("/account/2fa/send")
    stored = first_user(app).two_factor_code_hash
    assert stored != codes[0] and len(stored) == 64


def test_wylaczenie_wymaga_hasla(app, client, codes):
    user_with_2fa(app, client, codes)
    login(client)
    client.post("/login/2fa", data={"code": codes[-1]})

    assert client.post("/account/2fa/disable", data={"password": "zle-haslo-zle"}).status_code == 401
    assert first_user(app).two_factor_enabled

    assert client.post("/account/2fa/disable", data={"password": PASSWORD}).status_code == 302
    assert not first_user(app).two_factor_enabled


# --- Logowanie -----------------------------------------------------------

def test_samo_haslo_nie_wystarcza(app, client, codes):
    user_with_2fa(app, client, codes)
    response = login(client)
    assert response.headers["Location"] == "/login/2fa"
    assert client.get("/dashboard").status_code == 302


def test_logowanie_z_kodem(app, client, codes):
    user_with_2fa(app, client, codes)
    login(client)
    response = client.post("/login/2fa", data={"code": codes[-1]})
    assert response.headers["Location"] == "/dashboard"
    assert client.get("/dashboard").status_code == 200


def test_bledny_kod(app, client, codes):
    user_with_2fa(app, client, codes)
    login(client)
    response = client.post("/login/2fa", data={"code": wrong(codes[-1])})
    assert response.status_code == 401
    assert "Nieprawidłowy kod." in response.text
    assert client.get("/dashboard").status_code == 302


def test_kod_jest_jednorazowy(app, client, codes):
    user_with_2fa(app, client, codes)
    login(client)
    code = codes[-1]
    client.post("/login/2fa", data={"code": code})
    assert first_user(app).two_factor_code_hash is None   # zuzyty kod usuniety z bazy
    client.post("/logout")

    login(client)
    assert client.post("/login/2fa", data={"code": code}).status_code == 401


def test_wygasly_kod_odrzucony(app, client, codes):
    user_with_2fa(app, client, codes)
    login(client)
    update_user(app, two_factor_code_expires_at=utcnow() - timedelta(seconds=1))
    response = client.post("/login/2fa", data={"code": codes[-1]})
    assert response.status_code == 401
    assert "wygasł" in response.text


def test_piec_bledow_uniewaznia_kod(app, client, codes):
    user_with_2fa(app, client, codes)
    login(client)
    code = codes[-1]
    for _ in range(4):
        assert client.post("/login/2fa", data={"code": wrong(code)}).status_code == 401
    response = client.post("/login/2fa", data={"code": wrong(code)})
    assert "/login" in response.headers["Location"]
    assert first_user(app).two_factor_code_hash is None

    # Poprawny, ale juz uniewazniony kod nie zadziala.
    login(client)
    assert client.post("/login/2fa", data={"code": code}).status_code == 401


def test_nowy_kod_uniewaznia_poprzedni(app, client, codes):
    user_with_2fa(app, client, codes)
    login(client)
    old = codes[-1]
    update_user(app, two_factor_code_sent_at=None)
    client.post("/login/2fa/resend")
    new = codes[-1]
    if new != old:   # oba kody sa losowe; zgodnosc jest malo prawdopodobna
        assert client.post("/login/2fa", data={"code": old}).status_code == 401
    assert client.post("/login/2fa", data={"code": new}).headers["Location"] == "/dashboard"


def test_limit_ponownej_wysylki(app, client, codes):
    user_with_2fa(app, client, codes)
    login(client)
    before = len(codes)
    client.post("/login/2fa/resend")
    client.post("/login/2fa/resend")
    assert len(codes) == before   # kod wyslany przy logowaniu, kolejny dopiero po minucie


def test_krok_2fa_bez_hasla_niedostepny(client):
    response = client.get("/login/2fa")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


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
    config = make_config(SMTP_HOST="smtp.example.com", SMTP_PORT=587, SMTP_USER="bot@example.com",
                         SMTP_PASSWORD="x", MAIL_FROM="bot@example.com")
    for app in _build(config):
        from app import mail
        with app.app_context():
            assert mail.send_two_factor_code("jan@example.com", "123456")

    assert sent[0] == ("connect", "smtp.example.com", 587)
    assert ("starttls",) in sent   # polaczenie szyfrowane przed logowaniem
    assert sent.index(("starttls",)) < sent.index(("login", "bot@example.com"))
    assert sent[-1][1] == "jan@example.com" and "123456" in sent[-1][2]
