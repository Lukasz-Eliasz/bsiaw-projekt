from .conftest import PASSWORD, _build, csrf_token, first_user, login, make_config, register


# --- Rejestracja ---------------------------------------------------------

def test_rejestracja_tworzy_konto(app, client):
    response = register(client, email="  Jan@Example.com ")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")
    user = first_user(app)
    assert user.email == "jan@example.com"


def test_haslo_zapisane_jako_hash_argon2id(app, client):
    register(client)
    user = first_user(app)
    # Argon2id z pieprzem w wersji 1 (app/security.py).
    assert user.password_hash.startswith("$pepper-v1$argon2id$")
    assert PASSWORD not in user.password_hash


def test_walidacja_po_stronie_serwera(app, client):
    response = register(client, email="zly-adres", password="krotkie", confirm="inne")
    assert response.status_code == 400
    assert "To nie wygląda na poprawny adres e-mail." in response.text
    assert "Hasło musi mieć od 12 do 128 znaków." in response.text
    assert "Hasła nie są takie same." in response.text
    assert first_user(app) is None


def test_zbyt_dlugie_haslo_odrzucone(client):
    response = register(client, password="a" * 129)
    assert response.status_code == 400


def test_nie_mozna_zalozyc_dwoch_kont_na_ten_sam_adres(client):
    register(client)
    response = register(client, email="JAN@example.com", username="inny-jan")
    assert response.status_code == 400
    assert "Konto z tym adresem e-mail już istnieje." in response.text


# --- Logowanie i wylogowanie ---------------------------------------------

def test_logowanie_i_dostep_do_panelu(client):
    register(client)
    response = login(client)
    assert response.status_code == 302
    assert response.headers["Location"] == "/forum/"
    assert "jan@example.com" in client.get("/dashboard").text


def test_panel_wymaga_zalogowania(client):
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_ten_sam_komunikat_dla_zlego_hasla_i_nieistniejacego_konta(client):
    register(client)
    wrong_password = login(client, password="zle-haslo-zle-haslo")
    no_account = login(client, email="nikt@example.com")
    assert wrong_password.status_code == no_account.status_code == 401
    message = "Nieprawidłowy adres e-mail lub hasło."
    assert message in wrong_password.text and message in no_account.text


def test_przekierowanie_tylko_w_obrebie_strony(client):
    register(client)
    response = login(client, next_url="https://zla-strona.example/")
    assert response.headers["Location"] == "/forum/"


def test_wylogowanie(client):
    register(client)
    login(client)
    assert client.get("/logout").status_code == 405   # tylko POST
    assert client.post("/logout").status_code == 302
    assert client.get("/dashboard").status_code == 302


# --- Sesja i CSRF --------------------------------------------------------

def test_atrybuty_ciasteczka_sesji():
    for app in _build(make_config(SESSION_COOKIE_SECURE=True)):
        client = app.test_client()
        register(client)
        cookie = login(client).headers["Set-Cookie"]
        assert "HttpOnly" in cookie
        assert "Secure" in cookie
        assert "SameSite=Strict" in cookie


# Naglowki, ktore przegladarka wysyla przy kliknieciu linku na obcej stronie.
CROSS_SITE_LINK = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}


def test_wejscie_z_obcej_strony_przeladowuje_adres_bez_zmiany_sesji(client):
    response = client.get("/forum/", headers=CROSS_SITE_LINK)
    assert response.status_code == 200
    assert '<meta http-equiv="refresh" content="0">' in response.get_data(as_text=True)
    # Odpowiedz nie moze ustawic nowego ciasteczka, bo nadpisalaby sesje zalogowanego uzytkownika.
    assert "Set-Cookie" not in response.headers
    assert response.headers["Cache-Control"] == "no-store"
    assert "Content-Security-Policy" in response.headers


def test_przeladowanie_z_naszej_strony_dziala_normalnie(client):
    # Meta refresh wychodzi z naszej strony: zwykla obsluga, bez petli.
    headers = dict(CROSS_SITE_LINK, **{"Sec-Fetch-Site": "same-origin"})
    response = client.get("/forum/", headers=headers)
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_wpisany_adres_i_health_bez_przeladowania(client):
    # Sec-Fetch-Site: none = adres wpisany recznie lub zakladka; ciasteczko Strict jest wysylane.
    assert client.get("/forum/", headers=dict(CROSS_SITE_LINK, **{"Sec-Fetch-Site": "none"})).status_code == 302
    assert client.get("/health", headers=CROSS_SITE_LINK).is_json


def test_post_z_obcej_strony_nie_jest_przeladowywany(client):
    response = client.post("/login", headers=CROSS_SITE_LINK, data={})
    assert "http-equiv" not in response.get_data(as_text=True)


def test_formularz_bez_tokenu_csrf_odrzucony(csrf_app):
    client = csrf_app.test_client()
    response = register(client)
    assert response.status_code == 400
    assert "Formularz wygasł" in response.text
    assert first_user(csrf_app) is None


def test_formularz_z_tokenem_csrf_przyjety(csrf_app):
    client = csrf_app.test_client()
    token = csrf_token(client.get("/register").text)
    response = client.post(
        "/register",
        data={"csrf_token": token, "username": "jan", "email": "jan@example.com", "password": PASSWORD, "confirm": PASSWORD},
    )
    assert response.status_code == 302


def test_strona_bledu_404(client):
    response = client.get("/nie-ma-takiej-strony")
    assert response.status_code == 404
    assert "Nie znaleziono strony" in response.text


def test_zalogowany_na_stronie_logowania_trafia_na_forum(client):
    register(client)
    login(client)
    for path in ("/login", "/register"):
        response = client.get(path)
        assert response.status_code == 302
        assert response.headers["Location"] == "/forum/"


def test_po_zalogowaniu_wraca_pod_adres_z_next(client):
    register(client)
    response = login(client, next_url="/dashboard")
    assert response.headers["Location"] == "/dashboard"


def test_konto_pokazuje_aktywnosc_uzytkownika(client):
    register(client)
    login(client)
    page = client.get("/dashboard").text
    assert "Nie masz jeszcze żadnego przepisu." in page
    client.post(
        "/forum/",
        data={"category": "Obiady", "title": "Curry z ciecierzycą", "content": "Opis przepisu curry."},
    )
    page = client.get("/dashboard").text
    assert "Curry z ciecierzycą" in page
    assert '<span class="stat-value">1</span>' in page


# --- Nazwa uzytkownika -----------------------------------------------------

def test_rejestracja_wymaga_poprawnej_nazwy(app, client):
    for bad, message in [
        ("", "Podaj nazwę użytkownika."),
        ("ab", "Nazwa musi mieć od 3 do 30 znaków."),
        ("Łukasz", "Dozwolone są litery bez polskich znaków"),
        ("_anna", "Dozwolone są litery bez polskich znaków"),
        ("Admin", "Ta nazwa jest zarezerwowana."),
    ]:
        response = register(client, username=bad)
        assert response.status_code == 400
        assert message in response.text
    assert first_user(app) is None


def test_nazwa_unikalna_bez_wzgledu_na_wielkosc_liter(client):
    register(client, username="Anna")
    response = register(client, email="druga@example.com", username="anna")
    assert response.status_code == 400
    assert "Ta nazwa jest już zajęta." in response.text


def test_forum_pokazuje_nazwe_a_nie_e_mail(client):
    register(client, email="jan.prywatny@example.com", username="kucharz_jan")
    login(client, email="jan.prywatny@example.com")
    client.post("/forum/", data={"category": "Kolacje", "title": "Pad thai z krewetkami", "content": "Makaron ryżowy, krewetki, orzeszki i limonka."})
    for page in (client.get("/forum/").text, client.get("/forum/1").text):
        assert "kucharz_jan" in page
        assert "jan.prywatny@example.com" not in page


def test_zmiana_nazwy_na_stronie_konta(app, client):
    register(client, username="pierwsza")
    register(client, email="ktos@example.com", username="zajeta")
    login(client)
    assert client.post("/account/username", data={"username": "ZAJETA"}).status_code == 400
    response = client.post("/account/username", data={"username": "nowa.nazwa"})
    assert response.headers["Location"] == "/dashboard"
    assert first_user(app).username == "nowa.nazwa"
