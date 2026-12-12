"""API JSON (/api/v1): kontrola zrodla (CORS), format i schemat danych, CSRF, bledy."""
import json

import pytest

from app.extensions import db
from app.models import Recipe, RecipeComment, User
from app.security import hash_password

from .conftest import PASSWORD, _build, csrf_token, make_config

ORIGIN = "http://localhost:8080"  # APP_BASE_URL w konfiguracji testowej
EVIL = "https://evil.example"


def make_user(app, email="jan@example.com") -> int:
    with app.app_context():
        user = User(email=email, username=email.split("@")[0], password_hash=hash_password(PASSWORD))
        db.session.add(user)
        db.session.commit()
        return user.id


def make_recipe(app, user_id) -> int:
    with app.app_context():
        recipe = Recipe(user_id=user_id, category="Zupy", title="Zupa pomidorowa",
                        content="Pomidory, bulion i ryż. Gotować pół godziny.")
        db.session.add(recipe)
        db.session.commit()
        return recipe.id


@pytest.fixture
def setup(app):
    user_id = make_user(app)
    recipe_id = make_recipe(app, user_id)
    client = app.test_client()
    client.post("/login", data={"email": "jan@example.com", "password": PASSWORD})
    return client, recipe_id


def post_json(client, url, payload, headers=None, raw=None, content_type="application/json"):
    return client.post(
        url,
        data=raw if raw is not None else json.dumps(payload),
        content_type=content_type,
        headers={"Origin": ORIGIN, **(headers or {})},
    )


def url(recipe_id):
    return f"/api/v1/recipes/{recipe_id}/comments"


def security_events(caplog) -> list[dict]:
    return [
        json.loads(r.getMessage().removeprefix("SECURITY "))
        for r in caplog.records
        if r.name == "app.security"
    ]


# --- Poprawna komunikacja ----------------------------------------------------

def test_dodanie_i_odczyt_komentarza(app, setup):
    client, recipe_id = setup
    response = post_json(client, url(recipe_id), {"content": "Świetna zupa, polecam!"})
    assert response.status_code == 201
    comment = response.get_json()["comment"]
    assert comment["content"] == "Świetna zupa, polecam!"
    assert comment["author"] == "jan" and "email" not in json.dumps(comment)
    assert comment["edit_url"].endswith("/edit") and comment["delete_url"].endswith("/delete")

    listing = client.get(url(recipe_id), headers={"Origin": ORIGIN})
    assert listing.status_code == 200
    assert [c["id"] for c in listing.get_json()["comments"]] == [comment["id"]]
    assert listing.headers["Cache-Control"] == "no-store"
    assert listing.headers["X-Content-Type-Options"] == "nosniff"


def test_odpowiedz_na_komentarz(app, setup):
    client, recipe_id = setup
    parent = post_json(client, url(recipe_id), {"content": "Komentarz główny"}).get_json()["comment"]
    reply = post_json(client, url(recipe_id), {"content": "Odpowiedź", "parent_id": parent["id"]})
    assert reply.status_code == 201
    assert reply.get_json()["comment"]["parent_id"] == parent["id"]
    # Odpowiedz na odpowiedz (trzeci poziom) odrzucona, tak jak w formularzu.
    nested = post_json(client, url(recipe_id), {"content": "Trzeci poziom", "parent_id": reply.get_json()["comment"]["id"]})
    assert nested.status_code == 400
    assert "parent_id" in nested.get_json()["error"]["fields"]


def test_tresc_oczyszczona_z_html(app, setup):
    client, recipe_id = setup
    response = post_json(client, url(recipe_id), {"content": "<script>alert(1)</script><b>Smaczne</b> danie"})
    assert response.status_code == 201
    assert response.get_json()["comment"]["content"] == "Smaczne danie"


def test_zadanie_z_tej_samej_strony_bez_origin(app, setup):
    # Przegladarki nie zawsze wysylaja Origin przy GET z tej samej strony.
    client, recipe_id = setup
    response = client.get(url(recipe_id), headers={"Sec-Fetch-Site": "same-origin"})
    assert response.status_code == 200
    assert "Access-Control-Allow-Origin" not in response.headers


# --- CORS: zrodlo zadania -------------------------------------------------------

def test_obce_zrodlo_odrzucone(app, setup, caplog):
    client, recipe_id = setup
    for response in (
        client.get(url(recipe_id), headers={"Origin": EVIL}),
        post_json(client, url(recipe_id), {"content": "Spam z obcej strony"}, headers={"Origin": EVIL}),
    ):
        assert response.status_code == 403
        assert response.get_json()["error"]["code"] == "origin_not_allowed"
        assert "Access-Control-Allow-Origin" not in response.headers
    with app.app_context():
        assert db.session.query(RecipeComment).count() == 0
    events = [e for e in security_events(caplog) if e["event"] == "api_origin_denied"]
    assert events and events[-1]["origin"] == EVIL


@pytest.mark.parametrize("origin", ["null", "http://localhost:8081", "https://localhost:8080", "http://localhost.evil.example"])
def test_podobne_zrodla_tez_odrzucone(app, setup, origin):
    client, recipe_id = setup
    assert client.get(url(recipe_id), headers={"Origin": origin}).status_code == 403


def test_wlasne_zrodlo_strony_zawsze_dozwolone(app, setup):
    # Strona pod innym adresem niz APP_BASE_URL (np. alias domeny): ta sama domena = to samo zrodlo.
    client, recipe_id = setup
    response = post_json(client, url(recipe_id), {"content": "Z tej samej domeny"}, headers={"Origin": "http://localhost"})
    assert response.status_code == 201


def test_zadanie_z_innej_strony_bez_origin_odrzucone(app, setup):
    client, recipe_id = setup
    assert client.get(url(recipe_id), headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_preflight_dozwolonego_zrodla(app, setup):
    client, recipe_id = setup
    response = client.options(url(recipe_id), headers={
        "Origin": ORIGIN, "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type, x-csrftoken",
    })
    assert response.status_code == 204
    assert response.headers["Access-Control-Allow-Origin"] == ORIGIN
    assert response.headers["Access-Control-Allow-Credentials"] == "true"
    assert set(response.headers["Access-Control-Allow-Methods"].split(", ")) == {"GET", "POST"}
    assert "Origin" in response.headers["Vary"]


def test_preflight_obcego_zrodla_odrzucony(app, setup):
    client, recipe_id = setup
    response = client.options(url(recipe_id), headers={"Origin": EVIL, "Access-Control-Request-Method": "POST"})
    assert response.status_code == 403
    assert "Access-Control-Allow-Origin" not in response.headers


def test_nigdy_gwiazdka_w_allow_origin(app, setup):
    client, recipe_id = setup
    response = client.get(url(recipe_id), headers={"Origin": ORIGIN})
    assert response.headers["Access-Control-Allow-Origin"] == ORIGIN


def test_lista_zrodel_z_konfiguracji():
    for app in _build(make_config(CORS_ALLOWED_ORIGINS="https://forumgastronomiczne.net.pl, https://a.example/")):
        user_id = make_user(app)
        recipe_id = make_recipe(app, user_id)
        client = app.test_client()
        client.post("/login", data={"email": "jan@example.com", "password": PASSWORD})
        assert client.get(url(recipe_id), headers={"Origin": "https://a.example"}).status_code == 200
        assert client.get(url(recipe_id), headers={"Origin": ORIGIN}).status_code == 403
        assert client.get(url(recipe_id), headers={"Origin": "http://localhost"}).status_code == 200


# --- Format i schemat ------------------------------------------------------------

def test_wymagany_content_type_json(app, setup):
    client, recipe_id = setup
    for content_type in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data"):
        response = post_json(client, url(recipe_id), None, raw='{"content": "Tekst komentarza"}', content_type=content_type)
        assert response.status_code == 415, content_type
        assert response.get_json()["error"]["code"] == "unsupported_media_type"


@pytest.mark.parametrize("raw", ["{niepoprawny json", "[]", '"tekst"', "123", "null"])
def test_tresc_musi_byc_obiektem_json(app, setup, raw):
    client, recipe_id = setup
    response = post_json(client, url(recipe_id), None, raw=raw)
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_json"


@pytest.mark.parametrize(
    "payload, field",
    [
        ({"content": "Dobre", "user_id": 1}, "user_id"),                # nieznane pole (np. podszycie sie)
        ({"content": "Dobre", "role": "admin"}, "role"),                # mass assignment
        ({}, "content"),                                                # brak pola
        ({"content": 123}, "content"),                                  # zly typ
        ({"content": ["a", "b"]}, "content"),
        ({"content": "ab"}, "content"),                                 # za krotki
        ({"content": "x" * 1001}, "content"),                           # za dlugi po oczyszczeniu
        ({"content": "<b></b>   "}, "content"),                         # pusty po oczyszczeniu
        ({"content": "Dobre", "parent_id": "1"}, "parent_id"),          # liczba jako tekst (strict)
        ({"content": "Dobre", "parent_id": True}, "parent_id"),
        ({"content": "Dobre", "parent_id": 0}, "parent_id"),
        ({"content": "Dobre", "parent_id": 2**31}, "parent_id"),        # poza typem integer w bazie
        ({"content": "Dobre", "parent_id": 99999}, "parent_id"),        # nie istnieje
    ],
)
def test_walidacja_schematu(app, setup, payload, field, caplog):
    client, recipe_id = setup
    response = post_json(client, url(recipe_id), payload)
    assert response.status_code == 400
    error = response.get_json()["error"]
    assert error["code"] == "validation_error"
    assert field in error["fields"]
    # Odpowiedz nie odsyla danych wejsciowych.
    assert "x" * 50 not in response.get_data(as_text=True)
    with app.app_context():
        assert db.session.query(RecipeComment).count() == 0


def test_za_duze_zadanie_413_w_json(app, setup):
    client, recipe_id = setup
    response = post_json(client, url(recipe_id), {"content": "x" * 70000})
    assert response.status_code == 413
    assert response.is_json


# --- Uwierzytelnienie, CSRF, limity, bledy ---------------------------------------

def test_niezalogowany_dostaje_401_w_json(app):
    recipe_id = make_recipe(app, make_user(app))
    response = app.test_client().get(url(recipe_id), headers={"Origin": ORIGIN})
    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "unauthorized"


def test_wymagany_token_csrf_w_naglowku(csrf_app, caplog):
    user_id = make_user(csrf_app)
    recipe_id = make_recipe(csrf_app, user_id)
    client = csrf_app.test_client()
    token = csrf_token(client.get("/login").get_data(as_text=True))
    client.post("/login", data={"email": "jan@example.com", "password": PASSWORD, "csrf_token": token})

    response = post_json(client, url(recipe_id), {"content": "Bez tokenu CSRF"})
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "csrf_failed"

    token = csrf_token(client.get(f"/forum/{recipe_id}").get_data(as_text=True))
    response = post_json(client, url(recipe_id), {"content": "Z tokenem CSRF"}, headers={"X-CSRFToken": token})
    assert response.status_code == 201


def test_limit_komentarzy(app, setup):
    client, recipe_id = setup
    # Limit jest wspolny z formularzami: 5 wpisow (przepisy + komentarze) na minute.
    # Przepis z fixture'a liczy sie jako pierwszy wpis.
    statuses = [post_json(client, url(recipe_id), {"content": f"Komentarz {i}"}).status_code for i in range(5)]
    assert statuses == [201] * 4 + [429]
    assert post_json(client, url(recipe_id), {"content": "Jeszcze raz"}).get_json()["error"]["code"] == "rate_limited"


def test_bledy_w_json(app, setup):
    client, _ = setup
    assert client.get(url(99999), headers={"Origin": ORIGIN}).get_json()["error"]["code"] == "http_404"
    response = client.delete(url(1), headers={"Origin": ORIGIN})
    assert response.status_code == 405 and response.is_json
