"""Kontrola dostepu oparta na rolach (RBAC): role, moderacja, panel administratora, blokady."""
import json

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import ROLES, Recipe, RecipeComment, User
from app.security import hash_password

from .conftest import PASSWORD, csrf_token

ADMIN, MOD, USER = "admin@example.com", "moderator@example.com", "user@example.com"


def make_user(app, email, role="user", two_factor=False) -> int:
    with app.app_context():
        user = User(
            email=email,
            username=email.split("@")[0],
            password_hash=hash_password(PASSWORD),
            role=role,
            two_factor_enabled=two_factor,
        )
        db.session.add(user)
        db.session.commit()
        return user.id


def logged_in(app, email):
    client = app.test_client()
    response = client.post("/login", data={"email": email, "password": PASSWORD})
    assert response.status_code == 302, response.status_code
    return client


def get_user(app, user_id) -> User:
    with app.app_context():
        user = db.session.get(User, user_id)
        db.session.expunge(user)
        return user


def enable_2fa(app, user_id):
    # Po zalogowaniu: flaga w bazie wystarczy, sesja pozostaje wazna.
    with app.app_context():
        db.session.get(User, user_id).two_factor_enabled = True
        db.session.commit()


@pytest.fixture
def users(app):
    ids = {
        "admin": make_user(app, ADMIN, "admin"),
        "moderator": make_user(app, MOD, "moderator"),
        "user": make_user(app, USER),
    }
    return ids


@pytest.fixture
def admin_client(app, users):
    client = logged_in(app, ADMIN)
    enable_2fa(app, users["admin"])
    return client


def security_events(caplog) -> list[dict]:
    return [
        json.loads(r.getMessage().removeprefix("SECURITY "))
        for r in caplog.records
        if r.name == "app.security"
    ]


def admin_urls(app, user_id):
    """Wszystkie adresy panelu z url_map: nowy widok automatycznie trafia do testow."""
    urls = []
    for rule in app.url_map.iter_rules():
        if rule.endpoint.startswith("admin."):
            path = rule.rule.replace("<int:user_id>", str(user_id))
            for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
                urls.append((method, path, rule.endpoint))
    assert urls, "brak widokow panelu"
    return urls


# --- Ochrona panelu --------------------------------------------------------

def test_kazdy_widok_panelu_wymaga_roli_admin(app):
    for rule in app.url_map.iter_rules():
        if rule.endpoint.startswith("admin."):
            view = app.view_functions[rule.endpoint]
            assert getattr(view, "required_role", None) == "admin", rule.endpoint


@pytest.mark.parametrize("who", [None, USER, MOD])
def test_panel_niedostepny_bez_roli_admin(app, users, who):
    client = logged_in(app, who) if who else app.test_client()
    for method, path, endpoint in admin_urls(app, users["user"]):
        response = client.open(path, method=method, data={"u%d-role" % users["user"]: "admin"})
        assert response.status_code == 403, (who, endpoint)
    assert get_user(app, users["user"]).role == "user"


def test_admin_bez_2fa_nie_wejdzie_do_panelu(app, users, caplog):
    client = logged_in(app, ADMIN)
    assert client.get("/admin/").status_code == 403
    denied = [e for e in security_events(caplog) if e["event"] == "access_denied"]
    assert denied[-1]["reason"] == "two_factor_required"


def test_admin_z_2fa_widzi_liste_uzytkownikow(admin_client):
    response = admin_client.get("/admin/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert USER in html and MOD in html
    assert response.headers["Cache-Control"] == "no-store"


def test_link_do_panelu_tylko_dla_admina(app, users, admin_client):
    assert "/admin/" in admin_client.get("/forum/").get_data(as_text=True)
    assert "/admin/" not in logged_in(app, MOD).get("/forum/").get_data(as_text=True)


def test_odmowa_dostepu_w_dzienniku(app, users, caplog):
    logged_in(app, USER).get("/admin/")
    event = [e for e in security_events(caplog) if e["event"] == "access_denied"][-1]
    assert event["user_id"] == users["user"]
    assert event["role"] == "user" and event["required_role"] == "admin"


# --- Zmiana roli -----------------------------------------------------------

def test_admin_nadaje_role_moderatora(app, users, admin_client, caplog):
    uid = users["user"]
    response = admin_client.post(f"/admin/users/{uid}/role", data={f"u{uid}-role": "moderator"})
    assert response.status_code == 302
    assert get_user(app, uid).role == "moderator"
    event = [e for e in security_events(caplog) if e["event"] == "role_changed"][-1]
    assert event["old_role"] == "user" and event["new_role"] == "moderator"
    assert event["user_id"] == users["admin"] and event["target_user_id"] == uid


def test_nieznana_rola_odrzucona(app, users, admin_client):
    uid = users["user"]
    response = admin_client.post(f"/admin/users/{uid}/role", data={f"u{uid}-role": "superadmin"})
    assert response.status_code == 400
    assert get_user(app, uid).role == "user"


def test_admin_nie_zmieni_wlasnej_roli(app, users, admin_client):
    uid = users["admin"]
    admin_client.post(f"/admin/users/{uid}/role", data={f"u{uid}-role": "user"})
    assert get_user(app, uid).role == "admin"


def test_baza_odrzuca_nieznana_role(app, users):
    with app.app_context():
        db.session.get(User, users["user"]).role = "root"
        with pytest.raises(IntegrityError):
            db.session.commit()


def test_panel_wymaga_tokenu_csrf(csrf_app):
    admin_id = make_user(csrf_app, ADMIN, "admin")
    uid = make_user(csrf_app, USER)
    client = csrf_app.test_client()
    token = csrf_token(client.get("/login").get_data(as_text=True))
    client.post("/login", data={"email": ADMIN, "password": PASSWORD, "csrf_token": token})
    enable_2fa(csrf_app, admin_id)
    response = client.post(f"/admin/users/{uid}/role", data={f"u{uid}-role": "admin"})
    assert response.status_code == 400
    assert get_user(csrf_app, uid).role == "user"


# --- Blokowanie kont -------------------------------------------------------

def test_blokada_konczy_sesje_i_blokuje_logowanie(app, users, admin_client, caplog):
    uid = users["user"]
    user_client = logged_in(app, USER)
    assert user_client.get("/forum/").status_code == 200

    assert admin_client.post(f"/admin/users/{uid}/block").status_code == 302
    assert get_user(app, uid).is_blocked
    # Dotychczasowa sesja przestaje dzialac od razu.
    assert user_client.get("/forum/").status_code == 302
    # Logowanie poprawnym haslem odrzucone.
    response = app.test_client().post("/login", data={"email": USER, "password": PASSWORD})
    assert response.status_code == 403
    assert "zablokowane" in response.get_data(as_text=True)
    events = [e["event"] for e in security_events(caplog)]
    assert "account_blocked" in events and "login_blocked_account" in events

    # Odblokowanie: znow mozna sie zalogowac.
    admin_client.post(f"/admin/users/{uid}/block")
    assert not get_user(app, uid).is_blocked
    logged_in(app, USER)


def test_zablokowane_konto_ze_zlym_haslem_dostaje_zwykly_komunikat(app, users, admin_client):
    admin_client.post(f"/admin/users/{users['user']}/block")
    response = app.test_client().post("/login", data={"email": USER, "password": "zle-haslo-123456"})
    assert response.status_code == 401
    assert "zablokowane" not in response.get_data(as_text=True)


def test_admin_nie_zablokuje_siebie(app, users, admin_client):
    admin_client.post(f"/admin/users/{users['admin']}/block")
    assert not get_user(app, users["admin"]).is_blocked
    assert admin_client.get("/admin/").status_code == 200


# --- Moderacja tresci ------------------------------------------------------

@pytest.fixture
def content(app, users):
    """Przepis i komentarz zwyklego uzytkownika."""
    with app.app_context():
        recipe = Recipe(user_id=users["user"], category="Zupy", title="Zupa pomidorowa",
                        content="Pomidory, bulion i ryż. Gotować pół godziny.")
        db.session.add(recipe)
        db.session.flush()
        comment = RecipeComment(recipe_id=recipe.id, user_id=users["user"], content="Dobra zupa")
        db.session.add(comment)
        db.session.commit()
        return {"recipe": recipe.id, "comment": comment.id}


def test_moderator_usuwa_cudzy_komentarz_i_przepis(app, content, caplog):
    client = logged_in(app, MOD)
    assert client.post(f"/forum/comments/{content['comment']}/delete").status_code == 302
    assert client.post(f"/forum/{content['recipe']}/delete").status_code == 302
    with app.app_context():
        assert db.session.get(Recipe, content["recipe"]) is None
        assert db.session.get(RecipeComment, content["comment"]) is None
    events = {e["event"]: e for e in security_events(caplog)}
    assert events["recipe_deleted_by_moderator"]["role"] == "moderator"
    assert "comment_deleted_by_moderator" in events


def test_moderator_nie_edytuje_cudzych_tresci(app, content):
    client = logged_in(app, MOD)
    assert client.get(f"/forum/{content['recipe']}/edit").status_code == 403
    assert client.post(f"/forum/comments/{content['comment']}/edit", data={"content": "Zmienione"}).status_code == 403


def test_zwykly_uzytkownik_nie_usuwa_cudzych_tresci(app, users, content):
    make_user(app, "inny@example.com")
    client = logged_in(app, "inny@example.com")
    assert client.post(f"/forum/{content['recipe']}/delete").status_code == 403
    assert client.post(f"/forum/comments/{content['comment']}/delete").status_code == 403


def test_moderator_widzi_przyciski_moderacji(app, content):
    html = logged_in(app, MOD).get(f"/forum/{content['recipe']}").get_data(as_text=True)
    assert "(moderacja)" in html
    assert f"/forum/{content['recipe']}/edit" not in html


# --- Model i CLI -----------------------------------------------------------

@pytest.mark.parametrize(
    "role, expected",
    [("user", (True, False, False)), ("moderator", (True, True, False)), ("admin", (True, True, True))],
)
def test_hierarchia_rol(role, expected):
    user = User(role=role)
    assert tuple(user.has_role(r) for r in ROLES) == expected


def test_nowe_konto_ma_role_user(app, client):
    from .conftest import register

    register(client)
    with app.app_context():
        assert db.session.scalar(select(User)).role == "user"


def test_cli_set_role(app, users):
    runner = app.test_cli_runner()
    result = runner.invoke(args=["set-role", USER.upper(), "admin"])
    assert result.exit_code == 0, result.output
    assert get_user(app, users["user"]).role == "admin"
    assert runner.invoke(args=["set-role", "brak@example.com", "admin"]).exit_code != 0
    assert runner.invoke(args=["set-role", USER, "root"]).exit_code != 0
