from app.extensions import db
from app.models import Recipe, RecipeComment, User
from app.security import hash_password


def _create_and_login(client, email="kucharz@example.com", password="PoprawneHaslo123!"):
    user = User(email=email, username=email.split("@")[0], password_hash=hash_password(password))
    db.session.add(user)
    db.session.commit()
    client.post("/login", data={"email": email, "password": password})
    return user


def test_forum_requires_login(client):
    response = client.get("/forum/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_recipe_crud_and_comment_reply(client, app):
    with app.app_context():
        _create_and_login(client)

        # 1. Tworzenie przepisu (Create)
        res = client.post(
            "/forum/",
            data={
                "category": "Zupy",
                "title": "Domowy rosół z kury",
                "content": "Gotować kurczaka z włoszczyzną na małym ogniu przez trzy godziny.",
            },
            follow_redirects=True,
        )
        assert res.status_code == 200
        assert "Domowy rosół z kury" in res.get_data(as_text=True)

        recipe = db.session.query(Recipe).first()
        assert recipe is not None
        assert recipe.author.email == "kucharz@example.com"

        # 2. Edycja przepisu (Update)
        res_edit = client.post(
            f"/forum/{recipe.id}/edit",
            data={
                "category": "Zupy",
                "title": "Królewski rosół tradycyjny",
                "content": "Zaktualizowany przepis na rosół gotowany z lubczykiem i makaronem.",
            },
            follow_redirects=True,
        )
        assert res_edit.status_code == 200
        assert "Królewski rosół tradycyjny" in res_edit.get_data(as_text=True)

        # 3. Dodanie komentarza oraz odpowiedzi (Zadanie dodatkowe 5)
        res_comment = client.post(
            f"/forum/{recipe.id}",
            data={"content": "Wyszedł przepyszny, polecam dodać dużo natki pietruszki!"},
            follow_redirects=True,
        )
        assert res_comment.status_code == 200
        comment = db.session.query(RecipeComment).first()
        assert comment is not None

        res_reply = client.post(
            f"/forum/{recipe.id}",
            data={"parent_id": str(comment.id), "content": "Zgadzam się, natka to podstawa!"},
            follow_redirects=True,
        )
        assert res_reply.status_code == 200
        assert "Zgadzam się, natka to podstawa!" in res_reply.get_data(as_text=True)

        # 4. Usunięcie komentarza i przepisu (Delete)
        res_del_comment = client.post(
            f"/forum/comments/{comment.id}/delete", follow_redirects=True
        )
        assert res_del_comment.status_code == 200
        assert db.session.get(RecipeComment, comment.id) is None

        res_del_recipe = client.post(f"/forum/{recipe.id}/delete", follow_redirects=True)
        assert res_del_recipe.status_code == 200
        assert db.session.get(Recipe, recipe.id) is None


def test_xss_sanitization_with_bleach(client, app):
    with app.app_context():
        _create_and_login(client)
        res = client.post(
            "/forum/",
            data={
                "category": "Obiady",
                "title": "Pierogi ruskie <b>domowe</b>",
                "content": "<script>alert('XSS')</script><b>Ciasto:</b> mąka, gorąca woda, sól i olej.",
            },
            follow_redirects=True,
        )
        assert res.status_code == 200
        recipe = db.session.query(Recipe).first()
        assert "<script>" not in recipe.content
        assert "alert" not in recipe.content
        assert "<b>" not in recipe.content
        assert "Ciasto: mąka, gorąca woda, sól i olej." in recipe.content


def test_rate_limiting_blocks_spam(client, app):
    app.config["FORUM_RATE_LIMIT_MAX"] = 2
    with app.app_context():
        _create_and_login(client)
        for i in range(2):
            r = client.post(
                "/forum/",
                data={
                    "category": "Śniadania",
                    "title": f"Jajecznica numer {i + 1}",
                    "content": "Roztopić masło na patelni, wbić trzy jajka i delikatnie mieszać.",
                },
            )
            assert r.status_code == 302

        # Trzeci wpis w tej samej minucie powinien zostać zablokowany kodem 429
        r_blocked = client.post(
            "/forum/",
            data={
                "category": "Śniadania",
                "title": "Spamerski przepis numer 3",
                "content": "Ten przepis powinien zostać odrzucony przez Rate Limiter.",
            },
        )
        assert r_blocked.status_code == 429

def test_usuwanie_wymaga_potwierdzenia(client, app):
    with app.app_context():
        _create_and_login(client)
        client.post(
            "/forum/",
            data={"category": "Zupy", "title": "Ramen tonkotsu", "content": "Bulion gotowany przez dwanaście godzin."},
        )
        recipe = db.session.query(Recipe).filter_by(title="Ramen tonkotsu").first()
        client.post(f"/forum/{recipe.id}", data={"content": "Pierwszy komentarz"})

        # GET pokazuje tylko strone potwierdzenia, niczego nie usuwa.
        page = client.get(f"/forum/{recipe.id}/delete")
        assert page.status_code == 200
        assert "Usunąć ten przepis?" in page.text
        assert "komentarze pod nim (1)" in page.text
        assert db.session.get(Recipe, recipe.id) is not None

        comment = db.session.query(RecipeComment).filter_by(recipe_id=recipe.id).first()
        assert "Usunąć ten komentarz?" in client.get(f"/forum/comments/{comment.id}/delete").text
        assert db.session.get(RecipeComment, comment.id) is not None


def test_cudzego_przepisu_nie_mozna_usunac_ani_zobaczyc_potwierdzenia(client, app):
    with app.app_context():
        _create_and_login(client, email="autor@example.com")
        client.post(
            "/forum/",
            data={"category": "Obiady", "title": "Curry z ciecierzycą", "content": "Ciecierzyca, mleko kokosowe i pasta curry."},
        )
        recipe_id = db.session.query(Recipe).filter_by(title="Curry z ciecierzycą").first().id
        client.post("/logout")
        _create_and_login(client, email="intruz@example.com")
        assert client.get(f"/forum/{recipe_id}/delete").status_code == 403
        assert client.post(f"/forum/{recipe_id}/delete").status_code == 403
