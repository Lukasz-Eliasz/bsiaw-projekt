"""Test integracyjny srodowiska deweloperskiego (docker compose: Nginx + aplikacja + PostgreSQL).

Sprawdza dzialajaca aplikacje z zewnatrz, tak jak uzytkownik: przez Nginx, z prawdziwa baza
i wlaczona ochrona CSRF, w tym odpornosc na podatnosc IDOR. Uruchamiany w pipeline CI/CD:

    python ci/integration_test.py http://localhost

Uzywa tylko biblioteki standardowej, wiec nie wymaga instalowania pakietow.
"""
import http.cookiejar
import json
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://localhost"
PASSWORD = "Ci-" + secrets.token_urlsafe(18)
USER = "ci-" + secrets.token_hex(4)
EMAIL = f"{USER}@example.com"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # przekierowanie zwracamy jako odpowiedz 3xx


def make_opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)


opener = make_opener()
failures = 0


def request(path: str, data: dict | None = None, custom_opener=None, headers: dict | None = None):
    active_opener = custom_opener or opener
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(BASE + path, data=body, headers=headers or {})
    try:
        with active_opener.open(req, timeout=15) as resp:
            return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.headers, err.read().decode()


def check(name: str, condition: bool, detail: str = "") -> None:
    global failures
    print(f"[{'OK' if condition else 'BLAD'}] {name}" + (f" ({detail})" if detail else ""))
    if not condition:
        failures += 1


def csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    return match.group(1) if match else ""


# 1. Aplikacja dziala i laczy sie z PostgreSQL kontem o ograniczonych uprawnieniach.
status, _, body = request("/health")
check("GET /health: aplikacja polaczona z baza", status == 200 and json.loads(body).get("database") == "connected",
      f"HTTP {status}")

# 2. Strona glowna i naglowki bezpieczenstwa przez Nginx.
status, headers, _ = request("/")
check("GET /: strona glowna", status == 200, f"HTTP {status}")
check("Naglowek Content-Security-Policy", "Content-Security-Policy" in headers)
check("Naglowek X-Frame-Options: DENY", headers.get("X-Frame-Options") == "DENY")
check("Naglowek X-Content-Type-Options: nosniff", headers.get("X-Content-Type-Options") == "nosniff")
check("Brak wersji serwera w naglowku Server", not re.search(r"\d", headers.get("Server", "")),
      headers.get("Server", "brak"))
# HSTS tylko przez HTTPS (RFC 6797); tu Nginx bez TLS, wiec naglowka nie ma byc.
# Obecnosc HSTS na produkcji sprawdza infra/scripts/srodowisko.sh po wdrozeniu.
check("Brak HSTS na polaczeniu HTTP", "Strict-Transport-Security" not in headers)

# 2a. Ciasteczko sesji: HttpOnly i SameSite=Strict (osobny klient, zeby nie mieszac sesji).
_, headers, _ = request("/register", custom_opener=make_opener())
session_cookie = next((c for c in headers.get_all("Set-Cookie") or [] if c.startswith("session=")), "")
check("Ciasteczko sesji z HttpOnly i SameSite=Strict",
      "HttpOnly" in session_cookie and "SameSite=Strict" in session_cookie,
      re.sub(r"=[^;]+", "=...", session_cookie, count=1) or "brak ciasteczka")

# 3. Strony forum wymagaja zalogowania.
status, headers, _ = request("/forum/")
check("GET /forum/ bez logowania: przekierowanie do logowania",
      status == 302 and "/login" in headers.get("Location", ""), f"HTTP {status}")

# 3a. Klikniecie linku na obcej stronie: ciasteczko Strict nie jest wysylane, wiec aplikacja
# przeladowuje adres z naszej strony (meta refresh) i nie nadpisuje sesji nowym ciasteczkiem.
status, headers, body = request("/forum/", headers={"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"})
check("Wejscie z obcej strony: przeladowanie bez zmiany sesji",
      status == 200 and 'http-equiv="refresh"' in body and not headers.get("Set-Cookie"), f"HTTP {status}")

# 4. Formularz bez tokenu CSRF jest odrzucany.
status, _, _ = request("/login", {"email": EMAIL, "password": PASSWORD})
check("POST /login bez tokenu CSRF: odrzucony", status == 400, f"HTTP {status}")

# 5. Rejestracja nowego konta (zapis do bazy).
_, _, html = request("/register")
status, headers, _ = request("/register", {
    "csrf_token": csrf_token(html), "username": USER, "email": EMAIL,
    "password": PASSWORD, "confirm": PASSWORD,
})
check("Rejestracja konta", status == 302 and "/login" in headers.get("Location", ""), f"HTTP {status}")

# 6. Bledne haslo.
_, _, html = request("/login")
status, _, _ = request("/login", {"csrf_token": csrf_token(html), "email": EMAIL, "password": PASSWORD + "x"})
check("Logowanie blednym haslem: odrzucone", status == 401, f"HTTP {status}")

# 7. Poprawne logowanie i dostep do forum (odczyt z bazy).
_, _, html = request("/login")
status, _, _ = request("/login", {"csrf_token": csrf_token(html), "email": EMAIL, "password": PASSWORD})
check("Logowanie poprawnym haslem", status == 302, f"HTTP {status}")
status, _, forum_html = request("/forum/")
check("GET /forum/ po zalogowaniu", status == 200, f"HTTP {status}")

# 8. Test DAST / bezpieczenstwa biznesowego: ochrona przed IDOR (uzytkownik B modyfikuje zasob uzytkownika A).
status, headers, _ = request("/forum/", {
    "csrf_token": csrf_token(forum_html),
    "category": "Obiady",
    "title": "Przepis testowy IDOR",
    "content": "Skladniki: woda, maka, sol. Przygotowanie: dokladnie wymieszac i upiec w piekarniku.",
})
location = headers.get("Location", "")
recipe_match = re.search(r"/forum/(\d+)", location)
recipe_id = recipe_match.group(1) if recipe_match else "1"
check("Utworzenie przepisu przez uzytkownika A", status == 302 and bool(recipe_match), f"HTTP {status}, {location}")

# Rejestracja i logowanie drugiego uzytkownika (atakujacy B)
opener_b = make_opener()
user_b = "ci-b-" + secrets.token_hex(4)
email_b = f"{user_b}@example.com"
pass_b = "Ci-B-" + secrets.token_urlsafe(18)

_, _, reg_b_html = request("/register", custom_opener=opener_b)
request("/register", {
    "csrf_token": csrf_token(reg_b_html), "username": user_b, "email": email_b,
    "password": pass_b, "confirm": pass_b,
}, custom_opener=opener_b)
_, _, login_b_html = request("/login", custom_opener=opener_b)
request("/login", {
    "csrf_token": csrf_token(login_b_html), "email": email_b, "password": pass_b,
}, custom_opener=opener_b)
_, _, forum_b_html = request("/forum/", custom_opener=opener_b)
csrf_b = csrf_token(forum_b_html)

# Uzytkownik B probuje podejrzec formularz edycji, nadpisac oraz usunac przepis uzytkownika A
status_edit_get, _, _ = request(f"/forum/{recipe_id}/edit", custom_opener=opener_b)
check("IDOR: GET /forum/<id>/edit cudzego przepisu odrzucony (403)", status_edit_get == 403, f"HTTP {status_edit_get}")

status_edit_post, _, _ = request(f"/forum/{recipe_id}/edit", {
    "csrf_token": csrf_b,
    "category": "Obiady",
    "title": "Zhakowany tytul",
    "content": "Tresc podmieniona przez nieuprawnionego uzytkownika w tescie IDOR.",
}, custom_opener=opener_b)
check("IDOR: POST /forum/<id>/edit cudzego przepisu odrzucony (403)", status_edit_post == 403, f"HTTP {status_edit_post}")

status_del_post, _, _ = request(f"/forum/{recipe_id}/delete", {
    "csrf_token": csrf_b,
}, custom_opener=opener_b)
check("IDOR: POST /forum/<id>/delete cudzego przepisu odrzucony (403)", status_del_post == 403, f"HTTP {status_del_post}")

# 9. RBAC: panel administratora niedostepny dla zwyklego uzytkownika i dla niezalogowanego,
# a proba nadania sobie roli administratora jest odrzucana.
status, _, _ = request("/admin/", custom_opener=opener_b)
check("RBAC: GET /admin/ jako zwykly uzytkownik odrzucony (403)", status == 403, f"HTTP {status}")
status, _, _ = request("/admin/", custom_opener=make_opener())
check("RBAC: GET /admin/ bez logowania odrzucony (403)", status == 403, f"HTTP {status}")
status, _, _ = request("/admin/users/1/role", {"csrf_token": csrf_b, "u1-role": "admin"}, custom_opener=opener_b)
check("RBAC: POST zmiany roli jako zwykly uzytkownik odrzucony (403)", status == 403, f"HTTP {status}")


# 10. API JSON (/api/v1): zrodlo zadania (CORS), format, schemat i CSRF.
def api_request(path: str, body: str | None = None, headers: dict | None = None, custom_opener=None):
    req = urllib.request.Request(BASE + path, data=body.encode() if body is not None else None,
                                 headers=headers or {}, method="POST" if body is not None else "GET")
    try:
        with (custom_opener or opener).open(req, timeout=15) as resp:
            return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.headers, err.read().decode()


api_url = f"/api/v1/recipes/{recipe_id}/comments"
_, _, detail_html = request(f"/forum/{recipe_id}")
json_headers = {"Content-Type": "application/json", "X-CSRFToken": csrf_token(detail_html)}
comment_body = json.dumps({"content": "Komentarz dodany przez API w tescie CI"})

status, headers, _ = api_request(api_url, comment_body, {**json_headers, "Origin": "https://evil.example"})
check("API: obce zrodlo (Origin) odrzucone (403)",
      status == 403 and "Access-Control-Allow-Origin" not in headers, f"HTTP {status}")
status, _, _ = api_request(api_url, comment_body, {**json_headers, "Content-Type": "text/plain"})
check("API: Content-Type inny niz application/json odrzucony (415)", status == 415, f"HTTP {status}")
status, _, body = api_request(api_url, json.dumps({"content": "Proba podszycia", "user_id": 1}), json_headers)
check("API: nieznane pole w JSON odrzucone (400)", status == 400 and "user_id" in body, f"HTTP {status}")
status, _, _ = api_request(api_url, comment_body, {"Content-Type": "application/json"})
check("API: brak tokenu CSRF w naglowku odrzucony (400)", status == 400, f"HTTP {status}")
status, _, body = api_request(api_url, comment_body, json_headers)
check("API: poprawny komentarz zapisany (201)",
      status == 201 and json.loads(body)["comment"]["content"].startswith("Komentarz dodany"), f"HTTP {status}")
status, _, body = api_request(api_url)
check("API: odczyt komentarzy (200)", status == 200 and len(json.loads(body)["comments"]) >= 1, f"HTTP {status}")
status, _, _ = api_request(api_url, custom_opener=make_opener())
check("API: bez logowania odrzucone (401)", status == 401, f"HTTP {status}")

# 11. Hasla: polityka i zmiana hasla po zalogowaniu (pieprz dziala na prawdziwej bazie).
_, _, html = request("/account/password")
token = csrf_token(html)
status, _, _ = request("/account/password", {"csrf_token": token, "current_password": PASSWORD,
                                             "password": "qwertyuiop123", "confirm": "qwertyuiop123"})
check("Haslo: slabe nowe haslo odrzucone (400)", status == 400, f"HTTP {status}")
status, _, _ = request("/account/password", {"csrf_token": token, "current_password": PASSWORD + "x",
                                             "password": PASSWORD + "-nowe", "confirm": PASSWORD + "-nowe"})
check("Haslo: bledne obecne haslo odrzucone (401)", status == 401, f"HTTP {status}")
other = make_opener()
_, _, html_other = request("/login", custom_opener=other)
request("/login", {"csrf_token": csrf_token(html_other), "email": EMAIL, "password": PASSWORD}, custom_opener=other)
status, headers, _ = request("/account/password", {"csrf_token": token, "current_password": PASSWORD,
                                                   "password": PASSWORD + "-nowe", "confirm": PASSWORD + "-nowe"})
check("Haslo: zmiana hasla (302 na konto)", status == 302 and "/dashboard" in headers.get("Location", ""), f"HTTP {status}")
status, _, _ = request("/dashboard", custom_opener=other)
check("Haslo: inne urzadzenie wylogowane po zmianie", status == 302, f"HTTP {status}")
fresh = make_opener()
_, _, html_fresh = request("/login", custom_opener=fresh)
status, _, _ = request("/login", {"csrf_token": csrf_token(html_fresh), "email": EMAIL, "password": PASSWORD}, custom_opener=fresh)
check("Haslo: stare haslo nie dziala (401)", status == 401, f"HTTP {status}")
_, _, html_fresh = request("/login", custom_opener=fresh)
status, _, _ = request("/login", {"csrf_token": csrf_token(html_fresh), "email": EMAIL, "password": PASSWORD + "-nowe"},
                       custom_opener=fresh)
check("Haslo: nowe haslo dziala (302)", status == 302, f"HTTP {status}")

print(f"\nWynik: {'wszystkie testy zaliczone' if failures == 0 else f'{failures} nieudanych'}")
sys.exit(1 if failures else 0)