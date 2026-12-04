"""Test integracyjny srodowiska deweloperskiego (docker compose: Nginx + aplikacja + PostgreSQL).

Sprawdza dzialajaca aplikacje z zewnatrz, tak jak uzytkownik: przez Nginx, z prawdziwa baza
i wlaczona ochrona CSRF. Uruchamiany w pipeline CI/CD po starcie srodowiska:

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


jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)
failures = 0


def request(path: str, data: dict | None = None):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(BASE + path, data=body)
    try:
        with opener.open(req, timeout=15) as resp:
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

# 3. Strony forum wymagaja zalogowania.
status, headers, _ = request("/forum/")
check("GET /forum/ bez logowania: przekierowanie do logowania",
      status == 302 and "/login" in headers.get("Location", ""), f"HTTP {status}")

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
status, _, _ = request("/forum/")
check("GET /forum/ po zalogowaniu", status == 200, f"HTTP {status}")

print(f"\nWynik: {'wszystkie testy zaliczone' if failures == 0 else f'{failures} nieudanych'}")
sys.exit(1 if failures else 0)
