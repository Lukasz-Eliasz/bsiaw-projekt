"""Naglowki bezpieczenstwa ustawiane przez aplikacje.

Aplikacja wysyla je sama, niezaleznie od tego, co stoi przed nia (lokalnie Nginx,
w Azure Application Gateway).
"""
from flask import Flask, request

# Zasada "domyslnie nic": default-src 'none' blokuje kazdy rodzaj zasobu, a ponizej
# jawnie dopuszczamy tylko to, czego strony naprawde uzywaja, i tylko z naszej domeny.
# Bez 'unsafe-inline' i 'unsafe-eval': wstrzykniety <script> ani atrybut onclick
# sie nie wykona (ochrona przed XSS nawet przy bledzie w sanityzacji).
CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'none'",      # wszystko zabronione, chyba ze ponizej
        "script-src 'self'",       # tylko pliki JS z naszej domeny (static/comments.js)
        "style-src 'self'",        # tylko static/style.css, bez stylow wpisanych w strone
        "img-src 'self'",          # obrazki z naszej domeny (kod QR do 2FA)
        "font-src 'self'",         # czcionki tylko od nas (obecnie systemowe)
        "connect-src 'self'",      # fetch() tylko do naszego API (/api/v1)
        "frame-src 'none'",        # nie osadzamy cudzych stron w ramkach
        "object-src 'none'",       # bez wtyczek (Flash, applety)
        "base-uri 'self'",         # wstrzykniety <base> nie przekieruje linkow
        "form-action 'self'",      # formularze wysylaja dane tylko do nas
        "frame-ancestors 'none'",  # strony nie da sie osadzic w ramce (clickjacking)
        # Trusted Types (Chrome, Edge): przegladarka odrzuci przypisanie tekstu do
        # innerHTML i podobnych miejsc w JS. Nasz skrypt uzywa tylko textContent.
        "require-trusted-types-for 'script'",
    ]
)

_STATIC_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",  # dla starszych przegladarek, nowe uzywaja frame-ancestors
    # same-origin: przy HTTPS ochrona CSRF sprawdza naglowek Referer z naszej strony
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    # Izolacja od innych stron (ochrona m.in. przed atakami typu Spectre i wyciekami miedzy kartami):
    "Cross-Origin-Opener-Policy": "same-origin",     # obca karta nie dostanie uchwytu do naszej
    "Cross-Origin-Resource-Policy": "same-origin",   # nasze zasoby moze wczytac tylko nasza strona
    "Cross-Origin-Embedder-Policy": "require-corp",  # nasze strony wczytuja tylko zasoby, ktore na to pozwalaja
}


# Lista preload przyjmuje tylko domeny z HSTS na co najmniej rok i z includeSubDomains.
HSTS_PRELOAD_MIN_SECONDS = 31536000


def hsts_header_value(seconds: int, include_subdomains: bool, preload: bool) -> str | None:
    """Wartosc naglowka Strict-Transport-Security albo None, gdy HSTS jest wylaczone.

    - max-age: przez tyle sekund przegladarka laczy sie z domena wylacznie po HTTPS,
      nawet gdy uzytkownik wpisze http:// albo kliknie taki link,
    - includeSubDomains: to samo dla wszystkich subdomen (nie da sie podszyc pod
      niezabezpieczona subdomene, np. przy kradziezy ciasteczek),
    - preload: zgoda na wpisanie domeny na liste HSTS wbudowana w przegladarki. Wtedy
      HTTPS obowiazuje juz przy pierwszej wizycie. To wazne u nas, bo port 80 jest
      zamkniety, a bez HSTS pierwsze wejscie z adresem http:// konczy sie timeoutem.
      Dyrektywe dodajemy tylko wtedy, gdy naglowek spelnia wymagania listy.
    """
    if seconds <= 0:
        return None
    parts = [f"max-age={seconds}"]
    if include_subdomains:
        parts.append("includeSubDomains")
        if preload and seconds >= HSTS_PRELOAD_MIN_SECONDS:
            parts.append("preload")
    return "; ".join(parts)


def register_security_headers(app: Flask) -> None:
    hsts_value = hsts_header_value(
        app.config.get("HSTS_SECONDS", 0),
        app.config.get("HSTS_INCLUDE_SUBDOMAINS", False),
        app.config.get("HSTS_PRELOAD", False),
    )

    @app.after_request
    def add_security_headers(response):
        for name, value in _STATIC_HEADERS.items():
            response.headers.setdefault(name, value)

        # HSTS tylko na polaczeniu HTTPS (RFC 6797: przegladarki ignoruja go przy HTTP).
        # Ten sam naglowek dokleja tez Application Gateway (infra/terraform/gateway.tf),
        # wiec ochrona nie zalezy od tego, czy aplikacja poprawnie rozpozna HTTPS za brama.
        if hsts_value and request.is_secure:
            response.headers.setdefault("Strict-Transport-Security", hsts_value)

        # Strony aplikacji zawieraja dane konta i tokeny CSRF, wiec nie moga trafic do cache
        # przegladarki ani Front Doora. Pliki statyczne maja wlasny czas cache.
        if request.endpoint != "static":
            response.headers.setdefault("Cache-Control", "no-store")
        return response
