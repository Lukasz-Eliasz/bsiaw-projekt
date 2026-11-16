"""Naglowki bezpieczenstwa ustawiane przez aplikacje.

Wczesniej ustawial je Nginx, ale w Azure przed aplikacja stoja Front Door i App Service,
wiec aplikacja musi je wysylac sama, niezaleznie od tego, co stoi przed nia.
"""
from flask import Flask, request

CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'self'",     # skrypty, style, obrazki tylko z naszej domeny
        "object-src 'none'",      # bez wtyczek (Flash, applety)
        "base-uri 'self'",        # wstrzykniety <base> nie przekieruje linkow
        "form-action 'self'",     # formularze wysylaja dane tylko do nas
        "frame-ancestors 'none'",  # strony nie da sie osadzic w ramce (clickjacking)
    ]
)

_STATIC_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",  # dla starszych przegladarek, nowe uzywaja frame-ancestors
    # same-origin: przy HTTPS ochrona CSRF sprawdza naglowek Referer z naszej strony
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


def register_security_headers(app: Flask) -> None:
    @app.after_request
    def add_security_headers(response):
        for name, value in _STATIC_HEADERS.items():
            response.headers.setdefault(name, value)

        # HSTS tylko na polaczeniu HTTPS: przegladarka zapamieta, zeby nigdy nie laczyc sie po HTTP.
        hsts_seconds = app.config.get("HSTS_SECONDS", 0)
        if hsts_seconds and request.is_secure:
            response.headers.setdefault("Strict-Transport-Security", f"max-age={hsts_seconds}")

        # Strony aplikacji zawieraja dane konta i tokeny CSRF, wiec nie moga trafic do cache
        # przegladarki ani Front Doora. Pliki statyczne maja wlasny czas cache.
        if request.endpoint != "static":
            response.headers.setdefault("Cache-Control", "no-store")
        return response
