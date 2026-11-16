"""Zaufanie do serwera posredniczacego (reverse proxy) przed aplikacja.

Dwa tryby:

* Lokalnie (Docker Compose): przed aplikacja stoi Nginx, wiec ProxyFix bierze adres
  klienta i protokol z naglowkow X-Forwarded-* ustawianych przez Nginx.

* Azure (ustawione FRONT_DOOR_ID): ruch przechodzi przez Front Door i App Service.
  Aplikacja przyjmuje tylko zadania z naglowkiem X-Azure-FDID naszego Front Doora,
  wiec nie da sie jej odpytac z pominieciem WAF, np. pod adresem *.azurewebsites.net.
  Adres klienta pochodzi z naglowka X-Azure-ClientIP, ktory Front Door zawsze ustawia sam.
"""
import hmac
import ipaddress
import json
import logging

from werkzeug.middleware.proxy_fix import ProxyFix

logger = logging.getLogger("app.security")

# Sciezki dostepne bez naglowka Front Doora. /health sprawdza wewnetrzny mechanizm
# App Service (Health check), ktory nie przechodzi przez Front Door.
OPEN_PATHS = frozenset({"/health"})


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


class FrontDoorMiddleware:
    def __init__(self, app, front_door_ids: list[str]):
        self.app = app
        self.front_door_ids = [fdid.strip().lower() for fdid in front_door_ids if fdid.strip()]

    def _from_front_door(self, environ) -> bool:
        received = environ.get("HTTP_X_AZURE_FDID", "").strip().lower()
        # compare_digest dla kazdego ID: czas porownania nie zdradza poprawnych znakow.
        return any(hmac.compare_digest(received, fdid) for fdid in self.front_door_ids)

    def __call__(self, environ, start_response):
        if not self._from_front_door(environ):
            if environ.get("PATH_INFO") in OPEN_PATHS and environ.get("REQUEST_METHOD") in ("GET", "HEAD"):
                return self.app(environ, start_response)
            logger.warning(
                "SECURITY %s",
                json.dumps(
                    {
                        "event": "origin_access_denied",
                        "ip": environ.get("REMOTE_ADDR"),
                        "path": environ.get("PATH_INFO"),
                        "host": environ.get("HTTP_HOST"),
                    }
                ),
                extra={"security_event": "origin_access_denied"},
            )
            body = b"Forbidden"
            start_response(
                "403 Forbidden",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]

        client_ip = environ.get("HTTP_X_AZURE_CLIENTIP", "").strip()
        if _valid_ip(client_ip):
            environ["REMOTE_ADDR"] = client_ip
        # Front Door laczy sie z App Service po HTTPS, a App Service przekazuje protokol
        # w X-Forwarded-Proto. Dzieki temu request.is_secure dziala (HSTS, ciasteczka).
        proto = environ.get("HTTP_X_FORWARDED_PROTO", "").split(",")[0].strip().lower()
        if proto in ("http", "https"):
            environ["wsgi.url_scheme"] = proto
        # Front Door laczy sie z App Service pod adresem *.azurewebsites.net, a domene,
        # ktora wpisal uzytkownik, przekazuje w X-Forwarded-Host. Bez tego ochrona CSRF
        # (porownanie naglowka Referer z hostem przy HTTPS) odrzucalaby kazdy formularz.
        forwarded_host = environ.get("HTTP_X_FORWARDED_HOST", "").split(",")[0].strip()
        if forwarded_host:
            environ["HTTP_HOST"] = forwarded_host
        return self.app(environ, start_response)


def configure_proxy(app) -> None:
    front_door_id = app.config.get("FRONT_DOOR_ID", "")
    if front_door_id:
        # Kilka ID po przecinku, np. na czas przenoszenia na nowy profil Front Door.
        app.wsgi_app = FrontDoorMiddleware(app.wsgi_app, front_door_id.split(","))
    else:
        # Lokalnie: ufamy naglowkom X-Forwarded-* z jednego proxy (Nginx).
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
