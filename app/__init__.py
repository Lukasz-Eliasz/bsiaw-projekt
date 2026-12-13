import logging

from cryptography.fernet import Fernet
from flask import Flask

from . import config
from .extensions import csrf, db, login_manager, migrate
from .security import PEPPER_MIN_LENGTH


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    # Limit rozmiaru zadania: 64 KB. Zwykle przypisanie, bo Flask ma ten klucz
    # w konfiguracji domyslnej (None) i setdefault niczego by nie zmienil.
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    app.config["FORUM_RATE_LIMIT_MAX"] = 5  # Maks. 5 wpisow w oknie czasowym
    app.config["FORUM_RATE_LIMIT_WINDOW"] = 60  # Okno czasowe: 60 sekund
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 3600  # pliki statyczne w cache przez godzine
    app.config["HSTS_SECONDS"] = 31536000  # HSTS: rok
    app.config["HSTS_INCLUDE_SUBDOMAINS"] = True  # HSTS obejmuje tez subdomeny
    app.config["HSTS_PRELOAD"] = True  # zgoda na wpis domeny na liste preload przegladarek
    app.config["FRONT_DOOR_ID"] = ""
    # Ciasteczko sesji: stale ustawienia bezpieczenstwa, takie same w testach i na produkcji.
    # HttpOnly: niedostepne dla JavaScriptu (kradziez sesji przez XSS).
    # SameSite=Strict: przegladarka nie dolacza go do zadnego zadania wyslanego z obcej
    # strony, takze do zwyklego klikniecia linku (ochrona przed CSRF). Secure ustawia
    # konfiguracja (SESSION_COOKIE_SECURE), bo lokalnie bez TLS ciasteczko by nie dzialalo.
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
    app.config.from_mapping(test_config if test_config is not None else config.from_environment())
    # Zly klucz 2FA lub za krotki pieprz wykrywamy przy starcie, a nie przy pierwszym logowaniu.
    Fernet(app.config["TWO_FACTOR_KEY"])
    if len(app.config.get("PASSWORD_PEPPER") or "") < PEPPER_MIN_LENGTH:
        raise RuntimeError(f"PASSWORD_PEPPER musi mieć co najmniej {PEPPER_MIN_LENGTH} znaków")

    app.logger.setLevel(logging.INFO)

    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)
    login_manager.init_app(app)

    from . import account, admin, api, auth, forum, main, models  # noqa: F401  (models rejestruje tabele)
    from .cli import register_cli
    from .dates import register_date_filters
    from .errors import register_error_handlers
    from .forms import ROLE_LABELS, LogoutForm
    from .permissions import can_delete, can_edit
    from .proxy import configure_proxy
    from .samesite import register_samesite_bounce
    from .security_headers import register_security_headers
    from .telemetry import init_telemetry

    app.register_blueprint(main.bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(account.bp)
    app.register_blueprint(forum.bp)
    app.register_blueprint(admin.bp)
    app.register_blueprint(api.bp)
    # Te same reguly uprawnien w widokach i w szablonach (ktore przyciski pokazac).
    app.jinja_env.globals.update(can_edit=can_edit, can_delete=can_delete, role_labels=ROLE_LABELS)
    register_error_handlers(app)
    register_date_filters(app)
    register_samesite_bounce(app)
    register_security_headers(app)
    register_cli(app)

    @app.context_processor
    def inject_logout_form():
        # formdata=None: formularz w naglowku strony nie czyta tresci zadania (np. przy bledzie 413).
        return {"logout_form": LogoutForm(formdata=None)}

    # Kolejnosc ma znaczenie: telemetria widzi zadanie juz po ustaleniu prawdziwego
    # adresu klienta, a zadania odrzucone przez proxy.py nie docieraja do aplikacji.
    init_telemetry(app)
    configure_proxy(app)
    return app
