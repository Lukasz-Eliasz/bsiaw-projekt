import logging

from cryptography.fernet import Fernet
from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from . import config
from .extensions import csrf, db, login_manager, migrate


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.setdefault("MAX_CONTENT_LENGTH", 64 * 1024)  # Limit rozmiaru zadania: 64 KB
    app.config.setdefault("FORUM_RATE_LIMIT_MAX", 5)  # Maks. 5 wpisow w oknie czasowym
    app.config.setdefault("FORUM_RATE_LIMIT_WINDOW", 60)  # Okno czasowe: 60 sekund
    app.config.from_mapping(test_config if test_config is not None else config.from_environment())
    # Zly klucz 2FA wykrywamy przy starcie, a nie dopiero przy pierwszym logowaniu.
    Fernet(app.config["TWO_FACTOR_KEY"])

    # Aplikacja stoi za Nginx: ufamy naglowkom X-Forwarded-* z jednego proxy.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    app.logger.setLevel(logging.INFO)

    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)
    login_manager.init_app(app)

    from . import account, auth, forum, main, models  # noqa: F401  (models rejestruje tabele)
    from .dates import register_date_filters
    from .errors import register_error_handlers
    from .forms import LogoutForm

    app.register_blueprint(main.bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(account.bp)
    app.register_blueprint(forum.bp)
    register_error_handlers(app)
    register_date_filters(app)

    @app.context_processor
    def inject_logout_form():
        return {"logout_form": LogoutForm()}

    return app