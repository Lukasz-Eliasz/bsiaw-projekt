import os

from flask import Flask, jsonify, render_template
from sqlalchemy import create_engine, text


def _database_url() -> str:
    """Buduje adres bazy ze zmiennych srodowiskowych (nic nie jest wpisane w kodzie)."""
    return (
        "postgresql+psycopg://"
        f"{os.environ['APP_DB_USER']}:{os.environ['APP_DB_PASSWORD']}"
        f"@{os.environ.get('DB_HOST', 'db')}:{os.environ.get('DB_PORT', '5432')}"
        f"/{os.environ['POSTGRES_DB']}"
    )


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]

    # pool_pre_ping: SQLAlchemy sprawdza polaczenie przed uzyciem,
    # wiec restart bazy nie wywraca aplikacji.
    engine = create_engine(_database_url(), pool_pre_ping=True)

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/health")
    def health():
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception:
            # Szczegoly bledu trafiaja do logow, a nie do odpowiedzi HTTP.
            app.logger.exception("Brak polaczenia z baza danych")
            return jsonify(status="error", database="unavailable"), 503
        return jsonify(status="ok", database="connected")

    return app
