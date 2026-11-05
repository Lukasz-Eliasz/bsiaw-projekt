from flask import Blueprint, current_app, jsonify, render_template
from flask_login import login_required
from sqlalchemy import text

from .extensions import db
from .forms import RECIPE_CATEGORIES

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    return render_template("index.html", categories=RECIPE_CATEGORIES)


@bp.get("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@bp.get("/health")
def health():
    try:
        db.session.execute(text("SELECT 1"))
    except Exception:
        # Szczegoly bledu trafiaja do logow, a nie do odpowiedzi HTTP.
        current_app.logger.exception("Brak polaczenia z baza danych")
        return jsonify(status="error", database="unavailable"), 503
    return jsonify(status="ok", database="connected")
