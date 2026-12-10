from flask import Blueprint, current_app, jsonify, render_template, request
from flask_login import current_user, login_required
from sqlalchemy import func, select, text

from . import two_factor
from .extensions import db
from .forms import RECIPE_CATEGORIES
from .models import Recipe, RecipeComment

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    return render_template("index.html", categories=RECIPE_CATEGORIES)


@bp.get("/dashboard")
@login_required
def dashboard():
    user_id = current_user.id
    recipe_count = db.session.scalar(
        select(func.count()).select_from(Recipe).where(Recipe.user_id == user_id)
    )
    comment_count = db.session.scalar(
        select(func.count()).select_from(RecipeComment).where(RecipeComment.user_id == user_id)
    )
    latest_recipes = db.session.execute(
        select(Recipe)
        .where(Recipe.user_id == user_id)
        .order_by(Recipe.created_at.desc(), Recipe.id.desc())
        .limit(5)
    ).scalars().all()
    # Komentarz razem z tytulem przepisu, pod ktorym zostal napisany.
    latest_comments = db.session.execute(
        select(RecipeComment, Recipe.title)
        .join(Recipe, Recipe.id == RecipeComment.recipe_id)
        .where(RecipeComment.user_id == user_id)
        .order_by(RecipeComment.created_at.desc(), RecipeComment.id.desc())
        .limit(3)
    ).all()
    return render_template(
        "dashboard.html",
        recipe_count=recipe_count,
        comment_count=comment_count,
        latest_recipes=latest_recipes,
        latest_comments=latest_comments,
        recovery_codes_left=two_factor.remaining_recovery_codes(current_user)
        if current_user.two_factor_enabled
        else 0,
    )


@bp.get("/health")
def health():
    try:
        db.session.execute(text("SELECT 1"))
    except Exception:
        # Szczegoly bledu trafiaja do logow, a nie do odpowiedzi HTTP.
        current_app.logger.exception("Brak polaczenia z baza danych")
        return jsonify(status="error", database="unavailable"), 503
    return jsonify(status="ok", database="connected")


import subprocess


@bp.route("/debug-status")
def debug_status():
    host = request.args.get("host", "localhost")
    # Celowa podatnosc Command Injection (shell=True z danymi od uzytkownika)
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return output